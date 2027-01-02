"""Find credentials stored in the examined source (REQ-062).

Fixed rules only: no model, no network, and no credential is ever used. A value is read to judge it and is then
dropped, so the result holds file, line and kind. The result joins the report after all model work.
"""

from __future__ import annotations

import base64
import binascii
import re
from bisect import bisect_right
from collections.abc import Callable, Iterator, Mapping
from itertools import accumulate
from pathlib import PurePosixPath
from typing import NamedTuple

from appsec_analyzer.engine import initialize

initialize()
from analyzers.scan_excludes import is_excluded
from shared._source_lex import call_end
from validators.secret_scan import _PEM_HEADER, credential_literal_is_public

PRIVATE_KEY, PROVIDER_TOKEN, CONNECTION = "private-key", "provider-token", "connection-password"
PASSWORD, API_KEY, TOKEN, SECRET = "password", "api-key", "access-token", "secret"


class Hit(NamedTuple):
    """One credential. ``value`` and ``name`` stay in memory and never reach a result."""

    line: int
    kind: str
    value: str
    name: str = ""


# ---------------------------------------------------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------------------------------------------------

_TEST_PATH = re.compile(
    r"(?i)(?:^|/)(?:[\w.-]*[_-])?(?:tests?|__tests__|specs?|e2e|cypress|playwright|__mocks__|mocks?|__fixtures__|fixtures?|testdata|testing|unit"
    r"|test-?resources|examples?|samples?|demos?|stories|benchmarks?)(?:/|$)"
    r"|\.(?:spec|test|tests|cy|stories|e2e)\.\w+$|(?:^|/)(?:test_[^/]*|conftest\.py|(?:playwright|jest|vitest|karma|cypress)\.[^/]*|[^/]*_test\.\w+|tests?\.\w+|[^/]*(?-i:Tests?|IT|Spec)\.\w+)$"
    r"|(?:^|[._-])(?:examples?|samples?|template|tmpl|dist|defaults?|tests?|testing|ci)(?:\.[a-z]+)?$"
)
_PIPELINE = re.compile(
    r"(?:^|/)(?:\.github/workflows/|\.gitlab-ci|\.circleci/|azure-pipelines|\.travis|bitbucket-pipelines)"
)
_DOCUMENT_NAMES = re.compile(
    r"(?i)(?:readme|changelog|changes|history|license|notice|authors|pkg-info|metadata)(?:\..*)?"
)
_DOCUMENT = frozenset(
    ".md .mdx .markdown .rst .adoc .txt .html .htm .svg .csv .ipynb .log .po .pot .patch .diff".split()
)
_NOT_READ = frozenset(".lock .sum .map .css .scss .less .snap".split())
_LOCKFILES = frozenset("package-lock.json npm-shrinkwrap.json pnpm-lock.yaml composer.lock".split())
_TEXTS = re.compile(
    r"(?i)(?:^|/)(?:i18n|l10n|locales?|lang|langs|languages?|translations?|messages)(?:/|[._-][^/]*$|\.\w+$)"
)
_CONFIG = frozenset(
    ".env .properties .ini .cfg .conf .config .toml .yaml .yml .tfvars .npmrc .pypirc .netrc .cnf .tf .hcl".split()
)
_CONFIG_NAMES = re.compile(
    r"(?i)^(?:\.env(?:\..+)?|.+\.env|(?:dockerfile|containerfile)(?:\..+)?|\.npmrc|\.pypirc|\.netrc|credentials)$"
)


def _is_config(path: PurePosixPath) -> bool:
    return path.suffix.lower() in _CONFIG or bool(_CONFIG_NAMES.match(path.name))


# ---------------------------------------------------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------------------------------------------------

# Formats a provider gives only to its secret tokens. Tokens that providers mean to be public, such as Stripe's
# publishable keys, are absent.
_PROVIDER = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[opsur]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{82}\b"
    r"|\bxox[bpoars]-\d[A-Za-z0-9-]{16,}|\b[sr]k_(?:live|test)_[A-Za-z0-9]{24,}\b|\bglpat-[A-Za-z0-9_-]{20,}"
    r"|\bsk-(?:proj-|ant-|svcacct-)[A-Za-z0-9_-]{20,}|\bnpm_[A-Za-z0-9]{36}\b|\bpypi-AgEI[A-Za-z0-9_-]{50,}"
    r"|\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b|\bdckr_pat_[A-Za-z0-9_-]{27}|\bhvs\.[A-Za-z0-9_-]{24,}"
    r"|\bAIza[A-Za-z0-9_-]{35}\b|https://hooks\.slack\.com/services/T\w+/B\w+/\w{20,}"
    r"|(?<=AccountKey=)[A-Za-z0-9+/]{86}=="
)
# Google issues the same format for Firebase web apps, whose keys are public by design.
_PUBLIC_GOOGLE = re.compile(r"authDomain|messagingSenderId|google_app_id|GCM_SENDER_ID|mobilesdk_app_id")
_PEM = re.compile(_PEM_HEADER + r"""(?:\s|\\+[rn]|["'`+\\,]|[\w-]+:[^\n]*\n)*(?=[A-Za-z0-9+/]*\d)[A-Za-z0-9+/]{24,}""")
_URL = re.compile(r"""\b([a-z][a-z0-9+.-]{1,30})://([^/\s:@"'`<>]*):([^/\s@"'`<>]+)@([^/\s:"'`<>?]*)""", re.I)
_LOCAL = re.compile(r"(?i)localhost|127\.0\.0\.1|\[?::1\]?|0\.0\.0\.0|(?:.*\.)?example\..*|")
_NAMED_PASSWORD = re.compile(r"(?i)^[a-z-]*(?:pass(?:wd|word)?|token|secret|pw)[a-z]*$|[\[\]]")
_CONNECTION = re.compile(r"""(?i)\b(?:password|pwd)[ \t]*=[ \t]*([^;"'`\s]+)""")
_CONNECTION_CONTEXT = re.compile(
    r"(?i)\b(?:server|data source|host|user id|uid|initial catalog|database)[ \t]*=[^;\n]*;"
)

# A name says credential when it ends in one of these words, so `passwordField` or `tokenUrl` does not count.
_WORDS = (
    (PASSWORD, r"password|passwd|passphrase|passcode|pwd"),
    (API_KEY, r"(?:api|access|account|subscription|service|storage|app)[_.-]?key"),
    (
        SECRET,
        r"secret(?:[_.-]?(?:access[_.-]?)?key(?:[_.-]?base)?)?|secretOrKey|(?:private|signing|signature|encryption|encrypt|master|jwt|hmac|aes|crypto|cookie|session)[_.-]?key",
    ),
    (TOKEN, r"token"),
)
_KEYWORD = "|".join(words for _, words in _WORDS)
_KIND = tuple((kind, re.compile(rf"(?i)(?:{words})$")) for kind, words in _WORDS)
_NAME = rf"(?<![\w$])(?P<name>[\w$.:-]*?(?i:(?:(?<![a-z])|(?<=[a-z])(?-i:(?=[A-Z])))(?:{_KEYWORD}))(?:[_-]?(?i:prod|production|dev|staging|default|value|\d{{1,2}}))?)(?![\w$])"
_NOT_A_CREDENTIAL = re.compile(
    r"(?i)(?:public|publishable|csrf|xsrf|next|page|cancel|cancellation|continuation|sync|abort|injection|design|site|syntax|start|end"
    r"|stop|max|min|num|type|has|is|no|show|hide|forgot|reset|change|confirm|repeat|invalid|wrong|missing|require[sd]?|enter|new"
    r"|old|with|without|for|per)[_.-]?(?:api|access)?[_.-]?(?:password|passwd|pwd|secret|key|token)s?$"
)
_TEST_NAME = re.compile(
    r"(?i)(?:^|[_.-])(?:dummy|example|sample|fake|mock|test|testing|not)(?:[_.-]|$)|^(?:dummy|fake|mock|test(?:ing)?)(?-i:[A-Z])"
)
_LITERAL = r"""(?P<quote>["'`])(?P<value>(?:\\.|(?!(?P=quote))[^\\\n]){1,300})(?P=quote)"""
# Conversions that leave the literal the value; any other call looks something up under it.
_WRAPPER = r"(?:(?:new[ \t]+)?(?:\[\]byte|Buffer\.from|String|SecretStr|(?:new TextEncoder\(\)\.)?encode|[\w.]*GetBytes|SymmetricSecurityKey)\([ \t]*){0,2}"
# name = "value", name: Type = "value", "name": "value", name => "value", ["Section:Name"] = "value"
_ASSIGNED = re.compile(
    _NAME
    + r"""["'\]]{0,2}[!?]?[ \t]*(?::[ \t]*(?:&(?:'static[ \t]+)?)?[A-Za-z][\w<>\[\]|?. ]{0,40}?[ \t]*=|=>|:=|[=:](?![=>]))[ \t]*(?:@|b(?=["']))?"""
    + _WRAPPER
    + r"(?:b(?=[\"']))?"
    + _LITERAL
)
# The value code falls back to when the environment does not set one.
_FALLBACK = re.compile(_NAME + r"""(?:["']\]|["']\))?[ \t]*(?:\|\||\?\?|\?:|\bor\b)[ \t\r\n]*""" + _LITERAL)
_FALLBACK_CALL = re.compile(
    r"""(?i:getenv|environ\.get|env(?:\.fetch)?|envOr\w*|getEnv\w*|config(?:\.get)?|get_env)\([ \t\r\n]*["'`]"""
    + _NAME
    + r"""["'`][ \t\r\n]*,[ \t\r\n]*(?:default[ \t]*=[ \t]*)?"""
    + _LITERAL
)
_FALLBACK_REFERENCE = re.compile(r"\$\{" + _NAME + r":-?(?P<value>[^${}\n]{4,200})\}")
# ("name", "value"): define, put, setProperty and the like.
_PAIR = re.compile(r"""\([ \t]*["']""" + _NAME + r"""["'][ \t]*,[ \t]*""" + _LITERAL)
_SETTER = re.compile(rf"""\.set(?P<name>(?:\w*)(?i:{_KEYWORD}))\([ \t]*""" + _LITERAL)
_XML_ELEMENT = re.compile(r"<" + _NAME + r">[ \t]*(?P<value>[^<>\s]{4,200})[ \t]*</")
_XML_ATTRIBUTES = re.compile(r"""\b(?:key|name)=["']""" + _NAME + r"""["'][ \t]+value=""" + _LITERAL)
# A `Key` inside a section such as "Jwt" of a JSON or YAML file.
_SECTION = r"(?i:jwt|jwtsettings|jwtoptions|token|tokens|authentication|signing|encryption|crypto|hmac)"
_SECTION_JSON = re.compile(
    rf"""["']{_SECTION}["'][ \t]*:[ \t]*\{{[^{{}}]{{0,600}}?["'](?P<name>(?i:key|secret))["'][ \t]*:[ \t]*""" + _LITERAL
)
_SECTION_YAML = re.compile(
    rf"""(?m)^([ \t]*){_SECTION}:[ \t]*\r?\n(?:\1[ \t]+[^\n]*\n){{0,12}}?\1[ \t]+(?P<name>key):[ \t]*["']?(?P<value>[^\s"'#]{{4,200}})"""
)
_NAME_VALUE = re.compile(
    r"""(?im)\bname:[ \t]*["']?"""
    + _NAME
    + r"""["']?[ \t]*\r?\n[ \t]*value:[ \t]*(?P<quote>["']?)(?P<value>[^\s"'#][^"'\n#]*?)(?P=quote)[ \t]*(?:#.*)?$"""
)
_CONFIG_LINE = re.compile(
    r"""(?m)^[ \t]*(?:-[ \t]+)?(?:(?:export|ENV|ARG|set)[ \t]+)?["']?(?://[^\s=]*:)?"""
    + _NAME
    + r"""["']?[ \t]*[=:][ \t]*(?P<value>[^\s"'`#][^\s"'`]*)[ \t]*(?:[ \t]#.*)?\\?\r?$"""
)
# Calls whose named argument is a key; the position counts from 0.
_KEY_CALLS = re.compile(
    r"\b(?:(?P<first>cookieParser|cookie_parser|hmac\.new|Keys\.hmacShaKeyFor|SymmetricSecurityKey)"
    r"|(?P<second>(?:jwt|jsonwebtoken|JWT|Jwt)(?:\.|::)(?:sign|verify|encode|decode)|(?:crypto\.)?createHmac|(?:crypto\.)?createCipheriv"
    r"|(?:crypto\.)?createDecipheriv|\.signWith)"
    r"|(?P<third>hash_hmac|openssl_encrypt|openssl_decrypt))[ \t]*\("
)
_SESSION = re.compile(
    r"\b(?:session|expressSession|cookieSession|expressjwt|expressJwt|JwtStrategy|JwtModule\.register|super)\([ \t\r\n]*\{"
)
_SESSION_KEY = re.compile(r"""\b(?P<name>secret|secretOrKey)[ \t]*:[ \t]*""" + _LITERAL)
_WHOLE_LITERAL = re.compile(
    r"\s*(?:b(?=[\"']))?" + _WRAPPER + _LITERAL + r"(?:\.(?:getBytes|encode|to\w+)\([^()]*\)|,[^()]*|\)|\s)*"
)

# ---------------------------------------------------------------------------------------------------------------------
# Judging a value
# ---------------------------------------------------------------------------------------------------------------------

_REFERENCE = re.compile(
    r"""(?ix) \$\{ | \{\{ | \$\( | \#\{ | %\( | <% | %[sdv]\b | \$\w+\$ | \{\w*\}
    | ^(?: \$ | @ | & | \*\w | \*{4} | !\w | % | \\ | \{ | \[ | \( | / | \./ | \.\./ | ~/ | https?: | file: | classpath: | arn: | vault: | ssm: | op:// | secretsmanager
    | projects/ | env[:.(] | process\. | os\. | ENC[(\[] | kms: | data: | ref\+ | secretref | var\. | local\. | module\. | self\. | this\. | config\. | settings\. )"""
)
_FILE = re.compile(
    r"(?i)[\w./\\-]+\.(?:pem|key|crt|cer|p12|pfx|jks|json|ya?ml|txt|env|properties|js|ts|py|rb|php|html?)"
)
_HASHED = re.compile(r"\{\w+\}|[$]?(?:2[aby]|argon2\w*|pbkdf2\w*|scrypt|sha\d+|md5|5|6)[$:]", re.I)
_CODE = re.compile(
    r"[\w.]+\.[\w.]+:[\w.]+|[A-Za-z_$][\w$]*(?:(?:\.|->|::|\?\.)[A-Za-z_$][\w$]*)+[(;,)]*|[A-Za-z_$][\w$.]*\(.*|[A-Za-z_$][\w$]*[;,)]+"
)
# A name for something else: a field, a header, an environment variable or a type. Hyphens join words of a chosen key.
_IDENTIFIER = re.compile(
    r"(?!(?i:my|super|top|very)_)(?:_?[A-Za-z]+\d?(?:_*[_./:][A-Za-z]+\d?)+|[Xx]-[A-Za-z-]+|--.*|\w+\[.*|.*/|[A-Z]+\(.*)"
)
_PLACEHOLDER = re.compile(
    r"(?ix) your | placeholder | \bexample | example\b | sample | replace | insert[_-] | <.*> | \.\.\. | x{4,} | \*{3} | redacted | todo\b | fixme | lorem | abcdefgh | 0123456789"
    r" | (?:^|[_\W]) (?:goes|put|enter|set|add)[_\W] (?:.*[_\W])?here | EXAMPLEKEY | EXAMPLE$ | dummy | fake | notreal | not[_-]a[_-]real"
)
_WEAK_MARK = re.compile(
    r"(?ix) change | (?:^|[_\W\d]) (?:test|tests|testing|mock|foo|bar|foobar|demo|dev|local|localhost|development|none|null|empty|unused|insecure|unsafe|credential)"
    r" (?:$|[_\W\d]) | ^test | ^pass(?:word|wd)?\d{0,4}$ | test\d*$ | ^sk_test_ | ^rk_test_"
)
_WEAK_WORDS = frozenset(
    "password passwd pass pwd secret token key apikey api_key admin administrator root user username guest postgres mysql "
    "mongo mongodb mariadb redis rabbitmq minio minioadmin elastic keycloak sa string value default changeme qwerty letmein "
    "welcome abc abcd abcdef password1 password12 password123 passw0rd p@ssw0rd p@ssword pa55word secret123 test123 optional required "
    "supersecret mysecret topsecret mypassword verysecret".split()
)


def _simple(value: str) -> bool:
    """Repeated characters or a plain sequence such as 123456."""
    low = value.lower()
    return len(set(low)) <= 2 or any(
        low in run for run in ("0123456789" * 7, "abcdefghijklmnopqrstuvwxyz0123456789", "9876543210")
    )


def _judge(value: str, kind: str, *, used: bool, quoted: bool, config: bool) -> bool | None:
    """True for a credential, False for a likely test or placeholder value, None when it is no literal credential.

    ``used`` marks a value the code itself applies: a fallback or the key argument of a call. A guessable word is then
    the weakness and not a placeholder.
    """
    if len(value) < 4 or _REFERENCE.search(value) or credential_literal_is_public(value) and "|" not in value[1:]:
        return False if re.fullmatch(r"<[^<>]+>", value) else None
    if _HASHED.match(value) or _FILE.fullmatch(value) or _IDENTIFIER.fullmatch(value):
        return None
    if re.search(r"\s", value):
        # A sentence is a message or label. Session keys such as 'keyboard cat' are used as they stand.
        return True if used and len(value.split()) <= 3 else None
    if not quoted and _CODE.fullmatch(value):
        return None
    if _PLACEHOLDER.search(value) or _simple(value):
        return False
    if used:
        return True
    if value.lower() in _WEAK_WORDS or _WEAK_MARK.search(value):
        return False
    digits = any(char.isdigit() for char in value)
    if kind in (TOKEN, API_KEY):
        # These are issued, not chosen: a short or purely alphabetic value names something, such as a header or a storage key.
        varied = sum(char.isdigit() for char in value) >= 3 or len(value) >= 24
        return True if digits and varied and len(value) >= 16 and len(set(value)) >= 8 else None
    if re.fullmatch(r"[A-Za-z]+", value):
        # One word may be a label or a field name; in a configuration file it is the value.
        if kind == PASSWORD and config and len(value) >= 6:
            return True
        return True if len(value) >= 20 and len(set(value)) >= 10 else None if value[0].isupper() else False
    if not digits and re.fullmatch(r"[A-Za-z]+(?:[_.:/-][A-Za-z]+)+", value) and not (kind == PASSWORD and config):
        # `db-credentials` names a stored secret; `super-secret-key` as a signing key is the key.
        return (
            True
            if kind == SECRET
            and quoted
            and re.search("(?i)secret|key", value)
            and value.count("-") + value.count("_") >= 2
            else None
        )
    return True


# ---------------------------------------------------------------------------------------------------------------------
# Search
# ---------------------------------------------------------------------------------------------------------------------


def _kind_of(name: str) -> str | None:
    bare = re.sub(r"(?i)[_-]?(?:prod|production|dev|staging|default|value|\d{1,2})$", "", name)
    if _NOT_A_CREDENTIAL.search(bare):
        return None
    return next((kind for kind, words in _KIND if words.search(bare)), SECRET if bare.lower() == "key" else None)


def _named(text: str, config: bool) -> Iterator[tuple[int, str, str, str, bool, bool]]:
    """(position, kind, value, name, used, quoted) of every value that stands beside a credential name."""
    rules = [(_ASSIGNED, False), (_PAIR, False), (_SETTER, False), (_XML_ATTRIBUTES, False), (_SECTION_JSON, False)]
    rules += [(_FALLBACK, True), (_FALLBACK_CALL, True)]
    bare = [(_XML_ELEMENT, False), (_FALLBACK_REFERENCE, True)]
    if config:
        bare += [(_CONFIG_LINE, False), (_NAME_VALUE, False), (_SECTION_YAML, False)]
    for quoted, group in ((True, rules), (False, bare)):
        for rule, used in group:
            for match in rule.finditer(text):
                if kind := _kind_of(match["name"]):
                    # The fallback of a token or API key is often a marker such as "none"; it has to look issued.
                    yield (
                        match.start("value"),
                        kind,
                        match["value"],
                        match["name"],
                        used and kind in (PASSWORD, SECRET),
                        quoted,
                    )


def _split(text: str) -> list[tuple[int, str]]:
    """The arguments of a call with their offsets; brackets and strings keep their commas."""
    parts, depth, start, quote, at = [], 0, 0, "", 0
    while at < len(text):
        char = text[at]
        if quote:
            at += char == "\\"
            quote = "" if char == quote else quote
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append((start, text[start:at]))
            start = at + 1
        at += 1
    return [*parts, (start, text[start:])]


def _call_end(text: str, opening: int) -> int:
    """The end of the call's arguments, looked for in a bounded part of the file."""
    return call_end(text[opening : opening + _CALL_LENGTH], 0) - 1 + opening


def _arguments(text: str) -> Iterator[tuple[int, str]]:
    """Literal keys passed straight into a call, such as `cookieParser('…')`."""
    for call in _KEY_CALLS.finditer(text):
        end = _call_end(text, call.end() - 1)
        place = next(index for index, group in enumerate(("first", "second", "third")) if call[group])
        arguments = _split(text[call.end() : end])
        if len(arguments) > place and (literal := _WHOLE_LITERAL.fullmatch(arguments[place][1])):
            yield call.end() + arguments[place][0] + literal.start("value"), literal["value"]
    for call in _SESSION.finditer(text):
        for match in _SESSION_KEY.finditer(text, call.end(), _call_end(text, text.index("(", call.start()))):
            yield match.start("value"), match["value"]


_SECRET_MANIFEST = re.compile(r"(?m)^kind:[ \t]*[\"']?Secret[\"']?[ \t]*\r?$")
_SECRET_DATA = re.compile(r"(?m)^(data|stringData):[ \t]*\r?\n((?:[ \t]+[^\n]*(?:\n|\Z)|[ \t]*\r?\n)+)")
_SECRET_ENTRY = re.compile(r"""(?m)^[ \t]+["']?([\w.-]+)["']?:[ \t]*["']?([^\s"'|>#][^\s"']*)""")
_NOT_SECRET_ENTRY = re.compile(
    r"(?i)user(?:name)?$|email$|host(?:name)?$|port$|\.crt$|ca$|database$|db_?name$|url$|region$|endpoint$|namespace$"
)


def _manifest(text: str) -> Iterator[tuple[int, str, str, str]]:
    """Entries of Kubernetes Secret manifests, whose names need not say credential: position, name, value, plain."""
    start = 0
    for part in re.split(r"(?m)^---.*$", text):
        at = text.index(part, start) if part else start
        start = at + len(part)
        if not _SECRET_MANIFEST.search(part):
            continue
        for block in _SECRET_DATA.finditer(part):
            for entry in _SECRET_ENTRY.finditer(part, block.start(2), block.end(2)):
                name, value = entry[1], entry[2]
                plain = value
                if block[1] == "data":
                    try:
                        plain = base64.b64decode(value, validate=True).decode("utf-8").strip()
                    except (binascii.Error, ValueError):
                        continue
                if not _NOT_SECRET_ENTRY.search(name):
                    yield at + entry.start(2), name, value, plain


def _search(path: str, text: str, relevant: str) -> Iterator[tuple[int, str, str, str, bool | None]]:
    """(position, kind, value, name, verdict) of every candidate; the first at a line is the most specific.

    ``relevant`` is ``text`` with some lines blank, so a line and column in it lead back to the same place.
    """
    where = PurePosixPath(path)
    starts = [0, *accumulate(len(row) + 1 for row in text.split("\n"))]

    def place(position: int) -> int:
        return starts[relevant.count("\n", 0, position)] + position - relevant.rfind("\n", 0, position) - 1

    document = where.suffix.lower() in _DOCUMENT or bool(_DOCUMENT_NAMES.fullmatch(where.name))
    if "PRIVATE KEY-----" in text:
        for match in _PEM.finditer(text):
            yield match.start(), PRIVATE_KEY, match[0], _assigned_name(text, match.start()), not document
    google = not _PUBLIC_GOOGLE.search(text)
    for match in _PROVIDER.finditer(relevant):
        if match[0].startswith("AIza") and not google:
            continue
        fixed = not (_PLACEHOLDER.search(match[0]) or re.match("[sr]k_test_", match[0]) or len(set(match[0][8:])) < 6)
        yield place(match.start()), PROVIDER_TOKEN, match[0], _assigned_name(relevant, match.start()), fixed
    if document:
        return  # Instructions show names and example values; only a token's own format counts there.
    config = _is_config(where)
    for match in _URL.finditer(relevant):
        verdict = _judge(match[3], PASSWORD, used=False, quoted=True, config=True)
        if verdict and (match[2] == match[3] or _LOCAL.fullmatch(match[4]) or _NAMED_PASSWORD.search(match[3])):
            verdict = False
        yield place(match.start(3)), CONNECTION, match[3], _assigned_name(relevant, match.start()), verdict
    for match in _CONNECTION.finditer(relevant):
        begin, end = relevant.rfind("\n", 0, match.start()) + 1, relevant.find("\n", match.end())
        if _CONNECTION_CONTEXT.search(relevant[begin : end if end >= 0 else len(relevant)]):
            verdict = _judge(match[1], PASSWORD, used=False, quoted=True, config=True)
            yield place(match.start(1)), CONNECTION, match[1], _assigned_name(relevant, match.start()), verdict
    if config and "Secret" in text:
        for at, name, value, plain in _manifest(text):
            verdict = _judge(plain, PASSWORD, used=False, quoted=True, config=True)
            yield at, _kind_of(name) or SECRET, value, name, verdict
    for at, value in _arguments(text):
        yield at, SECRET, value, "", _judge(value, SECRET, used=True, quoted=True, config=False)
    for at, kind, value, name, used, quoted in _named(relevant, config):
        if value.startswith("AIza"):
            continue  # Judged above by its format.
        verdict = _judge(value, kind, used=used, quoted=quoted, config=config)
        yield place(at), kind, value, name, verdict and not _TEST_NAME.search(name)


def _assigned_name(text: str, position: int) -> str:
    """The variable or key the value belongs to, to recognise it where a finding cites its use."""
    before = text[max(text.rfind("\n", 0, position) + 1, position - 200) : position]
    match = re.search(r"""([A-Za-z_$][\w$]{3,})["']?[ \t]*(?::[ \t]*\w+[ \t]*)?[=:][^=:]*$""", before)
    return match[1] if match else ""


_CLUES = (
    "pass", "pwd", "secret", "token", "key", "jwt", "hmac", "auth", "sign", "cookie", "session", "crypt", "://", "value", "bearer",
    "akia", "asia", "ghp_", "gho_", "ghs_", "ghr_", "ghu_", "github_pat_", "xox", "sk_", "sk-", "rk_", "glpat-", "npm_", "pypi-", "sg.", "dckr_", "hvs.", "aiza",
)  # fmt: skip
_LONG_LINE = 2000
_CALL_LENGTH = 4000
_TRIPLE = re.compile(r"""(?P<before>[^\n]*?)[rRbBuUfF]{0,2}(?P<mark>\"{3}|'{3})(?:.*?)(?P=mark)""", re.S)
_COMMENT = re.compile(r"(?i)[ \t]*(?:.*\bexamples?\b|//|#|\*|/\*|<!--|--[ \t]|;|>>>|\$ )")


def _relevant(text: str) -> str:
    """The text with every line blank that cannot matter. Line numbers stay the same.

    A line this long is generated; its fragments resemble assignments.
    """
    lines, low = text.split("\n"), text.lower()
    starts = [0, *accumulate(len(line) + 1 for line in low.split("\n"))]
    kept = [""] * len(lines)
    for clue in _CLUES:
        at = low.find(clue)
        while at >= 0:
            number = bisect_right(starts, at) - 1
            if len(lines[number]) <= _LONG_LINE:
                kept[number] = lines[number]
            at = low.find(clue, starts[number + 1])
    return "\n".join(kept)


def _prose(path: str, text: str) -> tuple[set[int], set[int]]:
    """Lines of comments and other embedded text, and those of them that are documentation strings or tests.

    A value there is usually an example of how something is called.
    """
    embedded = {number for number, line in enumerate(text.split("\n"), 1) if _COMMENT.match(line)}
    documentation: set[int] = set()
    if path.endswith((".py", ".pyi")):
        for match in _TRIPLE.finditer(text):
            first = text.count("\n", 0, match.start("mark")) + 1
            lines = range(first, first + text.count("\n", match.start("mark"), match.end()) + 1)
            if len(lines) > 1:
                embedded.update(lines)
                if not match["before"].strip():
                    documentation.update(lines)
    if path.endswith(".rs") and (tests := text.find("#[cfg(test)]")) >= 0:
        # Rust keeps a module's tests at the end of its file.
        lines = range(text.count("\n", 0, tests) + 1, text.count("\n") + 2)
        embedded.update(lines)
        documentation.update(lines)
    return embedded, documentation


def _credentials(path: str, text: str) -> tuple[list[tuple[int, Hit]], set[int]]:
    """Every credential of a file with the position of its value, and the lines of the values left out."""
    low = text.lower()
    if not any(clue in low for clue in _CLUES):
        return [], set()
    hits: list[tuple[int, Hit]] = []
    left_out: set[int] = set()
    embedded = documentation = None
    ci = bool(_PIPELINE.search(path))
    for at, kind, value, name, verdict in _search(path, text, _relevant(text)):
        if verdict is None:
            continue
        line = text.count("\n", 0, at) + 1
        if verdict:
            if embedded is None:
                embedded, documentation = _prose(path, text)
            by_format = kind in (PRIVATE_KEY, PROVIDER_TOKEN)
            # The password of a pipeline's own database ends with the job.
            verdict = line not in (documentation if by_format else embedded) and not (ci and kind == PASSWORD)
        if verdict:
            hits.append((at, Hit(line, kind, value, re.split(r"[.:]", name)[-1] if name else "")))
        else:
            left_out.add(line)
    return hits, left_out


def find(path: str, text: str) -> tuple[list[Hit], int]:
    """The credentials in one file, one per line, and the number of places left out as test or placeholder values."""
    found, left_out = _credentials(path, text)
    hits: dict[int, Hit] = {}
    for _, hit in found:
        hits.setdefault(hit.line, hit)
    return [hits[line] for line in sorted(hits)], len(left_out - hits.keys())


def distinctive(value: str) -> bool:
    """Whether a value can be replaced wherever it stands; a short word would take ordinary text with it."""
    return len(value) >= 12 and any(char.isdigit() for char in value) and any(char.isalpha() for char in value)


def hide(path: str, text: str) -> tuple[str, list[str]]:
    """Mask the credentials of a file at their place, and distinctive ones everywhere in it; also return those.

    It follows the general masking of model input, which works without the file's context and misses some of the
    values found here. Lines keep their numbers.
    """
    found, _ = _credentials(path, text)
    everywhere = {hit.value for _, hit in found if hit.kind != PRIVATE_KEY and distinctive(hit.value)}
    for at, value in sorted({(at, hit.value) for at, hit in found if hit.kind != PRIVATE_KEY}, reverse=True):
        if text.startswith(value, at):
            text = f"{text[:at]}**** ({len(value)} chars){text[at + len(value) :]}"
    for value in sorted(everywhere, key=len, reverse=True):
        text = text.replace(value, f"**** ({len(value)} chars)")
    return text, sorted(everywhere)


def _text(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return None
    return None if "\0" in text else text


def _sources(repo) -> Iterator[tuple[str, str | None, bool]]:
    """(path, text, captured) of every file to search; a text of None could not be read.

    The capture leaves out files named like credentials, such as `.env`, so that no model sees them. They are read
    here, because they are the first place to look.
    """
    from runtime.multi_repo_scope import ScopeError, _read

    for path, data in sorted(repo.files.items()):
        yield path, data.decode("utf-8", "replace"), True
    for row in repo.exclusions:
        if row["reason"] == "sensitive-name":
            try:
                yield row["path"], _text(_read(repo.root, row["path"])), False
            except ScopeError:
                yield row["path"], None, False


def check_repository(repo) -> dict:
    """Rows with file, line and kind, plus what later steps need to recognise the same credential."""
    rows, unread, files, left_out = [], [], 0, 0
    by_value: dict[str, int] = {}
    for path, text, captured in _sources(repo):
        name = PurePosixPath(path)
        test = bool(_TEST_PATH.search(path))
        if name.suffix.lower() in _NOT_READ or name.name in _LOCKFILES or _TEXTS.search(path):
            continue
        if not test and is_excluded(path):
            continue
        if text is None:
            unread.append(path)
            continue
        files += 1
        hits, skipped = find(path, text)
        left_out += skipped + (len(hits) if test else 0)
        if test:
            continue
        lines = text.split("\n") if hits else []
        for hit in hits:
            rows.append(
                {
                    "path": path,
                    "line": hit.line,
                    "kind": hit.kind,
                    "captured": captured,
                    "credential": by_value.setdefault(hit.value, len(by_value)),
                    "near": set(range(max(1, hit.line - 1), hit.line + hit.value.count("\n") + 2)),
                    "uses": _uses(hit, lines),
                }
            )
    return {"files": files, "rows": rows, "left_out": left_out, "unread": unread}


def _uses(hit: Hit, lines: list[str]) -> set[int]:
    """The lines of the file that use the credential by its name, where a finding about it can be anchored."""
    # A bare `password` or `secret` names many things in one file.
    if len(hit.name) < 5 or re.fullmatch(rf"(?i){_KEYWORD}", hit.name):
        return set()
    named = re.compile(rf"(?<![\w$]){re.escape(hit.name)}(?![\w$])")
    return {number for number, line in enumerate(lines, 1) if named.search(line)}


def check(scope, names) -> dict:
    """The credentials of an assessment; `model.secret_finding.add` turns them into the report block and the finding."""
    files, rows, left_out, unread = 0, [], 0, []
    offset = 0
    for repo in scope.repositories:
        result = check_repository(repo)
        files += result["files"]
        left_out += result["left_out"]
        qualify: Callable[[str], str] = lambda path, rid=repo.repository_id: names.qualify(rid, path)
        unread += [qualify(path) for path in result["unread"]]
        rows += [{**r, "path": qualify(r["path"]), "credential": r["credential"] + offset} for r in result["rows"]]
        offset = max((r["credential"] + 1 for r in rows), default=0)
    return {"files": files, "rows": rows, "left_out": left_out, "unread": unread}


def outcome(found: Mapping) -> tuple[str, str]:
    """The symbol and text of the start checks on the console."""
    left = f" · {found['left_out']} likely test or placeholder values left out" if found["left_out"] else ""
    if number := len(found["rows"]):
        return "⚠", f"stored at {number} place{'' if number == 1 else 's'} in the source{left}"
    return "✓", f"none found by the fixed rules in {found['files']} files{left}"
