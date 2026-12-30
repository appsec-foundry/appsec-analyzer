"""Remove recognized credentials from model data before serialization or provider dispatch."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from functools import cached_property
from threading import RLock
from urllib.parse import unquote

from validators.secret_scan import credential_literal_forms, credential_literal_is_public, scan_text

REDACTED = "[REDACTED]"
# Bound matching work for source-controlled collections of distinct credentials.
MAX_VALUES = 2048
MAX_VALUE_BYTES = 256 * 1024
# A value learned from data that is shorter than this is masked only where it
# stands as a whole token, not inside a longer word: a password such as
# ``admin`` or ``object`` must not mask ``administrator`` or block an
# instruction or schema that uses the word. Longer values, configured
# credentials and values whose context needs it match anywhere.
WHOLE_TOKEN_BELOW = 16
# Text that already stands for a removed value; a known value inside it is no copy.
_MARKERS = r"\[REDACTED(?: secret value)?\]|\[PEM PRIVATE KEY — REDACTED\]|\*+ \(\d+ chars\)"
_MARKER = re.compile(_MARKERS)
# A credential name ends in a keyword that starts the name, follows "_" or "-",
# or starts a camelCase part such as ``dbPassword`` or ``adminApiKey``.
_CAMEL_CASE_PART = r"(?-i:(?<=[a-z0-9])(?=[A-Z]))"
_CREDENTIAL_FIELDS = re.compile(
    r"(?:^|[_-]|" + _CAMEL_CASE_PART + r")"
    r"(?:password|passwd|pwd|passphrase|client[_-]?secret|private[_-]?key|api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|"
    r"token|access[_-]?token|refresh[_-]?token|auth[_-]?token)$",
    re.I,
)
_PROVIDER_PATTERN = re.compile(r"(?<![\w-])(?:sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{16,})")
_HTTP_AUTH = re.compile(r"""(?i)\bauthorization["']?[ \t]*[:=][ \t]*["']?(?:basic|bearer)[ \t]+([a-z0-9._~+/=-]+)""")
_URL_PASSWORD = re.compile(r"""(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@"'<>]*:([^/\s@"'<>]+)@""")
_QUOTED = re.compile(
    r"""(?ix)(?:\b|(?<=_)|""" + _CAMEL_CASE_PART + r""")"""
    r"""(?:password|passwd|pwd|passphrase|secret(?:[_-]?key)?|private[_-]?key|api[_-]?key|access[_-]?key|token)"""
    r"""["']?[ \t]*[=:][ \t]*(?P<q>["'])(?P<value>(?:\\[^\n]|(?!(?P=q))[^\\\n])*)(?P=q)"""
)
# The same values the report scanner finds, also short ones and ones with spaces.
_LITERAL_FORMS = credential_literal_forms(r"""[^"'\n\\]""", 4)
# A quoted interpolation is a reference, not the value supplied at runtime.
_INTERPOLATION = re.compile(r"\$\{[^{}\n]+\}")
_BARE_ASSIGNMENT = re.compile(
    r"""(?ix)(?:\b|(?<=_))(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|bearer|token|auth)"""
    r"""[ \t]*[=:][ \t]*([^\s"'`]+)"""
)
_PROVIDER_TOKENS = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "OPENAI_API_KEY",
    "LITELLM_API_KEY",
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "APPSEC_GATEWAY_API_KEY",
    "APPSEC_GIT_TOKEN",
    "GIT_TOKEN",
    "GITLAB_TOKEN",
    "COPILOT_GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
)


def _mask(raw: str, source: bool) -> str:
    marker = REDACTED
    if source:
        marker = "[PEM PRIVATE KEY — REDACTED]" if raw.startswith("-----BEGIN ") else f"**** ({len(raw)} chars)"
    return marker + "\n" * raw.count("\n")


# Characters a loose detector reads as one unquoted value: secret_scan's
# generic value class without "=", which separates a name from its value.
_TOKEN_CHAR = r"[A-Za-z0-9_+/.!@#$%?-]"
_MASK_RUN = re.compile(rf"(?:{_TOKEN_CHAR}*(?:{_MARKERS}))+{_TOKEN_CHAR}*")


def _mask_remainders(text: str, source: bool, public: frozenset[str] | set[str] = frozenset()) -> str:
    """Mask a detected value that touches a marker together with the marker.

    A known value replaced inside a longer token leaves the token's rest beside
    its marker: ``"umami_…"`` becomes ``"**** (6 chars)…"`` and
    ``internals.newPassword`` becomes ``internals.**** (11 chars)``. A detector
    reads such a rest as a new secret, whether or not its match reaches into the
    marker. Each run of token characters and markers that holds a detected value
    is masked as one, so a rest that is itself secret is never kept and a second
    pass changes nothing. A rest that still shows after three rounds stays for
    the checks that withhold the call.
    """
    marker = "****" if source else REDACTED
    for _ in range(3):
        found = {value for value in detected_values(text) if not _marker(value) and value not in public}
        if not found:
            break
        runs = [m for m in _MASK_RUN.finditer(text) if any(v in m[0] for v in found)]
        partial = {value for value in found if _MARKER.search(value)}
        if not runs and not partial:
            break
        for m in reversed(runs):
            text = text[: m.start()] + marker + "\n" * m[0].count("\n") + text[m.end() :]
        for value in sorted(partial, key=len, reverse=True):
            text = text.replace(value, marker + "\n" * value.count("\n"))
    return text


def _marker(value: str) -> bool:
    return value in (REDACTED, "[REDACTED secret value]", "[PEM PRIVATE KEY — REDACTED]") or bool(
        re.fullmatch(r"\*+(?: \(\d+ chars\))?", value)
    )


class ModelSecretError(ValueError):
    def __init__(self):
        super().__init__(
            "Model input still contained a known or detected secret value, or could not be checked for secrets; "
            "the request was withheld"
        )


class FramedPrompt(str):
    """A prompt whose framing, its text without data values, `ModelSecrets.frame` recorded."""

    framing: str
    # The state of the known values the data was masked with; see `ModelSecrets.request`.
    known: tuple[int, int]


# One backslash escape of a JSON string; source literals use the same ones and more.
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S)
_CONTROL = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}
# A shorter decoded form, such as a lone quote, is ordinary text and no copy of a secret.
_MIN_DECODED = 4


def _unescaped(text: str) -> str:
    """`text` with its backslash escapes decoded, as a reader of the JSON or the literal sees it."""
    if "\\" not in text:
        return text
    return _ESCAPE.sub(lambda m: chr(int(m[1], 16)) if m[1] else _CONTROL.get(m[2], m[2]), text)


def _blank(data):
    """`data` with every string value emptied; keys and other values stay."""
    if isinstance(data, str):
        return ""
    if isinstance(data, dict):
        return {key: _blank(item) for key, item in data.items()}
    if isinstance(data, (list, tuple)):
        return [_blank(item) for item in data]
    return data


def _strings(data):
    if isinstance(data, str):
        yield data
    elif isinstance(data, (tuple, list)):
        for item in data:
            yield from _strings(item)
    elif isinstance(data, dict):
        for key, item in data.items():
            yield str(key)
            yield from _strings(item)


def _fields(data):
    if isinstance(data, dict):
        for key, item in data.items():
            if str(key).lower() == "authorization" and isinstance(item, str):
                yield from (match[1] for match in _HTTP_AUTH.finditer("Authorization: " + item))
            if _CREDENTIAL_FIELDS.search(str(key)) and isinstance(item, (int, float)) and not isinstance(item, bool):
                raise ModelSecretError()
            if isinstance(item, str) and _CREDENTIAL_FIELDS.search(str(key)) and item and not _marker(item):
                yield item
            else:
                yield from _fields(item)
    elif isinstance(data, (list, tuple)):
        for item in data:
            yield from _fields(item)


def detected_values(text: str):
    """The secret values the detectors find in `text`; a blank match, such as a test's password ' ' or '\\t', is none."""
    return (value for value in _detections(text) if _unescaped(value).strip())


def _detections(text: str):
    yield from (match[1] for match in _HTTP_AUTH.finditer(text))
    for match in _URL_PASSWORD.finditer(text):
        if not _marker(match[1]):
            yield match[1]
            yield unquote(match[1])
    for match in _PROVIDER_PATTERN.finditer(text):
        yield match[0]
    for match in _QUOTED.finditer(text):
        value = match["value"]
        # Embedded snippets in prose include query parameters and tiny example
        # inputs. Structured fields and standalone assignments also cover short literals.
        line_prefix = text[text.rfind("\n", 0, match.start()) + 1 : match.start()].strip()
        standalone = line_prefix in ("", "const", "let", "var", "export", "val")
        if value and (standalone or len(value) >= 8) and not _marker(value) and not _INTERPOLATION.fullmatch(value):
            yield value
            # Other text can hold the value the literal stands for, without its escapes.
            decoded = _unescaped(value)
            if decoded != value and len(decoded) >= _MIN_DECODED and re.search(r"\w", decoded):
                yield decoded
    for form in _LITERAL_FORMS:
        for match in form.finditer(text):
            value = match["val"]
            if not _marker(value) and not credential_literal_is_public(value):
                yield value
    assignment_prefixes = set()
    for hit in scan_text(text):
        if not hit.value:
            raise ModelSecretError()
        yield hit.value
        if hit.pattern == "generic_credential_assignment":
            assignment_prefixes.add(hit.value)
        if hit.pattern == "pem_private_key":
            # A copied private key body is still reusable without its PEM delimiters.
            parts = re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", re.sub(r"\\+[rn]", "\n", hit.value))
            yield from parts
            if parts:
                yield "".join(parts)
    if assignment_prefixes:
        # The report scanner can stop at punctuation inside an unquoted
        # password. Replace the whole token, including any such suffix.
        for match in _BARE_ASSIGNMENT.finditer(text):
            value = match[1]
            prefix = re.match(r"[A-Za-z0-9_+/=.!@#$%?-]+", value)
            if prefix and prefix[0].rstrip(".,") in assignment_prefixes:
                yield value
    # Quoted JSON keys and escaped JSON string values lose their relationship in a text-only scan.
    if text.lstrip().startswith(("{", "[")):
        try:
            document = json.loads(text)
        except ValueError:
            return
        yield from _fields(document)
        for item in _strings(document):
            yield from (hit.value for hit in scan_text(item) if hit.value)
            yield from (match[0] for match in _PROVIDER_PATTERN.finditer(item))


# Words Analyzer builds its own identifiers from: `_id(kind, …)` gives
# `component-<hash>`, `interface-<hash>` and so on, and `external` is the
# endpoint outside the inventory. A value learned from source that equals one
# was masked inside every such ID, so the model could not name a component
# (2026-12-07 strapi: `auth = component 'Authentication' {` in a LikeC4 model).
# The word stands in every prompt anyway, so masking it protects nothing.
ANALYZER_WORDS = frozenset(
    {
        "asset",
        "batch",
        "build-and-deployment",
        "candidate",
        "component",
        "connection",
        "ext",
        "external",
        "external-ingress",
        "group",
        "identity-or-privilege-transition",
        "interface",
    }
)


def quoted_from(quote: str, line: str, secrets: ModelSecrets | None) -> bool:
    """Whether `quote` is an exact part of a source line as stored or as the model was shown it.

    Stored source is masked file by file; a prompt also masks every value learned
    anywhere in the scope. A quotation copied from the prompt then holds
    ``[REDACTED]`` where the stored line still has the word, so a check against
    the stored line alone rejected a faithful quote. Both views are exact: a
    marker matches only where masking put it.
    """
    if quote in line:
        return True
    if secrets is None:
        return False
    try:
        return quote in secrets.text(line)
    except ModelSecretError:
        return False


class ModelSecrets:
    """An in-memory set for one source snapshot or request. Never serialize it."""

    def __init__(self, values: Iterable[str] = ()):
        self._lock = RLock()
        self.values: set[str] = set()
        # Credentials given at construction, such as provider tokens from the
        # environment, and values that must match anywhere, not only as a token.
        self.credentials: set[str] = set()
        self._anywhere: set[str] = set()
        self._bytes = 0
        self._uncheckable = False
        # Values never learned from source: words of Analyzer's own structure, and
        # the names of the repositories, which every prompt names. A credential given
        # at construction is still masked.
        self.public: set[str] = set(ANALYZER_WORDS)
        self.add(values, credentials=True)

    def make_public(self, values: Iterable[str]) -> None:
        """Never learn these values from source; a learned one is dropped again."""
        with self._lock:
            values = {value for value in values if value and value.strip()}
            self.public |= values
            dropped = (self.values & values) - self.credentials
            if dropped:
                self.values -= dropped
                self._anywhere -= dropped
                self._invalidate()

    @classmethod
    def configured(cls, extra_env: str | None = None):
        names = (*_PROVIDER_TOKENS, os.environ.get("APPSEC_GIT_TOKEN_ENV"), extra_env)
        return cls(os.environ[name] for name in names if name and os.environ.get(name))

    def add(self, values, *, credentials=False):
        with self._lock:
            self._add(values, credentials)

    def merge(self, other: ModelSecrets):
        """Add another set's values and keep which of them are credentials."""
        with other._lock:
            credentials, learned = set(other.credentials), other.values - other.credentials
            anywhere = set(other._anywhere)
        with self._lock:
            self.public |= other.public
            self._add(sorted(credentials), True)
            self._add(sorted(learned - self.public), False)
            if anywhere - self._anywhere:
                self._anywhere |= anywhere & self.values
                self._invalidate()

    def _add(self, values, credentials=False):
        if self._uncheckable:
            raise ModelSecretError()
        for value in values:
            # A blank value, such as a test's password ' ', is no secret. Masked, it
            # would replace every space or tab of every model input.
            if not value or not value.strip():
                continue
            if not credentials and value in self.public:
                continue
            if value in self.values:
                if credentials and value not in self.credentials:
                    self.credentials.add(value)
                    self._anywhere.add(value)
                    self._invalidate()
                continue
            self._bytes += len(value.encode())
            if len(self.values) >= MAX_VALUES or self._bytes > MAX_VALUE_BYTES:
                self._uncheckable = True
                raise ModelSecretError()
            self.values.add(value)
            if credentials:
                self.credentials.add(value)
                self._anywhere.add(value)
            self._invalidate()

    def _invalidate(self):
        self.__dict__.pop("pattern", None)
        self.__dict__.pop("_strong", None)

    def _piece(self, value: str) -> str:
        piece = re.escape(value)
        if value in self._anywhere or len(value) >= WHOLE_TOKEN_BELOW:
            return piece
        if re.match(r"\w", value):
            piece = r"(?<!\w)" + piece
        if re.search(r"\w$", value):
            piece += r"(?!\w)"
        return piece

    @cached_property
    def pattern(self):
        """Known values, after the redaction markers so that a value inside a marker is left alone.

        A known value that begins with a marker and continues past it comes first: behind
        the marker it could never be replaced, so the check could never finish.
        """
        if self.values:
            ordered = sorted(self.values, key=lambda value: (-len(value), value))
            leading = [value for value in ordered if (start := _MARKER.match(value)) and start.end() < len(value)]
            lead = "(?P<lead>" + "|".join(map(self._piece, leading)) + ")|" if leading else ""
            return re.compile(lead + f"(?P<marker>{_MARKERS})|(?P<value>" + "|".join(map(self._piece, ordered)) + ")")
        return None

    @staticmethod
    def _value(match: re.Match) -> str | None:
        """The known value a match of `pattern` found; None for a redaction marker."""
        lead = match.groupdict().get("lead")
        return lead if lead is not None else match["value"]

    def _found(self, text: str) -> bool:
        return self.pattern is not None and any(self._value(m) is not None for m in self.pattern.finditer(text))

    def _counts(self, text: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        if self.pattern is not None:
            for m in self.pattern.finditer(text):
                if (value := self._value(m)) is not None:
                    counts[value] = counts.get(value, 0) + 1
        return counts

    def trusted(self) -> ModelSecrets:
        """The check for Analyzer's own text: instructions, schemas and prompt framing.

        That text comes from the installed package, not from analyzed data, so a
        short value learned from data that it happens to contain, such as a
        password ``object`` next to a schema's ``"type": "object"``, discloses
        nothing. Credentials, long learned values and every value the detectors
        recognize in the text itself still stop the call.
        """
        with self._lock:
            guard = ModelSecrets(self.credentials)
            guard.public |= self.public
            guard._add(sorted(v for v in self.values if len(v) >= WHOLE_TOKEN_BELOW))
        return guard

    def learn(self, data):
        try:
            self.add(_fields(data))
            for value in _strings(data):
                self.add(detected_values(value))
        except Exception:
            with self._lock:
                self._uncheckable = True
            raise ModelSecretError() from None

    def text(self, value, *, source=False):
        if self.pattern is None:
            return value
        replaced = False

        def replacement(match):
            nonlocal replaced
            raw = self._value(match)
            if raw is None:
                return match[0]
            replaced = True
            return _mask(raw, source)

        result = self.pattern.sub(replacement, value)
        if replaced:
            result = _mask_remainders(result, source, self.public)
        if self._found(result):
            raise ModelSecretError()
        return result

    @cached_property
    def _strong(self):
        strong = [v for v in self.values if v in self._anywhere or len(v) >= WHOLE_TOKEN_BELOW]
        return re.compile("|".join(map(re.escape, sorted(strong, key=len, reverse=True)))) if strong else None

    def _unsafe_key(self, key: str) -> bool:
        """Whether a key cannot be sent: masking cannot change a key without breaking the structure.

        Keys name the structure, mostly in Analyzer's own vocabulary such as
        ``context`` or ``path``. A short learned value that equals such a word
        is no copy of a secret; a key holding a credential, a long known value or
        a value the detectors find in the key itself is.
        """
        if self._strong is not None and self._strong.search(key):
            return True
        return any(not _marker(value) and value not in self.public for value in detected_values(key))

    def clean(self, data):
        if isinstance(data, str):
            return self.text(data)
        if isinstance(data, dict):
            if any(self._unsafe_key(str(key)) for key in data):
                raise ModelSecretError()
            return {key: self.clean(item) for key, item in data.items()}
        if isinstance(data, (list, tuple)):
            return [self.clean(item) for item in data]
        return data

    def protect(self, data):
        with self._lock:
            return self._protect(data)

    def _protect(self, data):
        self.learn(data)
        if not self.values:
            return data
        for attempt in range(2):
            clean = self.clean(data)
            # Keep the trust boundary closed even when escaping/decoding a structured
            # literal made an exact replacement impossible.
            left = set()
            for value in _strings(clean):
                left.update(v for v in detected_values(value) if v != REDACTED and v not in self.public)
                if "\\" in value and value.lstrip().startswith(("{", "[")):
                    try:
                        document = json.loads(value)
                    except ValueError:
                        continue
                    if any(self._found(item) for item in _strings(document)):
                        raise ModelSecretError()
            if not left:
                return clean
            # A value found in its context but kept as part of a longer token,
            # such as ``abc`` in ``Bearer abc_def``, is masked wherever it occurs.
            if attempt or not left <= self.values or left <= self._anywhere:
                raise ModelSecretError()
            self._anywhere |= left
            self._invalidate()
        raise ModelSecretError()

    def require_clean(self, data):
        if self.protect(data) != data:
            raise ModelSecretError()

    def require_trusted(self, data):
        """Check Analyzer's own text after learning from the data sent with it; see `trusted`."""
        self.trusted().require_clean(data)

    def frame(self, data, render, *, project=None):
        """Protect `data`, render the prompt from it, and record the prompt's framing.

        `render` turns the cleaned data into the prompt text. Rendering the same
        data with every string value emptied gives the framing alone. The request
        check then treats a known value as copied from data only when the prompt
        holds it more often than its framing does.
        """
        with self._lock:
            clean = self.protect(data)
            known = self._state()
        if project is not None:
            clean = project(data, clean)
        prompt = render(clean)
        skeleton = str(render(_blank(clean)))
        if type(prompt) is str:
            prompt = FramedPrompt(prompt)
        prompt.framing = skeleton
        prompt.known = known
        return prompt

    def check_request(self, system, prompt, schema):
        # Instructions and schemas define the contract. Withhold the call if masking
        # would change them. Preserve prompt subclasses carrying provider cache blocks.
        blocks = getattr(prompt, "blocks", None)
        if blocks is not None and "".join(blocks) != str(prompt):
            raise ModelSecretError()
        framing = getattr(prompt, "framing", None)
        if not isinstance(framing, str):
            # Without a record of its framing, all of the prompt counts as data.
            self.require_clean(str(prompt))
            self.require_trusted([system, schema])
            return
        text = str(prompt)
        # Detections run on Analyzer's own text, including the framing, as a whole; the data
        # strings were protected one by one in frame. In the joined prompt a quote left open on
        # one source line would otherwise pair with a quote lines later. Known values in the
        # data are counted below.
        self.require_trusted([system, schema, framing])
        # Compare what the model reads, not its JSON spelling: a line break before "one" is written
        # as a backslash and "none", which is no copy of a known value "none".
        with self._lock:
            sent, own = self._counts(_unescaped(text)), self._counts(_unescaped(framing))
        if any(count > own.get(value, 0) for value, count in sent.items()):
            raise ModelSecretError()

    def request(self, build):
        """The checked ``(system, prompt, schema)`` that `build` returns.

        Jobs that run at the same time share this set. A value another job learns
        between building a prompt and checking it would stand unmasked in the prompt
        and withhold a call that masking makes safe. Building and checking therefore
        see one state of the set. `build` can itself teach a value after it rendered
        the prompt; the request is then built once more, with that value masked.
        """
        with self._lock:
            for _ in range(2):
                request = build()
                known = self._state()
                try:
                    self.check_request(*request)
                    return request
                except ModelSecretError:
                    built = getattr(request[1], "known", None)
                    if self._uncheckable or built is None or built == known:
                        raise
        raise ModelSecretError()

    def _state(self) -> tuple[int, int]:
        """Changes whenever a value is added or matched more widely; both sets only grow during a run."""
        return len(self.values), len(self._anywhere)

    def invoke(self, transport, system, prompt, schema, timeout_s, should_stop):
        self.check_request(system, prompt, schema)
        return transport.invoke(system, prompt, schema, timeout_s, should_stop)
