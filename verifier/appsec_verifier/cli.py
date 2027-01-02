"""appsec-verifier — command-line entry point (VER-071, VER-072, VER-073, VER-074, VER-075, VER-076).

`scope`, `check` (VER-091), `export`, `analyze-run` and `runs` (VER-064) run offline (no network, no model
calls). `verify` contacts the target through an agent only when model access is configured;
otherwise it reports every selected finding not-attempted. Before the first
finding it runs the pre-flight checks of VER-032, one fixed model test included;
`preflight` runs them alone, shows the test plan, and verifies nothing (preflight.py). Called with an
assessment and no command, it starts the guided run of guided.py (VER-031),
which asks only for the `verify` settings without a default and then runs `verify`. See
docs/specification.md for the full design.
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import os
import re
import shutil
import sys
import textwrap
import time
from collections import ChainMap, Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .auth.accounts import FROM_TARGET
from .invocation import as_called, called_as
from .limits import DEFAULT_PARALLEL, MAX_PARALLEL, SUBSCRIPTION_PARALLEL, Limits, RunBudget
from .loader import AssessmentError, left_out_context, plans_from, read_assessment, repository_labels, select
from .preflight import (
    Check,
    check_accounts,
    check_identities,
    check_source,
    check_target,
    confirm_authorization,
    failed,
    generation_test,
    printable,
    proxy_for,
    render,
)
from .problem import report_hint, unexpected_error
from .progress import RunProgress, duration, short_model, spent_text
from .scope import ScopeGuard
from .static_evidence import (
    ATTRIBUTION,
    CODE_STANDS,
    CONTRADICTED_IN_CODE,
    CONTRADICTED_LABEL,
    CONTRADICTED_REASON,
    IN_CODE,
    NO_RESULT,
    WEAKNESS_IN_CODE,
    WEAKNESS_LABEL,
    code_no_result,
    contradicted_no_result,
    no_runtime_result,
    note_static_evidence,
    review_reason,
)
from .static_evidence import LABEL as IN_CODE_LABEL
from .term_style import Style, break_path, columns, is_terminal, logo, trim_break
from .verify import build_annotations, run_verification, write_reports
from .verify.effort import short_reason
from .verify.report import annotate_assessment, checked_verdict, read_report, review_flags, write_text_atomically
from .verify.supporting import SUPPORTING, explanation
from .version_info import REPOSITORY_FILES, resource_root, version_string

EXIT_OK = 0
EXIT_ERROR = 1              # an unexpected error ended the command
EXIT_BLOCKED = 2            # run could not start (bad input, unconfirmed, etc.)
EXIT_LIMIT = 3              # a limit stopped at least one finding
EXIT_INTERRUPTED = 130      # Ctrl-C; a verify run still writes what it found so far


def _csv(value: str | None) -> set[str] | None:
    if not value:
        return None
    return {v.strip() for v in value.split(",") if v.strip()}


def _select(args: argparse.Namespace, plans):
    """Apply the selection options of `args` (VER-026)."""
    from .planning import category_order, dependency_order, leave_out, severity_order

    filters = dict(
        categories=_csv(args.category),
        classes=_csv(args.cls),
        severities=_csv(args.severity),
        min_severity=args.min_severity,
        cwes={c.upper() for c in (_csv(args.cwe) or set())} or None,
        ids=_csv(args.only),
    )
    selected = leave_out(select(plans, **filters), named=filters["ids"], test_all=getattr(args, "test_all", False))
    return dependency_order(category_order(severity_order(selected)))


# ── console layout, as in AppSec Analyzer ───────────────────────────────────

_logo_shown = False
_SEVERITIES = ("critical", "high", "medium", "low")
# Facts whose value leads in a colour of its own; the others are bold.
_FACT_ROLES = {"Assessment": "accent", "Target": "accent", "Base URL": "accent", "Report": "accent",
               "Data": "accent", "Action log": "accent", "Annotated": "accent", "Profile": "agent",
               "Model": "agent"}


def _title(st: Style, mode: str) -> list[str]:
    """The logo on a terminal, once per process; otherwise `▶ AppSec Verifier · mode · version`."""
    global _logo_shown
    if st.enabled and not _logo_shown:
        _logo_shown = True
        # Started as `appsec-analyzer verify`, the name above already says `verify`.
        detail = [version_string(), *([] if called_as().endswith(f" {mode}") else [mode])]
        return [*logo(st, " · ".join(detail), columns() - 1), ""]
    return [st(f"▶ AppSec Verifier · {mode} · {version_string()}", "bold")]


def _facts(st: Style, rows: list[tuple], *, sep: str = ":", width: int = 11) -> list[str]:
    """Rows as `  Key        : value`. A row is (key, value) or (key, value, role);
    the value up to ` (` takes the role, the rest is muted. A value given as
    [(text, role), …] is joined with ` · `, or with the row's third part; a role
    "" adds no colour. On a terminal a long value wraps
    under its own column, a list between its parts; a path or URL is never
    split there, so it can be copied. Where output is no terminal, as in a CI
    log, a path too long for a row breaks after a separator instead: the viewer
    would break it back at column 0. Values pass `printable` before they are
    coloured. `sep` stands after each key, in a column at least `width` wide."""
    width = max([width, *(len(row[0]) + len(sep) for row in rows)])
    fit = columns() - 1 - (2 + width + len(sep) + 1) if st.enabled else 0
    paint = lambda text, role: st(text, role) if role else text  # noqa: E731
    lines = []
    for key, value, *given in rows:
        role = given[0] if given and given[0] is not None else _FACT_ROLES.get(key, "bold")
        label = st(f"{key:<{width}}{sep}", "muted")
        if isinstance(value, list):
            joiner = given[0] if given else " · "
            rows: list[list[str]] = [[]]
            used = 0
            for text, part_role in value:
                text = printable(text)
                if rows[-1] and fit > 20 and used + len(joiner) + len(text) > fit:
                    rows.append([])
                used = (used + len(joiner) if rows[-1] else 0) + len(text)
                rows[-1].append(paint(text, part_role))
            joined = [st(joiner, "muted").join(row) for row in rows]
            lines.append(f"  {label} {joined[0]}")
            lines += [f"  {'':<{width + len(sep)}} {row}" for row in joined[1:]]
            continue
        value = printable(value)
        if fit > 20 and not is_terminal(sys.stdout):
            # A broken path's pieces are joined by spaces here, so that what follows the path fills its last row.
            value = " ".join(piece for word in value.split(" ") for piece in (
                break_path(word, fit, fit) if len(word) > fit and "://" not in word else [word]))
        spans = _spans_whole(value, fit) if fit > 20 else [(0, len(value))]
        plain = value.find(" (")
        plain = len(value) if plain < 0 else plain
        for n, (a, b) in enumerate(spans):
            a, b = trim_break(value, a, b)
            lead = f"  {label} " if n == 0 else f"  {'':<{width + len(sep)}} "
            lines.append((lead + paint(value[a:min(b, plain)], role) + st(value[max(a, plain):b], "muted")).rstrip())
    return lines


def _severity_role(severity: str) -> str:
    return severity.lower() if severity.lower() in _SEVERITIES else "muted"


# ── assessment ──────────────────────────────────────────────────────────────


def _load_assessment(path: Path) -> tuple[dict | None, list, list[str]]:
    """(assessment, plans, []), or (None, [], why it cannot be used) (VER-005, VER-032)."""
    import yaml
    try:
        doc = read_assessment(path)
    except AssessmentError as exc:
        return None, [], exc.errors
    except (OSError, yaml.YAMLError) as exc:
        if path.suffix.lower() in (".md", ".markdown"):
            return None, [], [f"this is a Markdown report; give {path.with_suffix('.yaml').name} next to it"]
        return None, [], [f"cannot read it as YAML: {type(exc).__name__}"]
    except ValueError as exc:                       # not a mapping at the top level
        return None, [], [str(exc)]
    return doc, plans_from(doc), []


def report_exists(output) -> bool:
    """Whether the output directory already holds a report; only --overwrite replaces it."""
    return any((Path(output) / name).is_file()
               for name in ("verification.yaml", "verification.html", "verification.md"))


def _default_output(args, doc: dict, assessment: Path, target: str) -> Path:
    """Without --output (VER-058): a new run directory of the assessment's project, or with --resume the newest
    run there whose report is for this assessment and target (VER-037), if there is one."""
    from .run_dirs import data_base, latest_run, new_run, project_name

    project = data_base() / project_name(doc)
    if project.is_symlink():
        raise OSError("refusing a linked project directory")
    if args.resume:
        from .verify.report import resume_problems
        from .verify.runner import _sha256

        sha = _sha256(assessment)

        def fits(path: Path) -> bool:
            report, errors = read_report(path)
            return not errors and not resume_problems(report, sha, target)

        found = latest_run(project, fits)
        if found:
            return found
    return new_run(project)


def _blocked(headline: str, details=(), fix: str | None = None, *, contacted: bool = False) -> int:
    """Why a run cannot go on, shown the same way everywhere on standard error: what is wrong, the
    details, what to do, and, unless something was contacted, that nothing was. Exit 2."""
    sys.stdout.flush()                  # after the settings and the test plan, also when both go to one log
    st = Style.for_stream(sys.stderr)
    lines = ["", st(f"✗ {printable(headline)}", "critical", "bold"), *(f"  - {printable(d)}" for d in details)]
    if fix:
        lines.append(f"  → {fix}")
    if not contacted:
        lines.append(st("  Nothing was contacted.", "muted"))
    print("\n".join(lines), file=sys.stderr)
    return EXIT_BLOCKED


def _assessment_summary(doc: dict) -> str:
    """Project and date from the assessment's meta block, to tell it is the intended one."""
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    return " · ".join(printable(meta[k])[:60] for k in ("project", "generated") if meta.get(k))


# ── scope ─────────────────────────────────────────────────────────────────────


def _load_yaml(path: Path) -> dict:
    import yaml
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _validate_scope(scope: dict) -> list[str]:
    """Validate against schemas/scope.schema.yaml with jsonschema when present,
    else a minimal required-key check so the command still works."""
    schema = _load_yaml(resource_root() / "schemas" / "scope.schema.yaml")
    try:
        from jsonschema.validators import validator_for

        cls = validator_for(schema)
        cls.check_schema(schema)
        errors = [f"{'/'.join(map(str, e.path))}: {e.message}" for e in cls(schema).iter_errors(scope)]
    except ModuleNotFoundError:
        errors = [f"missing required field: {k}" for k in schema.get("required", []) if k not in scope]
    from .scope.guard import parse_network

    networks = scope.get("networks") if isinstance(scope, dict) else None
    if isinstance(networks, list):
        errors += [f"networks: {n!r} is not an IP network (CIDR)" for n in networks if parse_network(n) is None]
    if not errors:
        for check in scope.get("session_checks", []):
            url = (
                check["path"]
                if "://" in check["path"]
                else scope["base_url"].rstrip("/") + "/" + check["path"].lstrip("/")
            )
            if not ScopeGuard(scope).authorize(url, "target").allowed:
                errors.append("session_checks: a cookie observation is outside the target scope")
        guard = ScopeGuard(scope)
        from .tools.http import same_origin

        for key, paths in (("auth_checks", ("login_path", "path")), ("access_policies", ("path",))):
            declarations = scope.get(key, [])
            seen = set()
            for item in declarations:
                identity = (item["finding_id"], item.get("login_path", item["path"]), item.get("method", "GET"))
                if identity in seen:
                    errors.append(f"{key}: duplicate declaration for the same finding and request")
                seen.add(identity)
                for field in paths:
                    url = scope["base_url"].rstrip("/") + "/" + item[field].lstrip("/")
                    if not guard.authorize(url, "target").allowed or not same_origin(url, scope["base_url"]):
                        errors.append(f"{key}: declared request is outside the target scope")
                if key == "access_policies" and set(item["allowed_roles"]) & set(item["denied_roles"]):
                    errors.append("access_policies: allowed and denied roles must be disjoint")
        requests = [r["request"] for r in scope.get("access_rules", [])]
        if len(requests) != len(set(requests)):
            errors.append("access_rules: one rule per request")
        for request in requests:
            url = scope["base_url"].rstrip("/") + "/" + request.partition(" ")[2].lstrip("/")
            if not guard.authorize(url, "target").allowed or not same_origin(url, scope["base_url"]):
                errors.append(f"access_rules: {request} is outside the target scope")
        resources = scope.get("test_resources", [])
        ids = [r["id"] for r in resources]
        if len(ids) != len(set(ids)):
            errors.append("test_resources: ids must be unique")
        for r in resources:
            if "json" in r and "form" in r:
                errors.append("test_resources: choose either json or form for the request body")
            if set(r["allowed_roles"]) & set(r["denied_roles"]):
                errors.append("test_resources: allowed and denied roles must be disjoint")
            if (
                not ScopeGuard(scope)
                .authorize(
                    r["path"] if "://" in r["path"] else scope["base_url"].rstrip("/") + "/" + r["path"].lstrip("/"),
                    "target",
                )
                .allowed
            ):
                errors.append("test_resources: a resource is outside the target scope")
    return errors


def _read_scope(path: Path) -> tuple[dict | None, list[str]]:
    """The scope file and why it is not valid; a file that cannot be read is an error, not an exception."""
    import yaml
    try:
        scope = _load_yaml(path)
    except (OSError, yaml.YAMLError) as exc:
        return None, [f"cannot read it: {type(exc).__name__}"]
    if not isinstance(scope, dict):
        return None, ["it is not a mapping"]
    return scope, _validate_scope(scope)


def url_scope(url: str | None) -> tuple[dict | None, list[str]]:
    """Without a scope file, the scope of the target URL alone (VER-001): its scheme, host and port, the
    whole host; writes only with --allow-intrusive (VER-030). It lasts for this run, so it has no window and
    no owner. The URL comes from the operator, never from the assessment (VER-004)."""
    from urllib.parse import urlsplit

    if not url:
        return None, ["a target URL is required; it is never taken from the assessment"]
    if printable(url) != url or any(c.isspace() for c in url):
        return None, ["the URL contains spaces or control characters"]
    try:
        parts = urlsplit(url)
        scheme, host = parts.scheme.lower(), parts.hostname
    except ValueError:
        scheme, host = "", None
    if scheme not in ("http", "https") or not host:
        return None, ["enter an absolute http or https URL with a host, e.g. https://app.test.example.com"]
    if parts.username is not None or parts.password is not None:
        return None, ["leave credentials out of the URL; test identities take theirs from environment variables"]
    scope = {"schema_version": 1, "base_url": url, "schemes": [scheme]}
    decision = ScopeGuard(scope).authorize(url, "target")
    return (scope, []) if decision.allowed else (None, [printable(decision.reason)])


def cmd_scope(args: argparse.Namespace) -> int:
    scope, errors = _read_scope(Path(args.scope))
    if errors:
        print("scope file is invalid:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return EXIT_BLOCKED
    window = scope.get("window", {})
    guard = ScopeGuard(scope)
    win = guard.within_window()
    forbidden = scope.get("allow_state_change") is False
    rows = [
        ("Base URL", str(scope.get("base_url"))),
        ("Hosts", ", ".join(scope.get("hosts", []) or [scope.get("base_url", "")])),
        ("Ports", ", ".join(map(str, scope.get("ports", []) or []))),
        ("Networks", ", ".join(map(str, scope.get("networks", []) or []))
         or "— (public addresses, and hosts named by IP or as localhost)"),
        ("Path prefixes", ", ".join(scope.get("path_prefixes", []) or ["/"])),
        ("Window", f"{window.get('from')} → {window.get('until')} ({'open now' if win.allowed else 'not open now'})",
         "ok" if win.allowed else "critical"),
        ("Owner", str((scope.get("owner") or {}).get("name"))),
        ("State change", "forbidden" if forbidden else "with --allow-intrusive", "ok" if forbidden else "warn"),
        ("Auth hosts", ", ".join(scope.get("auth_hosts", []) or ["—"])),
        ("Proxy", (scope.get("proxy") or {}).get("url") or "—"),
    ]
    st = Style.for_stream(sys.stdout)
    print("\n".join([*_title(st, "scope"), *_facts(st, rows)]))
    if args.target:
        d = guard.authorize(args.target, "target")
        verdict = st("INSIDE scope", "ok") if d.allowed else st(f"OUT OF SCOPE — {printable(d.reason)}", "critical")
        print(f"\ntarget {printable(args.target)}: {verdict}")
        if not d.allowed:
            return EXIT_BLOCKED
    print("\n" + st("scope only — nothing was contacted.", "muted"))
    return EXIT_OK


# ── verify ────────────────────────────────────────────────────────────────────

_IDENTITY_ENDPOINTS = ("login_url", "token_url", "authorize_url", "device_url", "issuer")


def _check_identities(path: str | None, guard: ScopeGuard, env, *, interactive: bool = False,
                      secrets: dict | None = None, ask_secret=None, doc: dict | None = None
                      ) -> tuple[list[dict], list[str]]:
    """Load the identities file (or take `doc`) and check it before anything is contacted
    (VER-016, VER-025, VER-028, VER-040): schema-valid, every `*_env` variable set, each
    authentication endpoint allowed by the scope for authentication, each
    `target_origin` inside the scope, each `check_url` inside the scope on an
    identity that has credentials (VER-032), each login program found, and a
    sign-in that needs a person only in an interactive run. With `ask_secret`
    (an interactive run) a variable that is not set is asked for hidden once and
    kept in `secrets`, never in the environment. Errors name variables, never values."""
    from .auth.interactive import _loopback
    from .auth.sessions import INTERACTIVE_METHODS, AuthError, header_problem

    if not path and doc is None:
        return [], []
    import yaml
    from jsonschema.validators import validator_for

    if doc is None:
        try:
            doc = _load_yaml(Path(path))
        except (OSError, yaml.YAMLError) as exc:
            return [], [f"cannot read the identities file: {type(exc).__name__}"]
    schema = _load_yaml(resource_root() / "schemas" / "identities.schema.yaml")
    validator = validator_for(schema)(schema)
    errors = [f"{'/'.join(map(str, e.path)) or 'file'}: {e.message}" for e in validator.iter_errors(doc)]
    if errors:
        return [], errors
    identities = doc["identities"]
    roles = [i["role"] for i in identities]
    errors += [f"role {r!r} is defined more than once" for r in sorted({r for r in roles if roles.count(r) > 1})]
    base_dir = Path(path).parent if path else Path.cwd()
    asked: set[str] = set()
    for ident in identities:
        role, method, auth = ident["role"], ident["method"], ident.get("auth") or {}
        if method in INTERACTIVE_METHODS:
            if not interactive:
                errors.append(f"{role}: {method} needs a person to sign in; a run without a terminal can use "
                              "a login program (method command) or client credentials instead")
            if auth.get("username_env") or auth.get("password_env"):
                errors.append(f"{role}: {method} signs in in your browser; remove username_env and password_env")
            try:
                _loopback(auth.get("redirect_uri"))
            except AuthError as exc:
                errors.append(f"{role}: {exc}")
        named = [(key, name) for key, name in auth.items() if key.endswith("_env") and isinstance(name, str) and name]
        named += [(f"headers_env {header}", name) for header, name in (auth.get("headers_env") or {}).items()]
        for key, name in named:
            if env.get(name) or (secrets or {}).get(name):
                continue
            if ask_secret is not None and name not in asked:
                asked.add(name)
                value = ask_secret(f"{role}: {name} ({key}) is not set; enter its value (hidden): ")
                if value:
                    secrets[name] = value
                    continue
            errors.append(f"{role}: environment variable {name} ({key}) is not set")
        for header in auth.get("headers_env") or {}:
            if problem := header_problem(header):
                errors.append(f"{role}: {problem}")
        errors += [f"{role}: {key} applies only to method form" for key in ("token_cookie", "token_field")
                   if key in auth and method != "form"]
        if method == "command":
            errors += [f"{role}: {problem}" for name in auth.get("headers") or [] if (problem := header_problem(name))]
            program = auth["command"][0]
            found = (base_dir / program).is_file() if "/" in program else shutil.which(program, path=env.get("PATH"))
            if not found:
                errors.append(f"{role}: login program {program!r} not found")
        for key in _IDENTITY_ENDPOINTS:
            decision = guard.authorize(auth[key], "auth") if auth.get(key) else None
            if decision is not None and not decision.allowed:
                errors.append(f"{role}: {key} is refused for authentication: {decision.reason}")
        if auth.get("target_origin") and not guard.origin_allowed(auth["target_origin"]):
            errors.append(f"{role}: target_origin is outside the scope")
        if auth.get("check_url"):
            decision = guard.authorize(auth["check_url"], "target")
            if ident["method"] == "none":
                errors.append(f"{role}: check_url needs an identity with credentials, not method none")
            elif not decision.allowed:
                errors.append(f"{role}: check_url is outside the scope: {decision.reason}")
    return identities, errors


def _prepare_accounts(args, doc: dict, scope: dict, guard: ScopeGuard, target: str, secrets: dict, env,
                      interactive: bool, *, passwords: bool = True
                      ) -> tuple[list[dict], dict | None, ScopeGuard, list[str]]:
    """VER-041: the identities for --account and --admin-account, the login endpoint they sign in at, the
    guard (widened by a --login-url host when there is no scope file), and errors. User names go to `secrets`;
    a password not in its variable is asked hidden in an interactive run. Without `passwords` (an offline
    check) passwords are not needed yet. Contacts nothing."""
    from .auth.accounts import PRIVILEGED_ROLE, AccountError, account_identities, resolve_login_url

    normal, privileged =getattr(args, "account", None) or [], getattr(args, "admin_account", None) or []
    if not normal and not privileged:
        return [], None, guard, (["--login-url needs --account or --admin-account"]
                                 if getattr(args, "login_url", None) else [])
    if getattr(args, "identities", None):
        return [], None, guard, ["use either --identities or --account/--admin-account, not both"]
    try:
        login_url, source = resolve_login_url(args.login_url, doc, target)
        identities, users, pending = account_identities(normal, privileged, login_url)
    except AccountError as exc:
        return [], None, guard, [str(exc)]
    if len(set(users.values())) < len(users):
        return [], None, guard, ["the same user name is given twice; an access-control proof needs independent "
                                 "accounts (VER-010)"]
    decision = guard.authorize(login_url, "auth")
    if not decision.allowed:
        if args.scope:
            return [], None, guard, [f"the login endpoint is outside the scope: {decision.reason}; "
                                     "add its host to auth_hosts in the scope file"]
        parts = urlsplit(login_url)      # without a scope file, --login-url names a login host for this run
        port = parts.port or (443 if parts.scheme == "https" else 80)
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname     # an IPv6 address
        scope.setdefault("auth_hosts", []).append(f"{host}:{port}")
        if parts.scheme not in scope.setdefault("schemes", []):
            scope["schemes"].append(parts.scheme)
        guard = ScopeGuard(scope)
    secrets.update(users)
    errors = []
    for role, user, variable, named in pending:
        if env.get(variable) or not passwords:
            continue
        if interactive:
            value = _ask_secret(f"Password for {role} ({printable(user)}), hidden: ")
            if value:
                secrets[variable] = value
                continue
        errors.append(f"{role}: environment variable {named} is not set" if named else
                      f"{role}: no password; enter it in a terminal or name its variable with --account USER=VARIABLE")
    if errors:
        return [], None, guard, errors
    # Offline the passwords are not needed yet: the check sees a stand-in, never used to sign in.
    later = {} if passwords else {v: "asked when the run starts" for _, _, v, _ in pending if not env.get(v)}
    _, errors = _check_identities(None, guard, ChainMap(later, env), doc={"identities": identities})
    for ident in identities:          # after the schema check, which knows no such fields
        ident["privileged"] = ident["role"].startswith(f"{PRIVILEGED_ROLE}-")
        if source == FROM_TARGET:
            ident["auth"]["login_from_target"] = True
    return identities, {"url": login_url, "source": source}, guard, errors


def _accounts_note(identities: list[dict], login: dict | None, target: str | None = None) -> str | None:
    """The accounts and their login endpoint, for the settings shown before the confirmation (VER-002, VER-041);
    a login below the target is shown by its path."""
    if not login:
        return None
    roles = ", ".join(i["role"] + (" (privileged, read-only)" if i.get("privileged") else "") for i in identities)
    if login["source"] == FROM_TARGET:
        return f"{roles} · sign in at the login form the target URL leads to · {TOKEN_COOKIE_NOTE}"
    url, base = login["url"], (target or "").rstrip("/")
    if base and url.startswith(base + "/"):
        url = url[len(base):]
    return f"{roles} · sign in at POST {url} ({login['source']}) · {TOKEN_COOKIE_NOTE}"


TOKEN_COOKIE_NOTE = "a token the login returns is sent as Authorization header and as cookie"


def _token_cookie_note(identities: list[dict]) -> str | None:
    """The `form` identities of an identities file whose token also goes as a cookie, for the settings shown before
    the confirmation (VER-002, VER-028)."""
    roles = [i["role"] for i in identities
             if i.get("method") == "form" and (i.get("auth") or {}).get("token_cookie") is not False]
    return f"{', '.join(roles)}: {TOKEN_COOKIE_NOTE} (token_cookie: false sends the header only)" if roles else None


def _sign_in_accounts(sessions, identities: list[dict], login: dict, host, budget, doc: dict,
                      source_dir) -> list[Check]:
    """VER-041: one model call for the login field names, then each account signs in with at most two
    attempts; a pair that worked is used for the others. A login form found from the target URL names its own
    fields and needs no model call; the check names the page found. A failed login shows in the identity
    checks."""
    from .auth.accounts import AccountError, choose_fields, handler_of
    from .auth.sessions import AuthError
    from .preflight import _REQUEST_ERRORS

    found = login["source"] == FROM_TARGET
    if found:
        pairs = [("username", "password")]     # stand-ins: the form found names its own fields
    else:
        path = urlsplit(login["url"]).path
        handler = handler_of(doc, path) if login["source"] != "--login-url" else None
        excerpt = None
        if handler and source_dir:
            from .agent.source_reader import SourceAccessError, SourceReader

            try:
                reader = SourceReader(source_dir, sessions=sessions)
                excerpt = reader.read_window(handler[0], handler[1], context=15)["text"]
            except SourceAccessError:
                excerpt = None
        try:
            pairs = choose_fields(host, budget, sessions=sessions, endpoint=f"POST {path}",
                                  handler=f"{handler[0]}:{handler[1]}" if handler else None, excerpt=excerpt)
        except AccountError as exc:
            for ident in identities:      # no later login with field names the model did not choose
                sessions.refuse(ident["role"], "no login field names to sign in with")
            return [Check("Login fields", "fail", str(exc))]
    working, refused = None, []
    for ident in identities:
        try:
            working = sessions.sign_in_with_fields(ident["role"], [working] if working else pairs)
        except (AuthError, *_REQUEST_ERRORS):
            refused.append(ident["role"])       # the identity check names the cause; not tried again
    if found:
        page = next((i["auth"]["login_url"] for i in identities if i["role"] not in refused), None)
        where = f"login form found at {printable(urlsplit(page).path or '/')}" if page else \
            "the login form the target URL leads to"
        if not refused:
            return [Check("Login fields", "ok", f"{where}; {working[0]}/{working[1]} worked")]
        return [Check("Login fields", "fail", f"{where}; no session for {', '.join(refused)}. Give the login "
                                              "endpoint with --login-url, or use --identities")]
    shown = ", ".join(f"{u}/{p}" for u, p in pairs)
    if not refused:
        return [Check("Login fields", "ok", f"{shown} proposed by the model; {working[0]}/{working[1]} worked")]
    return [Check("Login fields", "fail", f"{shown} proposed by the model; no session for {', '.join(refused)}, "
                                          "see their lines below. A login the Verifier cannot perform needs "
                                          "--identities")]


def _identities_fix(errors: list[str]) -> str:
    """What to do about the identities errors shown, by their cause."""
    fixes = []
    if any("is not set" in e for e in errors):
        fixes.append("export the variables named above")
    if any("refused for authentication" in e or "outside the scope" in e for e in errors):
        fixes.append("name the login host as the target names it (e.g. localhost, not 127.0.0.1), or list it "
                     "in auth_hosts of a scope file")
    if not fixes:
        fixes.append("correct the identities file")
    return "; ".join(fixes) + ", or start without --identities"


def _ask_secret(prompt: str) -> str:
    """One value typed or pasted without echo; nothing at the end of input."""
    from .auth.paste import ask_hidden

    try:
        return ask_hidden(prompt)
    except EOFError:
        return ""


def _sessions(identities: list[dict], http, env, args, interactive: bool, target: str | None = None, *, scope=None):
    """The run's SessionManager: values from `env` (environment plus hidden input), sign-ins that need a
    person only in an interactive run, login programs started from the identities file's directory, HTML form
    logins checked against the target URL (VER-041)."""
    from .auth import SessionManager
    from .auth.interactive import LoginUI

    base_dir = Path(args.identities).parent if getattr(args, "identities", None) else None
    browser = None
    if any(i.get("method") == "browser" for i in identities):     # VER-069
        from .auth.browser_login import BrowserSignIn, proxy_settings

        browser = BrowserSignIn(target, proxy=proxy_settings(scope, env))
    sessions = SessionManager(identities, http, env=env, ui=LoginUI() if interactive else None, base_dir=base_dir,
                              target=target, browser=browser)
    password_var = ((scope or {}).get("proxy") or {}).get("password_env")
    if password_var and env.get(password_var):
        sessions.remember_secret(env[password_var], "proxy password")
    return sessions


def _login_programs(identities: list[dict]) -> str | None:
    """The login programs the run will start, for the settings shown before the confirmation (VER-040)."""
    from .auth.program import describe

    shown = [f"{i['role']}: {describe(i['auth'])}" for i in identities if i.get("method") == "command"]
    return (" · ".join(shown) + " (run with your rights, outside the scope and limits)") if shown else None


def _session_roles(args, sel, scope: dict, source=None) -> tuple[list[str], set]:
    """The roles a session from the operator's browser is taken for (VER-031, VER-069), and the selected
    access-control findings they let be tested: the roles the scope's test resources for those findings name
    (anonymous-only resources need none), or else the run's own accounts, one and in intrusive mode a second,
    where they let a finding be tested."""
    from .auth.accounts import NORMAL_ROLE

    intrusive = getattr(args, "allow_intrusive", False)
    selected = [p for p in sel if p.status == "dynamic" and p.cls == "access-control" and not p.left_out]
    resources = [r for r in scope.get("test_resources", []) if any(p.id == r.get("finding_id") for p in selected)]
    roles = sorted({str(r) for res in resources if not res.get("anonymous_only")
                    for r in [*res.get("allowed_roles", []), *res.get("denied_roles", [])]} - {"anonymous"})
    need = {r["finding_id"] for r in resources}
    if not roles:
        roles = [f"{NORMAL_ROLE}-{n}" for n in range(1, 3 if intrusive else 2)]
        need = {p.id for p in selected if _blocker(
            p, identities=[{"role": r} for r in roles], browser=None, listener=None, scope=scope,
            safe=not intrusive, source=source) is None}
    return roles, need


def _browser_identities(args, sel, scope: dict, source=None) -> list[dict]:
    """VER-069: one identity per role the browser sign-in is for; without a finding that needs accounts, one
    account, which the operator asked for with --browser-login."""
    roles, need = _session_roles(args, sel, scope, source)
    return [{"role": role, "method": "browser", "auth": {}} for role in (roles if need else roles[:1])]


def _browser_note(identities: list[dict]) -> str | None:
    """The browser sign-ins, for the settings shown before the confirmation (VER-002, VER-069)."""
    roles = [i["role"] for i in identities if i.get("method") == "browser"]
    if not roles:
        return None
    return (f"{', '.join(roles)} · after the confirmation you sign in yourself in a Chrome window the run opens; "
            "its requests, also when it renews a session, are your own, outside the scope, limits and safe mode")


def _browser_login_problem(args, interactive: bool) -> tuple[str, list[str], str] | None:
    """Why --browser-login cannot be used in this run, as (headline, details, fix), or None (VER-028, VER-069)."""
    from .auth.browser_login import unavailable

    if getattr(args, "identities", None) or getattr(args, "account", None) or getattr(args, "admin_account", None):
        return ("--browser-login cannot be combined with --identities, --account or --admin-account", [],
                "sign the accounts in either in the browser or with one of the other options")
    if not interactive:
        return ("The browser sign-in needs a person at this terminal", [],
                "start the run in a terminal without --non-interactive, or use an identities file with a login "
                "program (method command) or client credentials")
    if problem := unavailable():
        return ("The sign-in browser cannot open here", [problem],
                "use an identities file instead, e.g. with a session copied from your browser (method session)")
    return None


def _check_proxy(scope: dict, env) -> list[str]:
    """The declared proxy's URL and credential variables (VER-016, VER-029, VER-032).
    Without this, a missing variable would send no proxy credentials at all.
    Errors name variables, never values."""
    from urllib.parse import urlsplit

    proxy = scope.get("proxy") or {}
    if not proxy.get("url"):
        return []
    try:
        parts = urlsplit(proxy["url"])
        valid = parts.scheme in ("http", "https") and bool(parts.hostname) and (parts.port or 1) > 0
    except ValueError:
        valid = False
    if not valid:
        return ["proxy: url must be an http or https URL with a host and a valid port"]
    errors = []
    if parts.username or parts.password:
        errors.append("proxy: url must not contain credentials; name them with username_env and password_env")
    names = [proxy.get("username_env"), proxy.get("password_env")]
    if any(names) and not all(names):
        errors.append("proxy: username_env and password_env are needed together")
    errors += [f"proxy: environment variable {name} is not set" for name in names if name and not env.get(name)]
    return errors


# --claude-token-env (VER-077), as AppSec Analyzer's: a named variable replaces Claude CLI's token variables and login
# for the run. Claude CLI treats OAuth tokens and API keys differently, so each goes to its own variable.
CLAUDE_TOKEN_VARIABLES = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
_OAUTH_TOKEN_PREFIX = "sk-ant-oat"


def _variable_name(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", value):
        raise argparse.ArgumentTypeError("must be an environment variable name, not a token")
    return value


def _add_claude_token_option(group) -> None:
    group.add_argument(
        "--claude-token-env", metavar="NAME", type=_variable_name,
        help="environment variable holding the Claude API key or OAuth token for the claude profile (the name, "
             "never the token); replaces ANTHROPIC_API_KEY, CLAUDE_CODE_OAUTH_TOKEN and the Claude login for "
             "this run")


def _use_claude_token_variable(args: argparse.Namespace, environ=None) -> int | None:
    """Apply --claude-token-env before anything is contacted: the named token becomes the only Claude token
    variable, and the named variable itself leaves the environment, so no child process, such as a login
    program (VER-040), inherits it. Returns an exit code when the run cannot start, else None."""
    name = getattr(args, "claude_token_env", None)
    if not name:
        return None
    environ = os.environ if environ is None else environ
    if args.profile not in (None, "claude"):
        return _blocked(f"--claude-token-env applies only to the claude profile, not {args.profile}",
                        fix="leave out --claude-token-env, or use --profile claude")
    token = environ.get(name, "").strip()
    if not token:
        return _blocked(f"--claude-token-env {name} names an unset or empty environment variable",
                        fix=f"set {name} to the Claude API key or OAuth token, or leave out --claude-token-env")
    environ.pop(name, None)
    for variable in CLAUDE_TOKEN_VARIABLES:
        environ.pop(variable, None)
    environ["CLAUDE_CODE_OAUTH_TOKEN" if token.startswith(_OAUTH_TOKEN_PREFIX) else "ANTHROPIC_API_KEY"] = token
    return None


class ProfileError(Exception):
    """The model profile cannot be used for this run."""


def _build_planner_factory(args, environ=None, *, check_access: bool = True):
    """Resolve the model profile (--profile) into (planner factory, agent info),
    chosen as in AppSec Analyzer: without --profile an interactive run uses
    `claude`; a non-interactive run must name its profile. An API profile's model
    metadata is read once unless `check_access` is off (VER-032)."""
    from .agent import DEFAULT_PROFILE, PROFILES, SUBSCRIPTION_PROFILES, HostUnavailable
    from .agent.profiles import resolve

    profile = args.profile
    if profile is None:
        if args.non_interactive:
            raise ProfileError(f"--non-interactive needs an explicit --profile ({', '.join(PROFILES)})")
        profile = DEFAULT_PROFILE
    if profile in SUBSCRIPTION_PROFILES and args.cost_limit is not None:
        raise ProfileError(f"--cost-limit is not available with {profile}, which reports no cost; "
                           "bound the run with --max-calls and --max-duration")
    try:
        return resolve(profile, model=args.model, effort=getattr(args, "effort", None),
                       environ=os.environ if environ is None else environ, check_access=check_access)
    except HostUnavailable as exc:
        raise ProfileError(f"{profile}: {exc}") from exc


def cmd_verify(args: argparse.Namespace, invocation: str | None = None, default_yes: bool = False, *,
               secrets: dict | None = None, pasted: list[dict] | None = None) -> int:
    """Verify the selected findings. `invocation`, from the guided run, is the
    equivalent non-interactive command line, shown before the confirmation;
    `default_yes` is set by the guided run only, so Enter at its confirmation
    proceeds (VER-002). `secrets` holds values entered hidden and `pasted` the
    identities whose sessions were pasted, both from the guided run; they live
    only in this process (VER-016). With --console-log, what the run prints
    also goes to console.log in the output directory, once the run writes a
    report there. Without --output the run gets a directory of its own, which
    is removed again when the run wrote nothing into it (VER-058); while the
    run lasts, `held` keeps it marked as in progress (VER-064)."""
    fresh = args.output is None
    kept = _Kept()

    def run(console, held) -> int:
        try:
            return _verify(args, invocation, default_yes, secrets=secrets, pasted=pasted, console=console,
                           held=held, kept=kept)
        except BrokenPipeError:
            raise
        except Exception as exc:    # noqa: BLE001 - shown here, so that console.log holds the message too
            return _stopped_by_error(exc, kept)

    try:
        with contextlib.ExitStack() as held:
            if not args.console_log:
                return run(None, held)
            from .progress import console_log

            with console_log(plain=args.console_log == "plain") as console:
                return run(console, held)
    finally:
        if fresh and args.output:
            from .run_dirs import remove_if_empty

            remove_if_empty(Path(args.output))


@dataclass
class _Kept:
    """What a `verify` run can still save when an error in the Verifier ends it (VER-020, VER-063)."""

    out_dir: Path | None = None
    assessment: Path | None = None
    failures: object = None          # the run's FailureDebug
    existing: dict | None = None     # the report --resume continues
    doc: dict | None = None          # the results, once there are any
    saved: Path | None = None        # the verification.yaml that holds them


def _stopped_by_error(exc: Exception, kept: _Kept) -> int:
    """Save the error and the results so far, and say where. Nothing here replaces the run's own error."""
    rows = []
    if kept.failures is not None and kept.failures.record_run(exc):
        rows.append(("Debug file", f"{kept.failures.path} (private: the error with its traceback)"))
    if kept.saved is None and kept.doc is not None:
        path = kept.out_dir / "verification.yaml"
        try:
            from .verify import merge_reports

            source = _load_yaml(kept.assessment)
            doc = kept.doc if kept.existing is None else merge_reports(kept.existing, kept.doc)
            write_reports(note_static_evidence(doc, source), kept.out_dir, source)
            kept.saved = path
        except Exception as error:  # noqa: BLE001 - the results are written before the report is rendered
            if isinstance(error, OSError) or not _holds(path, kept.doc):
                print(f"the results so far could not be saved ({type(error).__name__})", file=sys.stderr)
            else:
                kept.saved = path
    if kept.saved is not None:
        rows.append(("Results so far", f"{kept.saved}; run the same command with --resume to continue"))
    sys.stdout.flush()
    print("\n" + "\n".join(printable(line) for line in unexpected_error(exc, rows).split("\n")), file=sys.stderr)
    return EXIT_ERROR


def _holds(path: Path, doc: dict) -> bool:
    """Whether the report at `path` is the one of `doc`'s run."""
    report, errors = read_report(path)
    return not errors and report["meta"].get("generated") == doc["meta"].get("generated")


def _verify(args: argparse.Namespace, invocation: str | None, default_yes: bool, *,
            secrets: dict | None, pasted: list[dict] | None, console, held: contextlib.ExitStack,
            kept: _Kept) -> int:
    assessment = Path(args.assessment)
    if not assessment.is_file():
        return _blocked(f"The assessment {assessment} was not found", fix="check the path given with --assessment")
    if args.scope:
        scope_path = Path(args.scope)
        scope, errors = _read_scope(scope_path)
        errors = errors or _check_proxy(scope, os.environ)
        if errors:
            return _blocked(
                f"The scope file {scope_path} cannot be used",
                errors,
                f"correct it; `{as_called('appsec-verifier')} scope --scope {scope_path}` checks it without a run",
            )
    else:
        scope_path = None
        scope, errors = url_scope(args.target)
        if errors:
            return _blocked(
                "The target URL cannot be used",
                errors,
                "give --url as http(s)://host[:port], or a scope file with --scope",
            )

    guard = ScopeGuard(scope)
    win = guard.within_window()
    if not win.allowed:
        return _blocked(
            "The scope's test window is not open now",
            [win.reason],
            "adjust window.from and window.until in the scope file",
        )
    target = args.target or scope.get("base_url")
    td = guard.authorize(target, "target")
    if not td.allowed:
        return _blocked(
            f"The target {target} is outside the scope",
            [td.reason],
            "use the scope's base_url, or add the target to the scope file",
        )

    doc, plans, errors = _load_assessment(assessment)
    if errors:
        return _blocked(f"The assessment {assessment} cannot be used", errors)
    sel = _select(args, plans)
    if not sel:
        return _blocked(
            "No finding matches the selection", fix="widen it with --min-severity, --category, --class or --only"
        )

    try:
        limits = Limits.load(
            {
                "cost_limit_usd": args.cost_limit,
                "max_requests": args.max_requests,
                "max_attempts": args.max_attempts,
                "max_calls": args.max_calls,
                "max_duration_s": args.max_duration,
                "rate_rps": args.rate,
            }
        )
    except ValueError as exc:
        return _blocked(
            "Invalid limits",
            [str(exc)],
            "check --cost-limit, --max-calls, --max-requests, --max-attempts, --max-duration and --rate",
        )
    parallel = getattr(args, "parallel", None)     # without --parallel the profile's default, below (VER-065)
    if parallel is not None and not 1 <= parallel <= MAX_PARALLEL:
        return _blocked("Invalid limits", [f"--parallel must be between 1 and {MAX_PARALLEL}, not {parallel}"],
                        "check --parallel")
    existing, resumed = None, None
    if args.output is None:
        try:
            args.output = str(_default_output(args, doc, assessment, target))
        except OSError as exc:
            return _blocked("The output directory cannot be created", [f"{exc.filename}: {type(exc).__name__}"],
                            "give a directory with --output")
    from .run_dirs import data_base, hold_run

    if Path(args.output).resolve().is_relative_to(data_base().resolve()):   # also a run named with --output
        try:
            Path(args.output).mkdir(mode=0o700, parents=True, exist_ok=True)
            held.enter_context(hold_run(Path(args.output)))
        except OSError as exc:
            return _blocked("The run directory cannot be locked", [str(exc)], "choose an idle run directory")
    from .output_files import check_destination
    out_dir = Path(args.output)
    try:
        for name in ("verification.yaml", "verification.html", "verification.md", "agent-log.jsonl", "console.log",
                     "evidence", "failed-findings.json", f"{assessment.stem}.annotated.md",
                     f"{assessment.stem}.annotated.yaml", f"{assessment.stem}.annotated.html"):
            check_destination(out_dir / name)
    except OSError as exc:
        return _blocked("Unsafe output directory", [str(exc)], "choose a directory without linked output files")
    existing_path = out_dir / "verification.yaml"
    if not args.resume and not args.overwrite and report_exists(args.output):
        return _blocked(
            f"There is already a report in {args.output}",
            fix="replace it with --overwrite, continue it with --resume, or write to another --output",
        )
    if args.resume and existing_path.is_file():  # checked now: the merge comes after the run
        from .verify.report import remaining_variants, resume_problems
        from .verify.runner import _sha256

        existing, errors = read_report(existing_path)
        errors = errors or resume_problems(existing, _sha256(assessment), target)
        if errors:
            return _blocked(
                f"The report {existing_path} cannot be continued with --resume",
                errors,
                "write to a new --output, or replace it with --overwrite instead of --resume",
            )
        todo = remaining_variants(sel, existing)
        if not any(p.status == "dynamic" and not p.left_out for p in todo):
            if not (out_dir / "verification.html").is_file():   # an error ended the run before the report (VER-020)
                paths = write_reports(existing, out_dir, _load_yaml(assessment))
                print(f"report written from the saved results: {paths['html']}", file=sys.stderr)
            print(
                f"nothing to resume: every selected finding has a verdict in {existing_path}; nothing was contacted.",
                file=sys.stderr,
            )
            return EXIT_OK
        resumed = f"continues {existing_path} · remaining variants are tested separately"
        # A finding left out now keeps what the continued report says about it (VER-026).
        reported = {r["finding_ref"]["id"] for r in existing["results"]}
        sel = [p for p in todo if not (p.left_out and p.id in reported)]
    from .planning import evidence_id, expand_variants

    sel = expand_variants(sel)
    auto_callback = _auto_callback(scope, target, sel)
    if auto_callback:
        guard = ScopeGuard(scope)   # so the listener is never a target
    safe = not args.allow_intrusive
    read_only = safe or args.read_only
    if not read_only and scope.get("allow_state_change") is False:   # an explicit no in the scope file wins
        return _blocked(
            "The scope file forbids write requests (allow_state_change: false)",
            fix="start without --allow-intrusive, add --read-only, or remove allow_state_change: false",
        )

    interactive = not args.non_interactive and _stdin_is_terminal()
    secrets = dict(secrets or {})
    env = ChainMap(secrets, os.environ)
    browser_login = getattr(args, "browser_login", False)
    if browser_login and (problem := _browser_login_problem(args, interactive)):     # before any password is asked
        return _blocked(*problem)
    account_ids, login, guard, account_errors = _prepare_accounts(args, doc, scope, guard, target, secrets, env,
                                                                  interactive)
    if account_errors:
        return _blocked("The accounts cannot be used", account_errors,
                        as_called("see --account, --admin-account and --login-url in `appsec-verifier verify --help`"))
    if login:
        identities, id_errors = account_ids, []
    elif browser_login:
        identities, id_errors = _browser_identities(args, sel, scope, args.source), []
    else:
        identities, id_errors = _check_identities(
            None if pasted else args.identities, guard, env, interactive=interactive, secrets=secrets,
            ask_secret=_ask_secret if interactive else None, doc={"identities": pasted} if pasted else None)
    if id_errors:
        return _blocked("The identities cannot be used", id_errors, _identities_fix(id_errors))
    if args.source and (bad := check_source(args.source, list(repository_labels(doc).values()))).status == "fail":
        return _blocked("The source checkout cannot be read", [bad.message],
                        "give --source a readable checkout of the application, or omit it")
    budget = RunBudget(limits)
    try:
        planner_factory, agent_info = _build_planner_factory(args)
    except ProfileError as exc:
        from .agent import PROFILES

        return _blocked(
            f"Model profile unavailable: {exc}", fix=f"choose another with --profile ({', '.join(PROFILES)})"
        )
    # As in AppSec Analyzer: costs on the console with API billing, in any mode with --show-costs.
    show_costs = args.show_costs or agent_info.get("api_billing", False)
    from .agent import SUBSCRIPTION_PROFILES, SourceReader, agent_registry
    from .tools import GuardedHttpClient
    from .tools.httpx_transport import transport_from_scope

    if parallel is None:
        parallel = SUBSCRIPTION_PARALLEL if agent_info["profile"] in SUBSCRIPTION_PROFILES else DEFAULT_PARALLEL

    from .scope import egress

    # Below the guard: no socket of this process reaches what the scope and the model profile do not name.
    egress_policy = held.enter_context(egress.armed(
        egress.EgressPolicy.from_scope(scope, agent_info.get("egress_hosts", ()), env)))
    http = GuardedHttpClient(guard, budget, transport_from_scope(scope))
    sessions = _sessions(identities, http, env, args, interactive, target, scope=scope)
    source = SourceReader(args.source, sessions=sessions) if args.source else None
    registry = agent_registry(planner_factory, max_steps=limits.max_attempts)
    browser, browser_note, browser_missing = _proof_browser(args, http, [p for p in sel if not p.left_out])
    listener, listener_note = _callback_listener(scope, [p for p in sel if not p.left_out], auto=auto_callback)
    candidates = [p for p in sel if p.status == "dynamic" and registry.get(p.cls)]
    contradicted = [p for p in candidates if p.left_out]        # VER-026
    probed = [p for p in candidates if not p.left_out]
    needs = {
        evidence_id(p): need
        for p in probed
        if (need := _blocker(p, identities=identities, browser=browser, listener=listener, scope=scope, safe=safe,
                             source=source))
    }
    blocked = {} if args.test_all else needs
    from .budget_prompt import can_prompt

    # VER-052: in a terminal, the test agent may ask for a write safe mode does not send; an explicit no
    # (--read-only, the scope) asks nothing. A finding whose named requests all write stays untested in safe mode.
    may_ask = safe and not args.read_only and scope.get("allow_state_change") is not False and can_prompt(interactive)
    skipped = {fid: reason for fid, (_, reason) in blocked.items()}
    skipped |= {evidence_id(p): f"{CONTRADICTED_REASON}: {p.contradicted_in_code}" for p in contradicted}
    contact = any(evidence_id(p) not in skipped for p in probed)
    parallel = max(1, min(parallel, len({p.id for p in probed if evidence_id(p) not in skipped})))  # those to test

    # VER-068: the newest checked confirmation of each finding variant to test, from earlier runs against this target.
    earlier, earlier_note = None, "not used (--no-earlier-hints)"
    if not getattr(args, "no_earlier_hints", False):
        from .run_dirs import project_name
        from .verify.earlier import earlier_confirmations, plan_key

        wanted = {k for p in probed if evidence_id(p) not in skipped and (k := plan_key(p))}
        try:
            earlier = earlier_confirmations(data_base() / project_name(doc), target, wanted=wanted,
                                            first=existing_path if existing is not None else None) if wanted else {}
        except OSError:
            earlier = {}
        hinted = {p.id for p in probed if evidence_id(p) not in skipped and plan_key(p) in earlier}
        earlier_note = f"an earlier confirmation to start from for {_count(len(hinted), 'finding')}" if hinted else None

    planning = contact and not getattr(args, "no_plan", False)      # VER-084
    summary = _assessment_summary(doc)
    st = Style.for_stream(sys.stdout)
    out = Path(args.output)
    report_note = resumed or ("replaces " if report_exists(args.output) else "") + str(out / "verification.html")
    notes = (
        ("Accounts", _accounts_note(identities, login, target)),
        ("Identities", None if login else _identities_note(identities, sel)),  # Accounts names the roles
        ("Login programs", _login_programs(identities)),
        ("Login token", None if login else _token_cookie_note(identities)),   # Accounts says it for --account
        ("Browser sign-in", _browser_note(identities)),
        # What the run loses stays here; what the browser lacks and how to add it, once: in the test plan if it
        # names the proof browser for a finding, else here.
        ("Browser", browser_note.replace(f" ({browser_missing})", "", 1)
         if browser_missing and any(need == "browser" for need, _ in blocked.values()) else browser_note),
        ("Callback", listener_note),
        ("Marker file", _marker_note(scope, sel)),
        ("Earlier runs", earlier_note),
        ("Run plan", "made by the model before the first test, one more model call (--no-plan turns it off)"
         if planning else "not made (--no-plan)" if contact else None),
        ("Report", report_note),
    )
    if not args.test_all:  # what is missing is said once, in the test plan
        notes = tuple(
            (k, v) for k, v in notes if not (v and v.startswith("unavailable") and v.endswith("cannot be confirmed"))
        )
    print(
        "\n".join(
            _verify_settings(
                st,
                f"{assessment} · {summary}" if summary else assessment,
                target,
                scope,
                sel,
                limits,
                safe,
                read_only,
                agent_info,
                [("Not read", _left_out_note(doc, {p.id for p in sel})), *notes,
                 *([("Access", "only the restrictions the scope declares (--declared-access-only)"
                             if getattr(args, "declared_access_only", False) else
                             "restrictions assumed where the scope declares none")]
                           if any(p.cls == "access-control" for p in sel) else [])],
                floor=args.min_severity,
                guided=invocation is not None,
                parallel=parallel,
            )
        )
    )
    ranks = _readiness_ranks([p for p in sel if not p.left_out], probed, needs)
    print("\n".join(_readiness(st, sel, probed, needs, limits.max_duration_s, test_all=args.test_all,
                               plan_ranks=ranks)))
    print("\n".join(_test_cases(st, probed, blocked, _run_hints(doc, target, browser_missing), full=False,
                                ranks=ranks, contradicted=contradicted)))
    for hint in _access_setup_hints(probed, scope, not getattr(args, "declared_access_only", False)):
        print(hint)
    if (probed or contradicted) and not contact:
        return _blocked(
            "Nothing to test in this run; no report was written",
            fix=("provide what the findings above need, or use --test-all to try them anyway" if probed
                 else "use --test-all, or name findings with --only, to test them anyway"),
        )
    if invocation and browser_login:
        print(f"\nThe same run without the setup questions; the browser sign-in needs this terminal:\n  {invocation}")
    elif invocation:
        print(f"\nThe same run without questions, e.g. in CI:\n  {invocation}")

    if contact:
        conf = confirm_authorization(non_interactive=args.non_interactive, assume_yes=args.yes, default_yes=default_yes)
        if not conf.confirmed:
            return _blocked(
                "Not authorised to proceed",
                [conf.reason],
                "confirm at the prompt, or pass --yes in a non-interactive run",
            )
        authorization = {
            "confirmed": True,
            "mode": conf.mode,
            "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    else:
        print(
            "\n"
            + st(
                "No target-contacting probe is available yet — emitting a report with every "
                "selected finding as not-attempted. Nothing was contacted.",
                "warn",
            )
        )
    if not contact:
        authorization = {"confirmed": False, "mode": "ci-flag" if args.non_interactive else "interactive", "at": None}

    if args.dry_run:
        print("\n" + st("--dry-run: selection and scope resolved; no report written, nothing contacted.", "muted"))
        return EXIT_OK

    if contact:  # VER-032: reachability, logins and the model before the first finding
        print("\n" + st("Preflight", "bold"), flush=True)
        checks: list[Check] = []

        def add(*items: Check) -> None:
            checks.extend(items)
            print(render(list(items), st), flush=True)

        add(check_target(http, target, proxy=proxy_for(scope, target)))
        if args.source:  # VER-032: show the source checkout the agent reads from (a fail already stopped above)
            add(check_source(args.source, list(repository_labels(doc).values())))
        reachable = not failed(checks)
        if reachable and login:
            add(*_sign_in_accounts(sessions, identities, login, planner_factory.host, budget, doc, args.source))
        if reachable:   # also after a failed sign-in: each account's line names its cause
            add(
                *(
                    check_identities(sessions, identities, http, target, scope=scope)
                    if identities
                    else [Check("Identities", "info", "none given; only anonymous requests are possible")]
                )
            )
        if not failed(checks) and (same := check_accounts(sessions, identities)):
            add(*same)
        sessions.end_interactive()      # VER-028: no sign-in that needs a person once findings are tested
        if not failed(checks):
            add(_model_test(planner_factory, budget, show_costs=show_costs))
        if failed(checks):
            return _blocked(
                "A pre-flight check failed; no finding was tested", fix="see the ✗ line under Preflight", contacted=True
            )

    out_dir = Path(args.output)
    if console is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        console.start(out_dir / "console.log", append=existing is not None)
    action_log = progress = write_prompt = debug_file = None
    if contact:
        from .verify.actionlog import ActionLog
        from .verify.failure_debug import FailureDebug, run_identity

        out_dir.mkdir(parents=True, exist_ok=True)
        action_log = ActionLog(out_dir / "agent-log.jsonl", redact=sessions.redact, append=existing is not None)
        egress_policy.log = action_log      # a refused connection is logged where it happened (VER-017)
        debug_file = FailureDebug(       # VER-063: why the test of a finding failed, private
            out_dir,
            run=run_identity(verifier_version=version_string(), agent=agent_info, assessment=assessment,
                             target=target, safe=safe, read_only=read_only),
            redact=sessions.redact,
            hidden=(scope.get("marker_file") or {}).get("content"),
        )
        kept.out_dir, kept.assessment, kept.failures, kept.existing = out_dir, assessment, debug_file, existing
        priced = show_costs and agent_info["profile"] not in SUBSCRIPTION_PROFILES  # these report no amount
        progress = RunProgress(
            detail="quiet" if args.quiet else "verbose" if args.verbose else "compact",
            reasoning=getattr(args, "log_reasoning", False) is True,
            model=agent_info.get("model"),
            runtime=agent_info.get("runtime_name"),
            max_steps=limits.max_attempts,
            roles=[i["role"] for i in identities],
            source=source is not None,
            redact=sessions.redact,
            timing=lambda: (time.monotonic() - budget.start, budget.remaining_time()),
            spent=(lambda: budget.cost) if priced else None,
            cost_limit=limits.cost_limit_usd,
            api_prices=not agent_info.get("api_billing", False),
            out_dir=out_dir,
        )
        from .budget_prompt import CeilingPrompt
        from .write_prompt import WritePrompt

        if can_prompt(interactive):     # VER-015: a higher cost ceiling only from what the operator types
            budget.ask_ceiling = CeilingPrompt(progress, api_prices=not agent_info.get("api_billing", False))
        if may_ask:                      # VER-052: a write the test agent asks for, after a question
            write_prompt = WritePrompt(progress)
    try:
        if listener is not None and contact:
            try:
                listener.start()
            except OSError as exc:
                print(
                    f"callback listener could not start ({type(exc).__name__}: {exc.strerror or exc}); "
                    "SSRF findings cannot be confirmed",
                    file=sys.stderr,
                )
                listener = None
        run_plan = None
        if contact:
            from . import run_plan as planner

            to_test = [p for p in probed if evidence_id(p) not in skipped]
            if planning:
                count = _count(len({p.id for p in to_test}), "finding")
                model = short_model(str(agent_info.get("model") or "")) or "the model"
                print(f"\n{st('Run plan', 'bold')}      {st(f'{model} plans {count} …', 'muted')}", flush=True)
                spent = budget.cost
                run_plan = planner.make(
                    planner_factory(), to_test, doc, guard=guard, budget=budget, sessions=sessions, progress=progress,
                    marker=(scope.get("marker_file") or {}).get("content"),
                    run={
                        "identities": [{"role": i["role"], **({"privileged": True} if i.get("privileged") else {})}
                                       for i in identities],
                        "writes": "asked per finding" if may_ask else "not allowed" if safe or read_only else "allowed",
                        "proof_browser": browser is not None, "callback_listener": listener is not None,
                        "marker_file": bool(scope.get("marker_file")), "source_readable": source is not None,
                        "steps_per_finding": limits.max_attempts, "findings_in_parallel": parallel,
                        "minutes_left": round((budget.remaining_time() or 0) / 60) or None,
                    })
                sel = planner.apply(run_plan, sel, to_test)
                print("\n".join(_run_plan(st, run_plan, to_test, quiet=args.quiet,
                                          cost=budget.cost - spent if priced else None)), flush=True)
            else:
                run_plan = planner.RunPlan("off")
        doc = run_verification(
            assessment_path=assessment,
            scope=scope,
            scope_path=scope_path,
            plans=sel,
            limits=limits,
            identities=identities,
            registry=registry,
            http=http,
            sessions=sessions,
            source=source,
            budget=budget,
            verifier_version=version_string(),
            target_base=target,
            authorization=authorization,
            safe=safe,
            read_only=read_only,
            assume_restrictions=not getattr(args, "declared_access_only", False),
            log_reasoning=getattr(args, "log_reasoning", False) is True,
            contacted=contact,
            agent=agent_info,
            browser=browser,
            listener=listener if contact else None,
            log=action_log,
            evidence_dir=out_dir / "evidence",
            progress=progress,
            skipped=skipped,
            readiness={fid: _READINESS[rank] for fid, rank in _readiness_ranks(sel, candidates, needs).items()},
            ask_writes=write_prompt,
            failures=debug_file,
            on_failure=(lambda partial: setattr(kept, "doc", partial)) if contact else None,
            parallel=parallel,
            earlier_hints=earlier,
            run_plan=run_plan.meta() if run_plan is not None else None,
            confirmed_before=[r for r in (existing or {}).get("results") or []
                              if r["verdict"] == "confirmed" and checked_verdict(r)],
        )
    finally:
        if progress is not None:
            progress.close()
        egress_policy.log = None
        if action_log is not None:
            action_log.close()
        if browser is not None:
            browser.close()
        if listener is not None:
            listener.close()

    if contact:
        kept.doc = doc
    refused = egress.violations()
    if refused:     # a code path that tried to bypass the scope guard, refused below it (VER-001, VER-018)
        doc["meta"]["egress_refused"] = refused
    if progress:
        doc["meta"]["model_phases"] = progress.effort.snapshot()
        doc["meta"]["api_prices"] = not agent_info.get("api_billing", False)
        doc["meta"]["show_costs"] = show_costs

    if existing is not None:
        from .verify import merge_reports

        doc = merge_reports(existing, doc)
    import yaml

    try:            # the Analyzer's ratings for the rating after verification (VER-039); the results go out anyway
        source = _load_yaml(assessment)
    except (OSError, yaml.YAMLError):
        source = None
    source = source if isinstance(source, dict) else None
    doc = note_static_evidence(doc, source)     # VER-081, also for the results of an earlier run
    effort = progress.effort.lines(doc, show_costs=show_costs,
                                   api_prices=not agent_info.get("api_billing", False)) if progress else []
    paths = write_reports(doc, out_dir, source, effort=effort)
    kept.saved = paths["yaml"]
    extra = []
    if contact:
        extra.append(("Run", _run_usage(budget, time.monotonic() - budget.start, agent_info, show_costs)))
    extra.extend(effort)
    if refused:
        extra.append(("Egress", f"{_count(len(refused), 'connection')} of this process refused outside the scope "
                                f"(VER-018); first: {refused[0]}"))
    if action_log is not None:
        extra.append(("Action log", str(action_log.path)))
    if debug_file is not None and debug_file.written:
        extra.append(("Debug file", f"{debug_file.path} (private: why the test of "
                                    f"{_count(debug_file.written, 'finding')} failed)"))
        if debug_file.errors:       # an error in the Verifier; a failed model call or a stuck agent is none
            extra.append(("Report bug", report_hint()))
    if console is not None:
        extra.append(("Console", str(console.path)))
    if args.annotate and source is None:    # the results above are written; only the copies are missing
        extra.append(("Annotated", f"not written: {assessment.name} could not be read again"))
    elif args.annotate:
        from .verify.annotated_report import annotated_name, write_annotated_report

        annotated = annotate_assessment(source, doc, verification_report=str(paths["yaml"]))
        dest = out_dir / annotated_name(assessment, ".yaml")
        write_text_atomically(dest, yaml.safe_dump(annotated, sort_keys=False, allow_unicode=True))
        extra.append(("Annotated", str(dest)))
        extra.append(("Annotated report", write_annotated_report(assessment, annotated, doc, out_dir)))
    from .verify.guide import write_guide

    try:            # the guide lists what is written by now, so it comes last (VER-080)
        extra.append(("Guide", write_guide(out_dir)))
    except OSError as exc:
        extra.append(("Guide", f"not written ({type(exc).__name__})"))

    if not args.quiet or args.print_results:
        print("\n".join(_results(st, doc, plans, blocked, verbose=args.verbose, full=args.print_results,
                                 browser_missing=browser_missing)))
    from .guided import resume_invocation
    from .run_dirs import project_name

    print("\n".join(_verify_summary(st, doc, paths, extra, project=project_name(source) if source else "",
                                    resume=resume_invocation(args) if contact else "")))
    if doc["meta"].get("interrupted"):
        print(
            "\ninterrupted: the report holds the results so far; the findings not tested are marked not-attempted.",
            file=sys.stderr,
        )
        return EXIT_INTERRUPTED
    return EXIT_LIMIT if any(r.get("limits_hit") for r in doc["results"]) else EXIT_OK


# ── preflight (VER-032) ───────────────────────────────────────────────────────


def cmd_preflight(args: argparse.Namespace) -> int:
    """The checks of VER-032 without verifying anything. The offline checks come
    first; the target and its logins only after the confirmation of VER-002 and
    not with --offline; --test-model adds one bounded model call. Progress goes
    to stdout, or to stderr with --json, which prints the result on stdout. Once
    the target is contacted, the egress tripwire holds until it returns."""
    with contextlib.ExitStack() as egress_held:
        return _preflight(args, egress_held)


def _preflight(args: argparse.Namespace, egress_held: contextlib.ExitStack) -> int:
    from .guided import load_scope
    from .planning import leave_out

    args.non_interactive = args.non_interactive or args.json     # a JSON run never prompts
    out = sys.stderr if args.json else sys.stdout
    st = Style.for_stream(out)
    checks: list[Check] = []

    def add(*items: Check) -> None:
        checks.extend(items)
        print(render(list(items), st), file=out, flush=True)

    print(st("Preflight", "bold"), file=out)
    doc, plans, errors = _load_assessment(Path(args.assessment))
    if errors:
        add(Check("Assessment", "fail", "; ".join(errors)))
    else:
        add(_assessment_check(doc, plans))

    if args.scope:
        scope, guard, errors = load_scope(args.scope)
    else:
        scope, errors = url_scope(args.target)
        guard = ScopeGuard(scope) if scope else None
    target = args.target or (scope or {}).get("base_url")
    if errors:
        add(Check("Scope", "fail", "; ".join(errors)))
    elif not (decision := guard.authorize(target, "target")).allowed:
        add(Check("Scope", "fail", f"{target} is out of scope: {decision.reason}"))
        guard = None
    elif not args.scope:
        add(Check("Scope", "ok", f"no scope file: only {target}'s host and port"))
    else:
        window = scope.get("window") or {}
        add(Check("Scope", "ok", f"{target} in scope · window until {window.get('until')} · "
                                 f"owner {(scope.get('owner') or {}).get('name')}"))
        if (scope.get("proxy") or {}).get("url"):
            add(_proxy_check(scope, target))

    identities: list[dict] = []
    interactive = not args.non_interactive and _stdin_is_terminal()
    secrets: dict = {}
    env = ChainMap(secrets, os.environ)
    login = None
    if failed(checks) and (args.account or args.admin_account or args.identities):
        # no password is asked for a run that cannot start anyway
        add(Check("Identities", "info", "not checked: an earlier check failed"))
    elif args.browser_login:      # VER-069
        problem = _browser_login_problem(args, interactive or args.offline)
        if problem:
            add(Check("Browser sign-in", "fail", "; ".join([problem[0], *problem[1]]) + f"; {problem[2]}"))
        elif guard is None or doc is None:
            add(Check("Browser sign-in", "info", "not checked without a usable scope and assessment"))
        else:
            identities = _browser_identities(args, leave_out(plans), scope, args.source)
            add(Check("Browser sign-in", "ok", f"{', '.join(i['role'] for i in identities)} · Chrome opens at "
                                               f"{target} after the confirmation; you sign in yourself"))
    elif args.account or args.admin_account or args.login_url:
        if guard is None or doc is None:
            add(Check("Accounts", "info", "not checked without a usable scope and assessment"))
        else:
            identities, login, guard, errors = _prepare_accounts(args, doc, scope, guard, target, secrets, env,
                                                                 interactive, passwords=not args.offline)
            add(Check("Accounts", "fail", "; ".join(errors)) if errors else
                Check("Accounts", "ok", _accounts_note(identities, login)))
    elif not args.identities:
        add(Check("Identities", "info", "none given; only anonymous requests are possible"))
    elif guard is None:
        add(Check("Identities", "info", "not checked without a usable scope"))
    else:
        identities, errors = _check_identities(args.identities, guard, env, interactive=interactive, secrets=secrets,
                                               ask_secret=_ask_secret if interactive and not args.offline else None)
        add(Check("Identities", "fail", "; ".join(errors)) if errors else
            Check("Identities", "ok", f"{', '.join(i['role'] for i in identities)} · credentials available"))
        if not errors and (programs := _login_programs(identities)):
            add(Check("Programs", "info", programs))
        if not errors and (token := _token_cookie_note(identities)):
            add(Check("Login token", "info", token))
    if args.source:
        add(check_source(args.source, list(repository_labels(doc or {}).values())))
    plan: list[str] = []
    if args.allow_intrusive and (scope or {}).get("allow_state_change") is False:
        add(Check("Mode", "fail", "--allow-intrusive, but the scope file forbids write requests "
                                  "(allow_state_change: false)"))
    if not failed(checks):
        from .agent.source_reader import SourceReader

        source = SourceReader(args.source) if args.source else None
        plan_check, plan = _preflight_plan(st, doc, plans, scope, identities, target,
                                           safe=not args.allow_intrusive, source=source)
        if plan_check:
            add(plan_check)

    host, test_budget = None, None
    try:
        factory, info = _build_planner_factory(args, check_access=not args.offline)
    except ProfileError as exc:
        add(Check("Model", "fail", str(exc)))
    else:
        host = factory.host
        unproven = "quota not checked" if info["check"] == "model metadata accessible" else \
            "server access and quota not checked" + (" (--offline)" if args.offline else "")
        add(Check("Model", "ok", f"{info['profile']} · {info['model']} · {info['runtime']} · {info['auth']} · "
                                 f"{info['check']}; {unproven}"))
        if args.test_model:
            test_budget, problem = _generation_budget(args, info["profile"])
            if problem:
                add(Check("Model test", "fail", problem))

    if failed(checks):
        return _preflight_result(args, checks, out, plan)
    if args.offline:
        add(Check("Target", "info", "not contacted (--offline): reachability and logins not checked"))
    else:
        from .tools import GuardedHttpClient
        from .tools.httpx_transport import transport_from_scope

        via = proxy_for(scope, target)
        print(f"\nThe next checks contact {target}{f' via proxy {via}' if via else ''}: one GET, one login "
              "per identity with a login or token endpoint, one GET per check_url"
              + ("; a Chrome window for each browser sign-in, whose requests are your own"
                 if any(i.get("method") == "browser" for i in identities) else "")
              + (f"; first one call to {host.model} for the login field names, at most two logins per account"
                 if login and login["source"] != FROM_TARGET else "") + ".", file=out)
        conf = confirm_authorization(non_interactive=args.non_interactive, assume_yes=args.yes)
        if not conf.confirmed:
            add(Check("Target", "fail", f"not contacted: {conf.reason}; confirm with --yes, or use --offline"))
        else:
            from .scope import egress

            egress_held.enter_context(egress.armed(egress.EgressPolicy.from_scope(
                scope, getattr(host, "egress_hosts", lambda: ())(), env)))
            http = GuardedHttpClient(guard, RunBudget(Limits.load()), transport_from_scope(scope))
            add(check_target(http, target, proxy=via))
            if not failed(checks):
                sessions = _sessions(identities, http, env, args, interactive, target, scope=scope)
                if login:
                    add(*_sign_in_accounts(sessions, identities, login, host, RunBudget(Limits.load()), doc, None))
                add(*check_identities(sessions, identities, http, target, scope=scope))
                if not failed(checks) and (same := check_accounts(sessions, identities)):
                    add(*same)
            if refused := egress.violations():     # a code path around the scope guard (VER-001, VER-018)
                add(Check("Egress", "fail", f"{_count(len(refused), 'connection')} of this process refused outside "
                                            f"the scope; first: {refused[0]}"))
    if test_budget is not None:
        if failed(checks):
            add(Check("Model test", "info", "not run: an earlier check failed"))
        else:
            print(f"\nModel test: one fixed prompt to {host.model}, without target data, findings or credentials; "
                  + (f"limit ${args.cost_limit:.2f}" if args.cost_limit is not None else "one call of the plan"),
                  file=out)
            add(generation_test(host, test_budget, show_costs=args.show_costs or info.get("api_billing", False)))
    return _preflight_result(args, checks, out, plan)


def _preflight_plan(st, doc, plans, scope, identities, target, *, safe=True,
                    source=None) -> tuple[Check | None, list[str]]:
    """The test plan `verify` would show for these inputs, for every finding, in safe mode unless
    --allow-intrusive and with the routes of --source (VER-008, VER-032): a check line that warns when a
    finding cannot be tested, and the plan itself, which findings it tests and what the others need. Contacts
    nothing."""
    from .agent import AGENT_CLASSES
    from .planning import evidence_id, expand_variants, leave_out
    from .tools.browser import BrowserUnavailable, ProofBrowser

    plans = expand_variants(leave_out(plans))
    contradicted = [p for p in plans if p.left_out and p.cls in AGENT_CLASSES]
    plans = [p for p in plans if not p.left_out]
    probed = [p for p in plans if p.status == "dynamic" and p.cls in AGENT_CLASSES]
    browser_missing = None
    if any(p.cls == "xss" for p in probed):
        try:
            ProofBrowser.check_available()
        except BrowserUnavailable as exc:
            browser_missing = str(exc)
    _auto_callback(scope, target, probed)
    listener, _ = _callback_listener(scope, probed)  # validated only; it binds on start()
    blocked = {
        evidence_id(p): need
        for p in probed
        if (
            need := _blocker(
                p,
                identities=identities,
                browser=None if browser_missing else True,
                listener=listener,
                scope=scope,
                safe=safe,
                source=source,
            )
        )
    }
    lines = _readiness(st, plans, probed, blocked, Limits.load().max_duration_s)
    lines += _test_cases(st, probed, blocked, _run_hints(doc, target, browser_missing), contradicted=contradicted)
    if not probed:
        return None, lines
    # `probed` holds one entry per variant; the check counts findings, one tested when any variant can be.
    findings = {p.id for p in (*probed, *contradicted)}
    testable = {p.id for p in probed if evidence_id(p) not in blocked}
    if not blocked and not contradicted:
        return Check("Test plan", "ok", f"{_count(len(findings), 'finding')} can be tested"), lines
    if not testable:
        return Check(
            "Test plan",
            "warn",
            "no finding can be tested; verify stops before contacting the target "
            "unless run with --test-all (see below)",
        ), lines
    return Check(
        "Test plan",
        "warn",
        f"{len(testable)} of {_count(len(findings), 'finding')} can be "
        "tested; " + ("the others need what this run does not have (see below)" if blocked
                      else "the code review contradicts the others (see below)"),
    ), lines


def _left_out_note(doc: dict, ids=None) -> str | None:
    """The findings, of `ids` if given, whose recorded test details the Verifier reads only in part (VER-005)."""
    found = [printable(i) for i in left_out_context(doc) if ids is None or i in ids]
    if not found:
        return None
    return (f"test details of {_count(len(found), 'finding')} read in part, they use values this version does not "
            "know: "
            + ", ".join(found[:10]) + (f" and {len(found) - 10} more" if len(found) > 10 else "")
            + "; a newer Verifier may read them")


def _assessment_check(doc: dict, plans) -> Check:
    counts = {s: sum(p.status == s for p in plans) for s in
              ("dynamic", "static-only", "unsupported", "input-incomplete")}
    text = (f"{len(plans)} findings: {counts['dynamic']} dynamic, {counts['unsupported']} unsupported, "
            f"{counts['static-only']} legacy static-only, "
            f"{counts['input-incomplete']} input-incomplete")
    summary = _assessment_summary(doc)
    text = f"{summary} · {text}" if summary else text
    if not counts["dynamic"]:
        return Check("Assessment", "warn", f"{text}; nothing can be verified dynamically")
    if note := _left_out_note(doc):
        return Check("Assessment", "warn", f"{text}; {note}")
    return Check("Assessment", "ok", text)


def _proxy_check(scope: dict, target: str) -> Check:
    errors = _check_proxy(scope, os.environ)
    if errors:
        return Check("Proxy", "fail", "; ".join(errors))
    proxy = scope["proxy"]
    via = proxy_for(scope, target)
    if via is None:
        return Check("Proxy", "info", f"declared, but {target} is reached directly (no_proxy)")
    creds = (f"credentials from {proxy['username_env']} and {proxy['password_env']}" if proxy.get("username_env")
             else "without credentials")
    return Check("Proxy", "ok", f"{via} · {creds}")


def _model_test(planner_factory, budget: RunBudget, *, show_costs: bool) -> Check:
    """VER-032 in `verify`: one fixed prompt without target data, findings or
    credentials, counted against the run's own limits, before the first finding."""
    return generation_test(planner_factory.host, budget, show_costs=show_costs)


def _generation_budget(args, profile: str) -> tuple[RunBudget | None, str | None]:
    """The separate limit of --test-model: one call, and for a priced profile an
    explicit cost limit of at least USD 0.01, as in AppSec Analyzer."""
    from .agent import SUBSCRIPTION_PROFILES

    if args.offline:
        return None, "--test-model calls the model, so it cannot run with --offline"
    if profile in SUBSCRIPTION_PROFILES:
        if args.max_calls is None or args.max_calls < 1:
            return None, f"--test-model with {profile} needs --max-calls 1: the test uses one call of the plan"
    elif args.cost_limit is None or args.cost_limit < 0.01:
        return None, "--test-model needs --cost-limit of at least 0.01 (USD) for its one call"
    try:
        return RunBudget(Limits.load({"cost_limit_usd": args.cost_limit, "max_calls": 1})), None
    except ValueError as exc:
        return None, f"invalid limit: {exc}"


def _preflight_result(args, checks: list[Check], out, plan: list[str]) -> int:
    import json

    ok = not failed(checks)
    st = Style.for_stream(out)
    if plan:
        print("\n".join(plan), file=out)
    print("\n" + st(f"preflight {'passed' if ok else 'failed'}; nothing was verified.", "ok" if ok else "critical"),
          file=out)
    if args.json:
        print(json.dumps({"kind": "preflight", "ok": ok, "verification": "not_run",
                          "checks": [c.as_dict() for c in checks]}, sort_keys=True))
    return EXIT_OK if ok else EXIT_BLOCKED


def _days(value: str) -> int:
    """`runs --remove-older-than`: a whole number of days, 0 or more (VER-064)."""
    try:
        days = int(value)
    except ValueError:
        days = -1
    if days < 0:
        raise argparse.ArgumentTypeError("expected a whole number of days, 0 or more")
    return days


def screenshot_option(value: str) -> str:
    """`--screenshots`: classes from SCREENSHOT_CLASSES, comma-separated, or `none` (VER-035)."""
    from .tools.browser import SCREENSHOT_CLASSES

    names = [v.strip().lower() for v in str(value).split(",") if v.strip()]
    if names == ["none"]:
        return "none"
    unknown = [n for n in names if n not in SCREENSHOT_CLASSES]
    if not names or unknown:
        raise argparse.ArgumentTypeError(f"expected 'none' or classes from {', '.join(SCREENSHOT_CLASSES)}"
                                         + (f"; unknown: {', '.join(unknown)}" if unknown else ""))
    return ",".join(c for c in SCREENSHOT_CLASSES if c in names)


def _screenshot_classes(args) -> frozenset:
    from .tools.browser import SCREENSHOT_CLASSES

    value = getattr(args, "screenshots", None)
    if value is None:
        return frozenset(SCREENSHOT_CLASSES)
    return frozenset() if value == "none" else frozenset(value.split(","))


def _proof_browser(args, http, sel):
    """The proof browser when an XSS finding is selected (VER-009), or a finding
    of a class with screenshots on (VER-035), else None; with a line for the run
    settings and, when it is unavailable, what is missing and how to add it.
    Without it XSS findings stay unconfirmed and nothing gets a screenshot or an HTTP image."""
    shots = _screenshot_classes(args)
    xss = any(p.status == "dynamic" and p.cls == "xss" for p in sel)
    shown = any(p.status == "dynamic" and p.cls in shots for p in sel)
    if not (xss or shown):
        return None, None, None
    from .tools.browser import SCREENSHOT_CLASSES, BrowserUnavailable, ProofBrowser

    try:
        ProofBrowser.check_available()
    except BrowserUnavailable as exc:
        lost = " and ".join([*(["XSS findings cannot be confirmed"] if xss else []),
                             *(["no finding gets screenshots or HTTP images"] if shown else [])])
        return None, f"unavailable ({exc}); {lost}", str(exc)
    browser = ProofBrowser(http, Path(args.output) / "evidence", headless=not args.headful, screenshots=shots)
    listed = ("screenshots of all classes" if shots == set(SCREENSHOT_CLASSES)
              else "screenshots of " + ", ".join(c for c in SCREENSHOT_CLASSES if c in shots) if shots
              else "no screenshots")
    return browser, "Google Chrome" + (", visible" if args.headful else "") + f", {listed}", None


def _auto_callback(scope: dict, target: str, sel) -> bool:
    """For a target on a loopback address whose scope declares no callback, a listener on a free loopback
    port when an SSRF finding is selected (VER-012). It is added to `scope`, so the guard refuses it as a
    target. A hit there confirms the finding: the application fetched an internal address, so the
    declaration expect_rejected is implied. Returns whether it was added."""
    import socket
    from urllib.parse import urlsplit

    from .scope.guard import is_loopback

    if scope.get("callback") or not any(p.status == "dynamic" and p.cls == "ssrf" for p in sel):
        return False
    try:
        host = urlsplit(target).hostname
    except ValueError:
        return False
    if not is_loopback(host):
        return False
    bind = "::1" if ":" in str(host) else "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET6 if bind == "::1" else socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((bind, 0))
            port = probe.getsockname()[1]
    except OSError:
        return False
    shown = f"[{bind}]" if bind == "::1" else bind
    scope["callback"] = {"host": bind, "port": port, "base_url": f"http://{shown}:{port}", "expect_rejected": True}
    return True


def _callback_listener(scope, sel, *, auto: bool = False):
    """The SSRF callback listener when an SSRF finding is selected (VER-012), not yet started, else None;
    with a line for the run settings. Without it SSRF findings stay unconfirmed."""
    if not any(p.status == "dynamic" and p.cls == "ssrf" for p in sel):
        return None, None
    from .tools.callback import CallbackListener, CallbackUnavailable

    try:
        listener = CallbackListener(scope.get("callback"))
    except CallbackUnavailable as exc:
        return None, f"unavailable ({exc}); SSRF findings cannot be confirmed"
    note = f"{listener.host}:{listener.port}"
    if listener.base_url.rstrip("/") != f"http://{note}":
        note += f", reached as {listener.base_url}"
    if auto:
        note += " (the target must reach this machine's loopback, not via docker -p)"
    return listener, note


def _marker_note(scope, sel):
    """A line for the run settings when a path-traversal finding is selected. Without the scope's
    marker_file no traversal value is sent, so these findings stay unconfirmed (VER-012). It names
    the path, never the content."""
    if not any(p.status == "dynamic" and p.cls == "path-traversal" for p in sel):
        return None
    path = (scope.get("marker_file") or {}).get("path")
    if not path:
        return "unavailable (no marker_file in the scope); path-traversal findings cannot be confirmed"
    return f"{path} (must exist on the target)"


def _identities_note(identities, sel):
    """A line for the run settings when an access-control finding is selected: its proof contrasts
    identities, so without a test identity it cannot be made (VER-010). It names roles only."""
    if not any(p.status == "dynamic" and p.cls == "access-control" for p in sel):
        return None
    if not identities:
        return "unavailable (no test identity); access-control findings cannot be confirmed"
    return ", ".join(str(i["role"]) for i in identities)


# What a finding this run cannot test needs: its name in the test plan, what to provide in a few words (`verify`),
# and how to provide it (`preflight`). The browser's and the identity's how-tos are replaced by ones that fit this
# run (_run_hints); the browser's also replaces its few words, since it names the actual cause.
_NEEDS = {
    "session": ("session check", "identify the session cookie in session_checks in the scope file",
                ["identify the session cookie in session_checks in the scope file"]),
    "session-login": ("session login", "configure a form login for the role named in session_checks",
                      ["configure a form login for the role named in session_checks"]),
    "resource": ("test resource",
                 "a test_resources entry in a scope file, two --account with --allow-intrusive, or an --admin-account "
                 "for a privileged function",
                 ["add an operator-owned test_resources entry to the scope file, with the finding ID, allowed and "
                  "denied roles, and a harmless response marker",
                  "for IDOR and missing authorisation also: two accounts (--account) with --allow-intrusive, or an "
                  "--admin-account for a privileged function"]),
    "capability": ("test capability", "the reported variant needs a tool this run does not provide",
                   ["the reported variant needs a tool this run does not provide; keep it unresolved or test that "
                    "variant separately"]),
    "identity": ("test identity", "test accounts: --account, or --identities FILE",
                 ["create an identities file with two test accounts and pass it with --identities FILE "
                  "(docs/cli.md, Identities file)"]),
    "browser": ("proof browser", "install Playwright and Google Chrome", ["install Playwright and Google Chrome"]),
    "marker": ("marker file", "a marker_file in a scope file",
               ["place a file holding a random token (16 to 128 of A-Z a-z 0-9 _ -) on the target and add to a "
                "scope file (--scope):",
                "marker_file: {path: /path/on/the/target/marker.txt, content: TOKEN}",
                "(docs/cli.md, Scope file)"]),
    "callback": ("callback", "a callback in a scope file",
                 ["add to a scope file (--scope):",
                  'callback: {host: 127.0.0.1, port: 8099, base_url: "http://127.0.0.1:8099"}',
                  "(docs/cli.md, Scope file)"]),
    "intrusive": ("intrusive mode", "run with --allow-intrusive", ["run with --allow-intrusive"]),
    "contract": ("injection contract", "the finding names no read request, so needs an injection_inputs entry",
                 ["the finding names no GET request for controls to run on; add to a scope file (--scope) the "
                  "input the application must treat as literal data, as a query parameter or a JSON field, not a "
                  "path parameter or a write:",
                  "injection_inputs: [{finding_id: ID, path: /route, input_location: params, input_name: NAME, "
                  "semantics: literal}]",
                  "(docs/cli.md, Scope file)"]),
    "access": ("access request", "a test_resources entry in a scope file",
               ["without a test_resources entry the proof reads the resource with a GET request the finding names, "
                "and an account creates its own resource with a write request the finding names that has no "
                "record identifier in its path, since a write never changes an existing record; a write proof "
                "also needs the finding's write that changes a record by its identifier; declare a test "
                "resource in a scope file (--scope) whose request returns a harmless value only the allowed roles "
                "may see:",
                "test_resources: [{id: NAME, finding_id: ID, path: /route, method: GET, allowed_roles: [ROLE], "
                "denied_roles: [ROLE], pointer: /field, value: VALUE}]",
                "(docs/cli.md, Scope file)"]),
    "route": ("request information", "--source, if the finding's file declares its route",
              ["the assessment names no request for the finding, neither as METHOD /path in its scenario or attack "
               "steps nor as an attack_surface entry whose handler is at its location; with --source, a route "
               "declared in the finding's file up to 40 lines before its location can supply one "
               "(docs/specification.md, Continuous control)"]),
    "delete": ("another request than DELETE", "the Verifier never sends a DELETE",
               ["every request the finding names is a DELETE, which the Verifier never sends; check it by hand"]),
    "rule": ("access restriction", "your access rule lets anyone use its requests",
             ["your access rule says that anyone may use the finding's requests, so no access breaks it; if the "
              "request should be protected, change its entry in access_rules (docs/cli.md, Scope file)"]),
}
# Only an access-control finding can name its request in a scope entry (VER-010); other classes have none for it.
_ACCESS_ROUTE = ("; for access control a test_resources entry",
                 "an access-control finding can name its request in a test_resources entry of a scope file "
                 "(--scope; docs/cli.md, Scope file)")


_EXAMPLE_IDENTITIES = f"{REPOSITORY_FILES}/examples/juice-shop/identities.yaml"


def _run_hints(doc: dict, target: str, browser_missing: str | None) -> dict[str, list[str]]:
    """How-tos that fit this run: what the proof browser actually lacks, and for test identities
    the login the assessment names and where an example file is."""
    from .endpoints import login_endpoint

    example = resource_root() / "examples" / "juice-shop" / "identities.yaml"
    login = login_endpoint(doc.get("attack_surface"))
    identity = ["create an identities file with two test accounts and pass it with --identities FILE; it names "
                "the environment variables for user name and password, never the values",
                *([f"login the assessment names: POST {target.rstrip('/')}{login}"] if login else []),
                f"example: {example if example.is_file() else _EXAMPLE_IDENTITIES} (docs/cli.md, Identities file)"]
    return {"identity": identity, **({"browser": [browser_missing]} if browser_missing else {})}


def _blocker(plan, *, identities, browser, listener, scope, safe, source=None) -> tuple[str, str] | None:
    """What this run lacks to confirm `plan` (a _NEEDS key and the reason for the
    report), or None when it can try: first what its class's proof needs (VER-009
    to VER-012; injection also a read request, since its proof repeats controls; access control without a test
    resource a read request and, for a resource an account creates, a write request),
    then the requests the assessment names (endpoints.py), when all of them write
    in safe mode or all need a login and there is no test identity.
    A finding that names no request is tried only with `source`, the run's SourceReader, where a literal
    route near its location can supply one (agent/controller.py); in safe mode not when every route the source
    registers for its handlers writes (VER-008), the routes its test agent would start from (agent/loop.py)."""
    from .agent.access_policy import access_rule, rule_requests
    from .agent.experiments import EXPOSURE_CWES, RECORD_CWES, access_methods, existing_collection, named_roles
    from .endpoints import WRITE_METHODS
    from .graphql import concerns
    from .verification_context import missing_capabilities, record_segment

    if plan.cls == "session" and not any(r["finding_id"] == plan.id for r in scope.get("session_checks", [])):
        return "session", "no operator-identified session cookie in session_checks"
    if plan.cls == "session":
        login_checks = [r for r in scope.get("session_checks", [])
                        if r["finding_id"] == plan.id and r.get("source") == "login"]
        if login_checks:
            if not any(i.get("role") == r["role"] and i.get("method") == "form"
                       for r in login_checks for i in identities):
                return "session-login", "login cookie observation needs the declared role with a configured form login"
            return None  # Configured authentication, not a model-selected write probe (VER-062).
    # VER-008, VER-014: a DELETE is never sent, so a finding that names nothing else has no request to test.
    asked = [e.method for e in plan.endpoints]
    asked += [(v.get("request") or {}).get("method") or "GET"
              for v in getattr(plan, "verification_context", {}).get("variants", [])]
    if asked and all(str(m).upper() == "DELETE" for m in asked) and not any(
            r["finding_id"] == plan.id for key in ("test_resources", "injection_inputs") for r in scope.get(key, [])):
        return "delete", "every request the finding names is a DELETE, which the Verifier never sends"
    if plan.cls == "access-control" and not identities and not any(
            r["finding_id"] == plan.id and r.get("anonymous_only") and plan.cwe in EXPOSURE_CWES
            for r in scope.get("test_resources", [])):
        return "identity", "no test identity; the proof compares two identities"
    if plan.cls == "access-control":
        # VER-010: the operator's test resource first; else one a normal account creates, a record it already has
        # (VER-067), a privileged reference, or the comparison without credentials (VER-057)
        # Without one, the comparison reads with a GET request of the finding; an account creates its resource
        # with a write request of the finding that names no existing record (VER-014) and reads it back with a GET
        # of the finding, or, for a write proof, with a GET on the path of the finding's write that changes a
        # record (VER-010; agent/tools.py, routes as agent/controller.py builds them).
        variants = getattr(plan, "verification_context", {}).get("variants", [])
        named = [(v["request"].get("method", "GET"), v["request"].get("path", "")) for v in variants] or [
            *((e.method, e.path) for e in plan.endpoints),
            *((r.get("method", "GET"), r["path"]) for key in ("injection_inputs", "session_checks")
              for r in scope.get(key, []) if r["finding_id"] == plan.id)]
        named += [(e.method, e.path) for e in getattr(plan, "preparation", ())]
        gets = [p for m, p in named if m in ("GET", "PAGE", "ALL")]

        def usable(methods):
            # VER-067: without user names a record shows its owner only through its collection's list, so a
            # finding whose named reads have no collection needs another proof.
            if "existing" in methods and len(named_roles(identities)) < 2 and gets and not any(
                    existing_collection(p) for p in gets):
                return [m for m in methods if m != "existing"]
            return methods

        methods = usable(access_methods(plan.id, plan.cwe, scope, identities, writes=not safe))
        if not methods and usable(access_methods(plan.id, plan.cwe, scope, identities, writes=True)):
            return "intrusive", ("safe mode; without a declared test resource, or a record an account already has "
                                 "that its user name or its collection's list shows, the Verifier creates one, which "
                                 "writes")
        if not methods and plan.cwe in RECORD_CWES:
            return "resource", ("no declared test resource and not two normal accounts; a privileged account does "
                                "not prove another account's record")
        if not methods:
            return "resource", "no declared test resource, and neither two normal accounts nor a privileged account"
        # VER-010: no access breaks the operator's rule that anyone may use every request a comparison would use.
        ruled = rule_requests(plan, writes="owner" in methods)
        if ruled and "resource" not in methods and not any(
                r["finding_id"] == plan.id for r in scope.get("access_policies", [])) and all(
                (access_rule(scope, m, p) or {}).get("may") == "anyone" for m, p in ruled):
            return "rule", "your access rule lets anyone use " + ", ".join(f"{m} {p}" for m, p in ruled)
        roles = {i["role"] for i in identities} | {"anonymous"}
        resources = [r for r in scope.get("test_resources", []) if r["finding_id"] == plan.id]
        if "resource" in methods and not any(
            (r.get("anonymous_only") and plan.cwe in EXPOSURE_CWES)
            or (not r.get("anonymous_only")
                and set(r["allowed_roles"]) <= roles and set(r["denied_roles"]) <= roles)
            for r in resources
        ):
            return "resource", "a declared test resource names roles unavailable in this run"
        writes = [p for m, p in named if m in ("POST", "PUT", "PATCH", "ALL")]
        # VER-086: in intrusive mode a GraphQL query is also read as POST.
        reads = any(m in ("GET", "PAGE", "ALL") for m, _ in named) or not safe and concerns(plan)
        creates = any(record_segment(p) is None for p in writes)
        changes = any(record_segment(p) is not None for p in writes)
        if named and not source and "resource" not in methods and not (
                (("reference" in methods or "signed_in" in methods or "existing" in methods) and reads)
                or ("owner" in methods and creates and (reads or changes))):
            if "owner" in methods and not creates:
                return "access", "no write request that creates a record, one without an identifier in its path"
            return "access", "no GET request to read with" + (
                ", and no write request that changes the record" if "owner" in methods else "")
    if plan.cls == "xss" and browser is None:
        return "browser", "no proof browser; XSS counts only when the payload executes"
    archive = [r for r in scope.get("archive_checks", []) if r["finding_id"] == plan.id]
    if plan.cls == "path-traversal" and archive and (safe or scope.get("allow_state_change") is False):
        return "intrusive", "archive upload proof needs state-change authorization and intrusive mode"
    if plan.cls == "path-traversal" and not archive and not (scope.get("marker_file") or {}).get("path"):
        return "marker", "no marker_file in the scope"
    if plan.cls == "ssrf" and listener is None:
        return "callback", "no callback in the scope"
    variants = getattr(plan, "verification_context", {}).get("variants", [])
    # VER-052: a variant that lists state-change needs the write for its proof, even when its request reads, so
    # safe mode does not test it, with or without the source; --allow-intrusive decides that at the start.
    if safe and variants and all("state-change" in (v.get("required_capabilities") or []) for v in variants):
        return "intrusive", "safe mode; every declared variant needs a state change"
    missing = [missing_capabilities(v, safe=safe, browser=browser is not None, identities=bool(identities))
               for v in variants]
    diagnostic_read = any(v["request"]["method"] in ("GET", "HEAD", "OPTIONS") for v in variants)
    if missing and all(missing) and not (source or diagnostic_read):
        needs = sorted({need for row in missing for need in row})
        if needs == ["state-change"]:
            return "intrusive", "safe mode; every declared variant needs a state change"
        return "capability", "declared variants need unavailable capabilities: " + ", ".join(needs)
    if plan.cls == "injection":
        # VER-011: the proof sends every control twice. For a read request the agent repeats automatically;
        # for a write-only finding the agent sends each control itself in intrusive mode (VER-030).
        contracts = [r for r in scope.get("injection_inputs", []) if r["finding_id"] == plan.id]
        methods = [e.method for e in plan.endpoints if e.method != "PAGE"]
        methods += [v["request"].get("method", "GET") for v in variants]
        methods += ["GET" for r in contracts if r["input_location"] == "params"]
        if methods and all(m in WRITE_METHODS for m in methods) and safe:
            return "intrusive", ("safe mode; every request the finding names writes, and the proof sends each "
                                 "control twice")
        if not methods and not contracts and not source:
            return "contract", "no read request to run controls on, and no injection_inputs entry"
    requests = [e for e in plan.endpoints if e.method != "PAGE"]
    # An injection finding that gets here has a read request, and its proof never writes.
    if requests and safe and plan.cls != "injection" and all(e.method in WRITE_METHODS for e in requests):
        return "intrusive", "safe mode; every request the assessment names writes"
    if requests and not identities and all(e.login for e in requests):
        return "identity", "no test identity; every request the assessment names requires a login"
    declared = any(r["finding_id"] == plan.id for key in ("test_resources", "injection_inputs", "session_checks")
                   for r in scope.get(key, []))
    if safe and hasattr(source, "read_all") and not (variants or plan.endpoints or declared):
        from types import SimpleNamespace

        from .agent.derivation import source_registrations

        registered = source_registrations(SimpleNamespace(source=source, plan=plan, scope=scope))
        if registered and all(r["method"] in WRITE_METHODS for r in registered):
            return "intrusive", "safe mode; every request the source registers for its handlers writes"
    if not (variants or plan.endpoints or declared or source):
        return "route", "the assessment names no request for this finding, and without --source none can be read"
    return None


def _wrap_whole(text: str, width: int) -> list[str]:
    """Wrap at spaces only, so a path, command or finding id stays whole and can be copied."""
    return textwrap.wrap(text, width, break_on_hyphens=False, break_long_words=False)


def _spans_whole(text: str, width: int) -> list[tuple[int, int]]:
    """Where `text` breaks into rows of at most `width` characters, as `_wrap_whole` breaks it: at spaces
    only, which are dropped, a word wider than a row on a row of its own."""
    spans, start = [], 0
    while len(text) - start > width:
        cut = text.rfind(" ", start + 1, start + width + 1)
        if cut < 0:
            cut = text.find(" ", start + width)
            if cut < 0:
                break
        spans.append((start, cut))
        start = cut + 1
    spans.append((start, len(text)))
    return spans


def _access_setup_hints(plans, scope, assumed: bool):
    """Actionable preparation for missing access declarations (VER-031); none when the Verifier assumes the
    restriction a comparison implies (VER-010). A finding whose requests all have an access rule is declared."""
    from .agent.access_policy import access_rule, rule_requests

    declared = {r["finding_id"] for key in ("test_resources", "access_policies") for r in scope.get(key, [])}
    declared |= {p.id for p in plans if (ruled := rule_requests(p, writes=True))
                 and all(access_rule(scope, m, path) for m, path in ruled)}
    missing = sorted({p.id for p in plans if p.cls == "access-control" and p.id not in declared})
    if not missing or assumed:
        return []
    return ["Access restriction missing for " + ", ".join(printable(p) for p in missing) + ".",
            "  Say who may use each request in the scope: access_rules: [{request: 'GET /route/:id', may: owner}], "
            "with may one of owner, signed-in, admin or anyone. Without --declared-access-only the Verifier "
            "assumes the restriction each comparison implies instead. For one exact path, add "
            "access_policies: [{finding_id: ID, path: /protected, allowed_roles: [account-1], "
            "denied_roles: [anonymous], restriction: 'Sign-in is required', source: 'Operator access policy'}] "
            "to the scope; use test_resources with pointer and value for a harmless field or text marker. "
            "These declarations describe expected access, not additional request permissions."]


_READINESS = ("ready", "conditional", "uncertain", "blocked", "unsupported")


def _readiness_ranks(selected, probed, needs):
    from .planning import evidence_id
    from .verification_context import unsendable_input

    ranks = dict.fromkeys((p.id for p in selected), 4)
    for p in probed:
        variants = (getattr(p, "verification_context", None) or {}).get("variants") or []
        if evidence_id(p) in needs:
            rank = 3
        elif any(unsendable_input(v) for v in variants) or not (p.endpoints or any(v.get("request") for v in variants)):
            rank = 2
        elif getattr(p, "preparation", ()) or any(v.get("prerequisites") for v in variants):
            rank = 1
        else:
            rank = 0
        ranks[p.id] = min(ranks[p.id], rank)
    return ranks


def _readiness(st, selected, probed, needs, seconds, *, test_all=False, plan_ranks=None) -> list[str]:
    """VER-071. Display the best available variant per finding without reordering or selecting anything."""
    from .planning import evidence_id

    labels = _READINESS
    ranks = plan_ranks if plan_ranks is not None else _readiness_ranks(selected, probed, needs)
    counts = Counter(ranks.values())
    rows = [("Readiness", [(f"{counts[i]} {label}", "warn" if i in (2, 3) and counts[i] else "muted")
                           for i, label in enumerate(labels)])]
    for i in (1, 2):
        if counts[i] and plan_ranks is None:
            rows.append((labels[i].capitalize(), ", ".join(fid for fid, rank in ranks.items() if rank == i)))
    scheduled = len(ranks) - counts[4] - (0 if test_all else counts[3])
    if scheduled:
        rows.append(("Time share", f"{seconds / scheduled:.1f}s per scheduled finding on average"))
    if test_all and needs:
        rows.append(("Test all", "includes blocked variants despite missing prerequisites", "warn"))
        for key in dict.fromkeys(key for key, _ in needs.values()):
            ids = dict.fromkeys(p.id for p in probed if needs.get(evidence_id(p), (None,))[0] == key)
            rows.append((_NEEDS[key][0], f"{', '.join(ids)} · {_NEEDS[key][1]}"))
    return ["", *_facts(st, rows)]


def _left_out(st, contradicted) -> list[str]:
    """The findings the run does not test because the Analyzer's code review contradicts them (VER-026)."""
    ids = list(dict.fromkeys(printable(p.id) for p in contradicted))
    if not ids:
        return []
    return ["", f"{st('Contradicted in code', 'bold')}  {_count(len(ids), 'finding')} not tested; the weakness may "
                "still exist (--test-all or --only ID tests anyway)",
            *(f"  {piece}" for piece in _wrap_whole(", ".join(ids), max(columns() - 3, 30)))]


def _run_plan(st, plan, plans, *, quiet=False, cost=None) -> list[str]:
    """The model's plan as the run uses it (VER-084): how long it took, its summary, what several findings need
    alike, then each finding in test order with its approach, what must be in place and what it builds on. Without a
    usable plan one line says why and that the usual order holds. `quiet` leaves out the findings. All text passes
    `printable`."""
    took = duration(plan.seconds) + (f" · ${cost:.2f}" if cost is not None else "")
    if plan.status != "used":
        return [f"  {st('no plan', 'warn')}: {printable(plan.reason)} ({took})",
                "  " + st("The run continues in the order of the test plan above.", "muted")]
    room = max(columns() - 1, 40)

    def text(lead: str, value: str, indent: int, role: str | None = None) -> list[str]:
        rows = _wrap_whole(printable(value), max(room - indent, 20)) if st.enabled else [printable(value)]
        return [(lead if n == 0 else " " * indent) + (st(row, role) if role else row) for n, row in enumerate(rows)]

    lines = [f"  {st('planned', 'ok')} in {took}"]
    if plan.summary:
        lines += text("  ", plan.summary, 2)
    if plan.unplanned:
        lines += text("  ", "Without an entry, tested where they stood before: " + ", ".join(plan.unplanned), 2,
                      "muted")
    if quiet:
        return lines
    if plan.shared:
        lines += ["", "  " + st("Shared preparation", "bold")]
        for shared in plan.shared:
            lines += text("  · ", f"{shared['preparation']} ({', '.join(shared['findings'])})", 4)
    lines += ["", "  " + st("Order and approach", "bold")]
    by_id = {p.id: p for p in reversed(plans)}
    num_w, id_w = len(str(len(plan.findings))), max(len(printable(fid)) for fid in plan.findings)
    sev_w = max(len(printable(by_id[fid].severity)) for fid in plan.findings)
    indent = 2 + num_w + 2 + id_w + 2
    for n, (fid, part) in enumerate(plan.findings.items(), 1):
        p = by_id[fid]
        lead = (f"  {n:>{num_w}}  {st(f'{printable(fid):<{id_w}}', 'bold')}  "
                f"{st(f'{printable(p.severity).lower():<{sev_w}}', 'muted')}  ")
        lines += text(lead, p.title or p.cwe, indent + sev_w + 2, "bold")
        for label, value in (("", part.get("approach")), ("needs ", " · ".join(part.get("needs", []))),
                             ("after ", ", ".join(part.get("builds_on", [])))):
            if value:
                lines += text(" " * indent + st(label, "muted"), value, indent + len(label))
    return lines


def _test_cases(st, plans, blocked: dict[str, tuple[str, str]], hints: dict[str, list[str]] | None = None,
                full: bool = True, ranks=None, contradicted=()) -> list[str]:
    """The test plan before the confirmation: under a heading for each category (VER-026), one line per finding the
    run tests, with its title and the requests the assessment names, those that prepare a test resource marked
    `(prepares)`. A finding
    whose declared variants differ in request or inputs adds one indented line per variant, naming its own
    request and inputs, and its line names no requests; the runner tries them in that order, skipping only
    completed equivalent tests. Variants that do not differ get no lines: the finding's line names their
    request and count. Then the findings the run cannot test, grouped by what they need and how to provide it.
    `hints` replaces a need's how-to with what is actually missing (the browser's cause). On a terminal a
    long line wraps at spaces under its title. Without `full` (in `verify`) each need gets one row with a
    few words and a pointer to `preflight`, which shows the how-tos. `contradicted` are the findings the run
    leaves out because the code review contradicts them (VER-026)."""
    if not plans:
        return _left_out(st, contradicted)
    from .agent.derivation import page_candidates
    from .locations import plan_part
    from .planning import category, category_name, evidence_id

    tested = [p for p in plans if evidence_id(p) not in blocked]
    groups: dict[str, list] = {}
    order: list[str] = []
    for p in tested:
        if p.id not in groups:
            order.append(p.id)
        groups.setdefault(p.id, []).append(p)
    # `plans` holds one entry per variant; the head counts findings, and the runs their variants add.
    findings = len({p.id for p in (*plans, *contradicted)})
    units = "locations and variants" if any(getattr(p, "location", None) for p in tested) else "variants"
    runs = f" ({len(tested)} runs with their {units})" if len(tested) > len(groups) else ""
    head = (
        f"{len(groups)} of {_count(findings, 'finding')} will be tested{runs}"
        if tested
        else "this run can test none of them"
        if findings > 1
        else "this run cannot test it"
    )
    lines = ["", f"{st('Test plan', 'bold')}     {head}"]
    id_w, sev_w = (max((len(printable(getattr(p, k) or "")) for p in tested), default=0) for k in ("id", "severity"))
    indent = " " * (2 + id_w + 2 + sev_w + 2)
    width = len(indent)
    # The findings in the order they run, under a heading for each category (VER-026); a prerequisite of another
    # category hoisted ahead of its dependant (planning.dependency_order) gets a heading of its own.
    kinds = {fid: category(groups[fid][0].cls, groups[fid][0].technique) for fid in order}

    def request(endpoint) -> str:      # whether it needs a login is settled: without an account it is not tested
        return printable(str(endpoint)).removesuffix(" (login)")

    def variant_request(p) -> tuple[str, str]:
        """`METHOD path` of the plan's variant and the inputs it names, e.g. `q (query)`."""
        variants = (getattr(p, "verification_context", None) or {}).get("variants") or []
        if not variants:
            return "", ""
        req = (variants[0] or {}).get("request") or {}
        method = printable(req.get("method") or "")
        path = printable(req.get("path") or "")
        inputs = ", ".join(f"{printable(i.get('name') or '')} ({printable(i.get('location') or '')})"
                           for i in req.get("inputs") or [])
        return f"{method} {path}".strip(), inputs

    def limitations(group):
        from .verification_context import proof_limitations

        for vp in group:
            label = printable(plan_part(vp) or vp.id)
            for note in proof_limitations(vp):
                lines.extend(f"{indent}{line}" for line in _wrap_whole(
                    f"{label}: {note}", max(columns() - 1 - width, 40)))

    for n_fid, fid in enumerate(order):
        group = groups[fid]
        p = group[0]
        if n_fid == 0 or kinds[order[n_fid - 1]] != kinds[fid]:
            size = next((k for k, other in enumerate(order[n_fid:]) if kinds[other] != kinds[fid]),
                        len(order) - n_fid)
            lines += ["", f"  {st(category_name(kinds[fid]), 'bold')}{st(' · ' + _count(size, 'finding'), 'muted')}"]
        title = printable(p.title or p.cwe or "")
        # Declared variants name their own requests: a row each when they differ, otherwise the shared one here.
        rows = [variant_request(v) for v in group] if any(getattr(v, "variant_id", None) for v in group) else []
        if getattr(p, "location", None):    # VER-082: a row per location with what the assessment names for it
            rows = [((asked, inputs) if asked else (", ".join(map(request, v.endpoints[:2])), inputs))
                    for v in group for asked, inputs in (variant_request(v),)]
        distinct = len(set(rows)) > 1 or bool(getattr(p, "location", None))
        if distinct:
            named = []
        elif rows and rows[0][0]:
            named = [rows[0][0]]
        else:
            named = list(map(request, p.endpoints[:2]))
        requests = ", ".join([*named, *(request(e) + " (prepares)" for e in getattr(p, "preparation", ()))])
        tail_parts = [requests, f"{len(group)} variants"] if len(group) > 1 and not distinct else [requests]
        tail = " · ".join(x for x in tail_parts if x) or ("" if distinct else "no request in the assessment" + (
            "; its file path may name one" if page_candidates(p.instance) else ""))       # VER-056
        if p.repository:        # an assessment of several repositories (VER-007)
            tail = printable(p.repository) + (" · " + tail if tail else "")
        if ranks and ranks.get(fid) in (1, 2):
            tail = " · ".join(filter(None, (tail, _READINESS[ranks[fid]])))
        text = title + ((" · " + tail) if tail else "")
        room = max(columns() - 1 - width, 20)
        if not st.enabled or len(text) <= room:
            spans = [(0, len(text))]
        else:       # the title on rows of its own, then the requests
            below = len(title) + 3
            spans = _spans_whole(title, room)
            spans += [(a + below, b + below) for a, b in _spans_whole(text[below:], room)] if tail else []
        for n, (a, b) in enumerate(spans):      # the title, then the requests in grey
            a, b = trim_break(text, a, b)
            lead = (f"  {printable(p.id):<{id_w}}  {st(f'{printable(p.severity).lower():<{sev_w}}', 'muted')}  "
                    if n == 0 else indent)
            rest = text[max(a, len(title)):b]
            lines.append(lead + text[a:min(b, len(title))] + (st(rest, "muted") if rest else ""))
        if distinct:
            for n, (vp, (req_text, inputs)) in enumerate(zip(group, rows, strict=True), start=1):
                vid = printable(plan_part(vp) or f"v{n}")
                body = f"{vid}  {req_text or 'no request declared'}" + (f"  {inputs}" if inputs else "")
                pieces = _wrap_whole(body, max(columns() - 1 - width, 20)) if st.enabled else [body]
                lines += [f"{indent}{st(piece, 'muted')}" for piece in pieces]
        limitations(group)
        if p.selection_reason:
            lines.append(f"    additionally selected: {printable(p.selection_reason)}")
    lines += _left_out(st, contradicted)
    if not blocked:
        return lines
    # A finding the run tests, through another variant, is not counted as not testable: the variants it cannot
    # test are named with their number next to its id, so the head's count and this one never overlap.
    tested_ids = {p.id for p in plans if evidence_id(p) not in blocked}
    variants: dict[str, dict[str, int]] = {}
    access_route = False
    blocked_ids = set()
    for p in plans:
        if evidence_id(p) in blocked:
            need = variants.setdefault(blocked[evidence_id(p)][0], {})
            need[p.id] = need.get(p.id, 0) + 1    # one entry per finding, not per variant
            if p.id not in tested_ids:
                blocked_ids.add(p.id)
            access_route |= blocked[evidence_id(p)][0] == "route" and p.cls == "access-control"
    in_places = {p.id for p in plans if getattr(p, "location", None)}
    groups = {key: [printable(fid) + (f" ({_count(n, 'test' if fid in in_places else 'variant')})"
                                      if fid in tested_ids else "")
                    for fid, n in found.items()] for key, found in variants.items()}
    partly = len({fid for found in variants.values() for fid in found} & tested_ids)
    whole = _count(len(blocked_ids), "finding")
    some = f"{'some tests' if in_places else 'variants'} of {_count(partly, 'finding')} it tests"
    who = (f"{whole}, and {some}," if blocked_ids and partly else whole if blocked_ids else some)
    lines += [
        "",
        f"{st('Not testable', 'bold')}  {who} {'needs' if len(blocked_ids) == 1 and not partly else 'need'} "
        "what this run does not have (--test-all tries anyway)",
    ]
    widths = [len(_NEEDS[key][0]) for key in groups]
    # a row of its own per need without `full`: a longer label moves only its own row, not every row's column
    label_width = max(widths) if full else max((w for w in widths if w <= 20), default=20)
    indent = 2 + label_width + 2 + (4 if full else 0)
    room = max(columns() - 1 - indent, 30)
    for key, ids in sorted(groups.items(), key=lambda group: -len(group[1])):
        label, brief, how = _NEEDS[key]
        how = (hints or {}).get(key) or how
        if key == "route" and access_route:
            brief, how = brief + _ACCESS_ROUTE[0], [*how, _ACCESS_ROUTE[1]]
        if not full:  # one row: the findings, then what to provide in a few words
            text = printable(how[0] if key == "browser" else brief)
            muted = False
            for i, piece in enumerate(_wrap_whole(f"{', '.join(ids)} → {text}", room)):
                left, arrow, right = ("", "", piece) if muted else piece.partition("→")
                muted = muted or bool(arrow)
                lines.append((f"  {st(f'{label:<{label_width}}', 'warn')}  " if i == 0 else " " * indent)
                             + left + (st(arrow + right, "muted") if arrow + right else ""))
            continue
        how = [printable(text) for text in how]
        wrapped = _wrap_whole(", ".join(ids), room) or [""]
        lines.append(f"  {st(f'{label:<{label_width}}', 'warn')}  {len(ids):>2}  {wrapped[0]}")
        lines += [" " * indent + piece for piece in wrapped[1:]]
        for n, text in enumerate(how):  # a line to copy stays whole; prose wraps
            pieces = [text] if text.startswith(("marker_file:", "callback:")) else _wrap_whole(text, room - 2)
            lines += [
                " " * indent + st(("→ " if n == 0 and i == 0 else "  ") + piece, "muted")
                for i, piece in enumerate(pieces)
            ]
    if not full:
        lines.append("  " + st(as_called("how to provide each, with lines to copy: appsec-verifier preflight, or "
                                         "docs/cli.md (Scope file)"), "muted"))
    return lines


def _verify_settings(st, assessment, target, scope, sel, limits, safe, read_only, agent_info,
                     notes=(), floor=None, guided=False, parallel=1) -> list[str]:
    """The settings before the confirmation (VER-002). The guided run has shown the logo, the assessment and its
    findings already, so they are not repeated there."""
    # `sel` may hold one entry per variant; the settings count findings.
    dyn = len({p.id for p in sel if p.status == "dynamic"})
    selected = len({p.id for p in sel})
    from .agent import SUBSCRIPTION_PROFILES
    from .agent.experiments import RECORD_CWES

    cost = ("cost not reported (subscription)" if agent_info["profile"] in SUBSCRIPTION_PROFILES
            else f"≤ ${limits.cost_limit_usd:.2f}")
    seconds = int(limits.max_duration_s)
    rate = f"{limits.rate_rps:g} requests/s" if limits.rate_rps else "no rate limit"
    from .planning import QUICK_REASON

    quick_added = len({p.id for p in sel if p.selection_reason == QUICK_REASON})
    selection = _count(dyn, "finding") + (f", severity {floor} and above" if floor else "")
    if quick_added:
        selection += f", with {quick_added} quick below it"
    if guided and floor:
        selection += " (--min-severity to change)"
    elif not guided and selected > dyn:
        selection += f" (another {selected - dyn} selected are outside supported runtime verification)"
    from .planning import category, category_name

    kinds: dict[str, set] = {}      # the findings of each category, in the order the run tests them (VER-026)
    for p in sel:
        if p.status == "dynamic":
            kinds.setdefault(category(p.cls, p.technique), set()).add(p.id)
    rows = [
        *([] if guided else [("Assessment", str(assessment))]),
        ("Selection", selection),
        *([("Categories", [(f"{category_name(k)} {len(ids)}", "bold") for k, ids in kinds.items()])]
          if kinds else []),
        ("Target", f"{target} (scope: {', '.join(scope.get('hosts', []) or [target])}, owner: "
                   f"{(scope.get('owner') or {}).get('name')})" if "owner" in scope
         else f"{target} (no scope file: only this host and port)"),
        ("Mode", "safe: only GET, HEAD and OPTIONS" if safe else
         f"intrusive · {'read-only' if read_only else 'state-changing'}", "ok" if safe else "warn"),
        # The profile's own check is not repeated: the pre-flight model test shows whether the model answers.
        ("Profile", " · ".join(v for v in (agent_info.get(k) for k in ("profile", "runtime", "auth")) if v)),
        # As the Analyzer's Models row: the model, with the reasoning effort sent where the profile sends one.
        ("Model", " · ".join(v for v in (agent_info.get("model"),
                                         agent_info.get("effort") and f"effort {agent_info['effort']}") if v)),
        ("Limits", f"{cost} · ≤ {limits.max_calls} model calls · ≤ {limits.max_requests} requests · ≤ "
                   + (f"{seconds // 60} min" if seconds % 60 == 0 else f"{seconds} s") + f" · {rate}"),
        # VER-065: findings that may send write requests are tested alone, so an intrusive run tests one at a time.
        *([("Parallel", f"{parallel} findings at the same time" if safe or read_only else
            "one finding at a time: this run may send write requests")] if parallel > 1 else []),
    ]
    for key, note in notes:
        if note:
            rows.append((key, note, "warn" if note.startswith(("unavailable", "replaces", "test details")) else None))
    legend = _RESULT_LEGEND.copy()
    if any(p.status == "dynamic" and p.cls == "access-control" and p.cwe in RECORD_CWES for p in sel):
        legend.insert(1, ("undecided · supporting evidence: review the comparison", "high"))
    if any(p.status == "dynamic" and p.confirmed_in_code for p in sel):      # VER-081
        legend.insert(1, ("confirmed in code: shown by the static analysis, no result at runtime", "bold"))
    if any(p.status == "dynamic" and p.weakness_in_code for p in sel):       # VER-081
        legend.insert(1, ("weakness only in code: a weakness in the static analysis, exploitability open, "
                          "no result at runtime", "muted"))
    if any(p.status == "dynamic" and p.contradicted_in_code and not p.left_out for p in sel):   # VER-081
        legend.insert(-1, ("contradicted in code: the code review speaks against it, no result at runtime, may still "
                           "exist", "muted"))
    rows.append(("Results", legend))
    return [*([] if guided else _title(st, "verify")), *_facts(st, rows)]


# As the report's squares (verify/report.py, VER-013): red a verified weakness, in bold when confirmed, also one shown
# without exploit (VER-066), grey one the tested requests did not verify, yellow when the run could not decide.
_VERDICT_MARK = {"confirmed": ("●", "critical", "bold"), "shown-without-exploit": ("◐", "critical"),
                 "not-reproducible": ("○", "muted"), "blocked-by-control": ("⊘", "muted"),
                 IN_CODE: ("◆", "bold"), WEAKNESS_IN_CODE: ("◇", "muted"), SUPPORTING: ("?", "high"),
                 CONTRADICTED_IN_CODE: ("◌", "muted"),
                 "inconclusive": ("?", "warn"), "not-attempted": ("·", "muted")}
# The colours explained before the first finding (VER-013), each in its own.
_RESULT_LEGEND = [("verified: a weakness to fix", "critical"),
                  ("undecided: check again", "warn"),
                  ("not verified: not shown by the tests, may still exist", "muted")]


_VERDICT_ORDER = ("confirmed", "shown-without-exploit", IN_CODE, WEAKNESS_IN_CODE, SUPPORTING, "not-reproducible",
                  "blocked-by-control", "inconclusive", CONTRADICTED_IN_CODE, "not-attempted")


def _compact_results(st: Style, results, severity, need) -> list[str]:
    """VER-013, VER-073. Use the report's finding verdict even when its variants disagree."""
    from .loader import _SEVERITY_RANK
    from .locations import located, location_results, part, tested_text
    from .verify.report import _VERDICT_LABEL, VERIFIED_VERDICTS, _display_group, _has_support, _overall

    groups: dict[str, list] = {}
    for row in results:
        groups.setdefault(row["finding_ref"]["id"], []).append(row)
    sections = {v: [] for v in _VERDICT_ORDER if v != "not-attempted"}
    skipped, missing = Counter(), Counter()
    unsupported = 0
    for fid, group in groups.items():
        verdict = _display_group(group)
        if verdict == "not-attempted":
            dynamic = [r for r in group if (r.get("eligibility") or {}).get("status") == "dynamic"]
            if not dynamic:
                unsupported += 1
                continue
            reasons = set()
            needs = set()
            for row in dynamic:
                if key := need(row):
                    needs.add(_NEEDS[key][0])
                else:
                    reasons.add(short_reason(row))
            # A limit can stop one variant while another lacks a prerequisite.
            bucket = skipped if reasons else missing
            if reasons and needs:
                reasons.add("Missing " + ", ".join(sorted(needs)))
            bucket[", ".join(sorted(reasons or needs))] += 1
        else:
            sections[verdict].append((fid, group))

    lines = ["", st("Results", "bold")]
    width = columns() - 1
    for verdict, entries in sections.items():
        if not entries:
            continue
        mark, *roles = _VERDICT_MARK[verdict]
        label = _VERDICT_LABEL[verdict].capitalize()
        lines.extend(["", st(f"{label} ({len(entries)})", *roles)])
        id_width = max(len(printable(fid)) for fid, _ in entries)
        for fid, group in sorted(entries, key=lambda item: -_SEVERITY_RANK.get(severity.get(item[0]), 0)):
            ref = group[0]["finding_ref"]
            title = printable(ref.get("title") or ref.get("cwe") or "")
            title = re.sub(r" — \S+:\d+(?::\d+)?$", "", title)
            counts = Counter(r["verdict"] for r in group)
            details = []
            names = {**_VERDICT_LABEL, **({"inconclusive": NO_RESULT} if any(map(code_no_result, group)) else {})}
            if located(group):      # VER-082: confirmed locations by name, below with the others' result
                details.append(tested_text(group))
            elif len(counts) > 1:
                details.append(", ".join(f"{counts[v]} {names[v]}" for v in _VERDICT_ORDER if counts[v]))
            elif len(group) > 1:
                details.append(_count(len(group), "variant"))
            reasons = dict.fromkeys(short_reason(r) for r in group if r["verdict"] == "inconclusive"
                                    and (r.get("limits_hit") or not r.get("supporting_evidence")))
            if located(group) and verdict in VERIFIED_VERDICTS:
                reasons = {}        # why another location is undecided is no reason of the confirmed one
            if verdict == SUPPORTING:
                reasons.pop("No conclusive proof", None)
            if verdict in CODE_STANDS:      # VER-081: a plain note after what the code shows
                details.append("runtime test: " + ", ".join([NO_RESULT, *reasons]))
            elif reasons:
                details.append(", ".join(reasons))
            suffix = "  " + " · ".join(details) if details else ""
            cells = f"{printable(fid):<{id_width}}  {severity.get(fid, ''):<8}  "
            room = max(12, width - 4 - len(cells) - len(suffix))
            if len(title) > room:
                title = title[:room - 1].rstrip() + "…"
            lines.append(f"  {st(mark, *roles)} {cells}{title}{st(suffix, 'muted')}".rstrip())

            if verdict == CONTRADICTED_IN_CODE:     # VER-081: with the reason of the code review
                lines += ["    " + st(piece, "muted") for piece in _wrap_whole(
                    f"{ATTRIBUTION}: {printable(review_reason(group))}", max(width - 4, 20) if st.enabled else 10_000)]
            for said in location_results(group, _overall) if located(group) else ():
                lines += ["    " + st(piece, "muted") for piece in _wrap_whole(
                    printable(said), max(width - 4, 20) if st.enabled else 10_000)]
            if flags := review_flags(group):
                lines.append("    " + st(" · ".join(flags), "warn"))
            for r in group:
                if _has_support(r):
                    variant = printable(part(r["finding_ref"]))
                    prefix = f"{variant} · " if variant else ""
                    text = prefix + explanation(r["supporting_evidence"])
                    for line in textwrap.wrap(text, max(width - 4, 20)):
                        lines.append("    " + st(line, "high"))

    for label, counts in (("Not attempted", skipped), ("Missing prerequisites", missing)):
        if counts:
            lines.extend(["", st(f"{label} ({counts.total()})", "muted")])
            for reason, count in counts.most_common():
                hint = ". Continue with --resume and a higher --max-duration." if reason == "Time limit" else ""
                lines.append(f"  {count}  {reason[0].upper() + reason[1:]}{hint}")
    if unsupported:
        lines.extend(["", st(f"  {_count(unsupported, 'unsupported or incomplete finding')} not listed "
                             "(--print lists them)", "muted")])
    return lines if groups else []


def _results(st: Style, doc, plans, blocked: dict[str, tuple[str, str]], *, full: bool = False,
             verbose: bool = False, browser_missing: str | None = None) -> list[str]:
    """Compact by default (VER-073). In detail (VER-013): per finding its id, severity, class, result and title, and
    under it the reason, confirmed first. A finding or variant this run could not test shows what it
    needs as its result and how to provide it as its reason. Only findings testable against the app, unless
    `full` (--print) lists every finding with its whole reason; otherwise of the agent's rationale its first
    sentence, as the done line gives it. Text from the assessment and the model passes `printable` before it
    is coloured (VER-005); on a terminal a long title or reason wraps at spaces under its column, a title
    under the id where its column is too narrow."""
    from .loader import _SEVERITY_RANK
    from .locations import part
    from .verify.report import (
        _VERDICT_LABEL,
        _display_group,
        _first_sentence,
        _has_support,
        not_verified_text,
        variant_of,
        why_not_confirmed,
    )

    severity = {p.id: printable(p.severity).lower() for p in plans}

    def need(r) -> str | None:
        """What the run lacked for a finding or variant it did not test, keyed as the test plan keys it
        (planning.evidence_id: the finding id, with a variant's digest)."""
        fr = r["finding_ref"]
        key = str(fr.get("id")) + ("-" + fr["variant_digest"][:16] if fr.get("variant_digest") else "")
        if r["verdict"] != "not-attempted":
            return None
        if key in blocked:
            return blocked[key][0]
        # VER-052: a write the run refused during the test, which --allow-intrusive would send (agent/loop.py).
        return "intrusive" if r.get("limits_hit") == "safe-mode" else None

    if not verbose and not full:
        return _compact_results(st, doc["results"], severity, need)

    declared: dict[str, list] = {}       # each finding's variants, for a reason that depends on the variant
    for p in plans:
        declared.setdefault(p.id, []).extend((getattr(p, "verification_context", None) or {}).get("variants") or [])
    grouped = {}
    for entry in doc["results"]:
        grouped.setdefault(entry["finding_ref"].get("id"), []).append(entry)
    rows = [r for r in doc["results"] if full or r["finding_ref"].get("location")
            or (r.get("eligibility") or {}).get("status") == "dynamic"]
    if not rows:
        return []
    unlisted = len({r["finding_ref"].get("id") for r in doc["results"]} - {r["finding_ref"].get("id") for r in rows})
    rows.sort(key=lambda r: (_VERDICT_ORDER.index(_display_group([r])),
                             -_SEVERITY_RANK.get(severity.get(r["finding_ref"].get("id"), ""), 0)))

    def result(r) -> str:
        if need(r):
            return f"needs {_NEEDS[need(r)][0]}"
        if no_runtime_result(r):        # VER-081: the runtime test's confidence is not that of the static analysis
            return IN_CODE_LABEL
        if contradicted_no_result(r):
            return CONTRADICTED_LABEL
        if code_no_result(r):           # VER-081: weakness only, exploitability open
            return WEAKNESS_LABEL
        return _VERDICT_LABEL[_display_group([r])] + (f" ({printable(r['confidence'])})" if r.get("confidence") else "")

    further: dict[str, list[dict]] = {}
    if not full:
        # A finding one variant confirmed needs nothing more: its untested variants are not listed with what they
        # would need, and its other tested variants stand under its line instead of as results of their own, so an
        # unconfirmed variant is not read as the finding's result. Variants alike in finding, result and reason
        # share one line that counts them.
        confirmed = {r["finding_ref"].get("id") for r in rows if r["verdict"] == "confirmed"}
        confirmed_at = {(r["finding_ref"].get("id"), r["finding_ref"].get("location"))
                        for r in rows if r["verdict"] == "confirmed"}
        for r in rows:
            # Another location of a grouped finding is listed also when it was not tested (VER-082).
            place = (r["finding_ref"].get("id"), r["finding_ref"].get("location"))
            elsewhere = r["verdict"] == "not-attempted" and place[1] and place not in confirmed_at
            if place[0] in confirmed and (elsewhere or r["verdict"] not in ("confirmed", "not-attempted")):
                further.setdefault(r["finding_ref"].get("id"), []).append(r)
        rows = [r for r in rows if r["verdict"] == "confirmed" or r["finding_ref"].get("id") not in confirmed]
    alike: dict[tuple, list[dict]] = {}
    for r in rows:
        key = (r["finding_ref"].get("id"), r["finding_ref"].get("location"), _display_group([r]),
               need(r) or r.get("rationale"))
        # Supporting steps belong to this particular variant.
        alike.setdefault((*key, id(r)) if r.get("supporting_evidence") else key, []).append(r)
    rows = [group[0] for group in alike.values()] if not full else rows
    variants = {id(group[0]): len(group) for group in alike.values()} if not full else {}
    room = columns() - 1 if st.enabled else 10_000
    id_width = max(len(printable(r["finding_ref"].get("id"))) for r in rows)
    result_width = max(len(result(r)) for r in rows)
    indent = 4                     # the reason starts under the id
    lines = ["", st("Results", "bold")]
    for r in rows:
        fr = r["finding_ref"]
        mark, *roles = _VERDICT_MARK[_display_group([r])]
        cells = (f"{printable(fr.get('id')):<{id_width}}  {severity.get(fr.get('id'), ''):<8}  "
                 f"{printable(r.get('class') or '-'):<14}  ")
        title = printable(fr.get("title") or fr.get("cwe") or "")
        used = 4 + len(cells) + result_width + 2
        head = f"  {st(mark, *roles)} {cells}{st(f'{result(r):<{result_width}}', *roles)}"
        if room - used >= 20:
            first, *more = _wrap_whole(title, room - used) or [""]
            lines += [f"{head}  {first}", *(" " * used + piece for piece in more)]
        else:
            lines += [head, *(" " * indent + piece for piece in _wrap_whole(title, max(room - indent, 20)))]
        # Under a finding the run could not test, how to provide what it needs, e.g. "run with --allow-intrusive";
        # under an inconclusive or untested one why, as the report says it (VER-024); otherwise the rationale.
        if flags := review_flags(grouped.pop(fr.get("id"), [])):
            lines.append(" " * indent + st(" · ".join(flags), "warn"))
        why = None if need(r) else why_not_confirmed(r, variant_of(r, declared.get(r["finding_ref"].get("id"))))
        rationale = str(r.get("rationale") or "")
        rationale = rationale if full else _first_sentence(rationale, len(rationale))
        if need(r):        # what the proof browser lacks here, as in the test plan (_run_hints)
            reason = browser_missing if need(r) == "browser" and browser_missing else _NEEDS[need(r)][1]
        else:
            reason = " ".join(printable(why or not_verified_text(r) or rationale).split())     # VER-013
        if _has_support(r):
            reason = explanation(r["supporting_evidence"]) + " " + reason
        if code_no_result(r):
            reason = f"Runtime test: {NO_RESULT}. {reason}".rstrip()
        if contradicted_no_result(r):
            reason = f"{ATTRIBUTION}: {printable(review_reason([r]))} {reason}"
        if fr.get("location"):
            reason = f"{printable(part(fr))}: {reason}"
        if variants.get(id(r), 1) > 1:
            reason = f"{reason} · {variants[id(r)]} variants" if reason else f"{variants[id(r)]} variants"
        if reason:
            lines += [" " * indent + st(piece, "muted") for piece in _wrap_whole(reason, max(room - indent, 30))]
        for other in further.pop(fr.get("id"), []):
            why = why_not_confirmed(other, variant_of(other, declared.get(fr.get("id"))))
            said = f"{printable(part(other['finding_ref']) or 'another variant')}: "
            said += NO_RESULT if code_no_result(other) else result(other)
            if _has_support(other):
                said += " · " + explanation(other["supporting_evidence"])
            said = " ".join(f"{said} · {printable(why)}".split()) if why else said
            lines += [" " * indent + st(piece, "muted") for piece in textwrap.wrap(
                said, max(room - indent, 30), subsequent_indent="  ", break_on_hyphens=False, break_long_words=False)]
    if unlisted:
        lines.append(st(f"  {_count(unlisted, 'unsupported or incomplete finding')} not listed (--print lists them)",
                        "muted"))
    return lines


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" + ("" if n == 1 else "s")


def _run_usage(budget: RunBudget, seconds: float, agent_info: dict, show_costs: bool) -> str:
    """The run's time and what it used: `4m10s · 23 model calls · 41 requests · $0.42 of $5.00`.
    The spend only when the run shows costs; a profile that reports none says so."""
    from .agent import SUBSCRIPTION_PROFILES

    calls = f"{budget.calls} model call" + ("s" if budget.calls != 1 else "")
    requests = f"{budget.requests} request" + ("s" if budget.requests != 1 else "")
    parts = [duration(seconds), calls, requests]
    if show_costs:
        parts.append("cost not reported (subscription)" if agent_info["profile"] in SUBSCRIPTION_PROFILES
                     else spent_text(budget.cost, budget.limits.cost_limit_usd,
                                     api_prices=not agent_info.get("api_billing", False)))
    return " · ".join(parts)


def _verify_summary(st: Style, doc, paths, extra: list[tuple[str, str]], *, project: str = "",
                    resume: str = "") -> list[str]:
    """The closing summary. `resume` is the command that continues the run, named when that would test a
    finding again; in colour only, as the project and the order of AppSec Analyzer's summary."""
    from .verify.report import _VERDICT_LABEL, _display_group

    # VER-072: the stored summary counts variant rows. Use the same verdict per finding as Markdown.
    groups: dict[str, list] = {}
    for r in doc["results"]:
        groups.setdefault(r["finding_ref"]["id"], []).append(r)
    tally = Counter(_display_group(rows) for rows in groups.values())
    code_only = sum(all((r.get("eligibility") or {}).get("status") != "dynamic"
                        and r["verdict"] == "not-attempted" for r in rows) for rows in groups.values())
    counts = [(v, tally[v]) for v in _VERDICT_ORDER if v != "not-attempted"]
    not_tested = tally["not-attempted"] - code_only
    verdicts = (*((n, _VERDICT_LABEL[v], _VERDICT_MARK[v][1]) for v, n in counts),
                (not_tested, "not tested", "muted"),
                (code_only, "unsupported or incomplete", "muted"))
    flagged = {fid: ", ".join(flags) for fid, group in groups.items() if (flags := review_flags(group))}
    reviews = [f"{printable(fid)} ({flags})" for fid, flags in flagged.items()]
    evidence = Path(paths["evidence"])
    if st.enabled:
        alike: dict[str, list[str]] = {}
        for fid, flags in flagged.items():
            alike.setdefault(flags, []).append(printable(fid))
        return _coloured_summary(st, doc, paths, extra, [(n, *rest) for n, *rest in verdicts if n],
                                 [f"{', '.join(ids)} ({flags})" for flags, ids in alike.items()],
                                 project=project, resume=resume if _unfinished(groups) else "")
    rows = [
        ("Report", f"{paths['html']} (HTML; Markdown: {Path(paths['md']).name})", "bold"),
        ("Data", f"{paths['yaml']} (YAML, for --resume and export)"),
        *([("Evidence", f"{evidence}/")] if evidence.is_dir() and any(evidence.iterdir()) else []),
        *extra,
        ("Verdicts", [(f"{n} {label}", role) for n, label, role in verdicts if n] or [("none", "muted")]),
        *([("Review", [(entry, "warn") for entry in reviews])] if reviews else []),
        *([("Model", refused)] if (refused := _refusal_facts(doc)) else []),
    ]
    return ["", st("Done", "bold"), *_facts(st, rows)]


# The rows of the closing summary that name files, after the results and the run's cost.
_SUMMARY_FILES = ("Action log", "Debug file", "Report bug", "Console", "Annotated", "Annotated report", "Guide")
# The width of the labels in AppSec Analyzer's closing summary, "Key concerns".
_SUMMARY_LABEL = 12
_SPENT = re.compile(r"\$(\d+\.\d+) of \$(\d+\.\d+)(.*)")


def _coloured_summary(st: Style, doc, paths, extra, verdicts, reviews, *, project, resume) -> list[str]:
    """The closing summary in colour, in the order of AppSec Analyzer's: the results, the run's cost, the reports,
    and last the next step. Colour marks only verdicts, open questions and paths (VER-013, VER-073)."""
    run = next((value for key, value, *_ in extra if key == "Run"), "")
    took, _, usage = run.partition(" · ")
    meta = doc["meta"]
    ended = "interrupted" if meta.get("interrupted") else "finished"
    title = " · ".join(part for part in (
        "Verification" + (f" of {printable(project)}" if project else "") + f" {ended}"
        + (f" {'after' if ended == 'interrupted' else 'in'} {took}" if took else ""),
        printable(str(meta.get("model") or ""))) if part)
    untested = ("not tested", "unsupported or incomplete")
    total = sum(n for n, *_ in verdicts)
    tested = sum(n for n, label, _ in verdicts if label not in untested)
    names = max((len(label) for _, label, _ in verdicts), default=0)
    count = max((len(str(n)) for n, *_ in verdicts), default=0)
    evidence = Path(paths["evidence"])
    files = [(key, value) for key, value, *_ in extra if key in _SUMMARY_FILES]
    # The report a person opens stands before the data.
    annotated = [value for name in ("Annotated report", "Annotated") for key, value in files if key == name]
    effort = [(key, value, "") for key, value, *_ in extra if key != "Run" and key not in _SUMMARY_FILES]
    # A longer name stands before its value, below the others, so the values keep the Analyzer's column.
    named = [f"{key}: {value}" for key, value, _ in effort if len(key) > _SUMMARY_LABEL]
    effort = [row for row in effort if len(row[0]) <= _SUMMARY_LABEL]
    effort += [("Details" if i == 0 else "", value, "") for i, value in enumerate(named)]
    rows = [
        ("Findings", [(str(total), "bold"), (f"{tested} tested", "muted")]),
        *(("", [(f"{label:<{names}}", role), (f"{n:>{count}}", "")], "  ") for n, label, role in verdicts),
        *(("Review" if i == 0 else "", [(entry, "warn")]) for i, entry in enumerate(reviews)),
        *([("Model", refused)] if (refused := _refusal_facts(doc)) else []),
        *([_cost_row(usage)] if usage else []),
        *effort,
        ("Report", f"{paths['html']} (also {Path(paths['md']).name}, {Path(paths['yaml']).name})", "accent"),
        *(("Annotated" if i == 0 else "", value, "accent") for i, value in enumerate(annotated)),
        *([("Evidence", f"{evidence}/", "muted")] if evidence.is_dir() and any(evidence.iterdir()) else []),
        *((key, value, "muted") for key, value in files if not key.startswith("Annotated")),
    ]
    if resume:
        rows += [("Next steps", resume, "accent"),
                 ("", "continues this run: findings with a verdict keep it, the others are tested", "muted")]
    return ["", st(title, "bold"), "", *_facts(st, rows, sep="", width=_SUMMARY_LABEL)]


def _unfinished(groups: dict[str, list]) -> bool:
    """Whether `--resume` would test a finding again that this run started or did not get to."""
    from .verify.report import RUN_LIMITS, VERIFIED

    return any(not any(r["verdict"] in VERIFIED for r in rows)
               and any(r["verdict"] == "inconclusive" or r.get("limits_hit") in RUN_LIMITS for r in rows)
               for rows in groups.values())


def _cost_row(usage: str) -> tuple[str, str, str]:
    """What the run used, the spend first as in AppSec Analyzer: `≈ USD 0.42 of 5.00 · 23 model calls`."""
    parts = usage.split(" · ")
    spent = [f"≈ USD {m[1]} of {m[2]}{m[3]}" for part in parts if (m := _SPENT.fullmatch(part))]
    return ("Cost" if spent else "Usage",
            " · ".join([*spent, *(part for part in parts if not _SPENT.fullmatch(part))]), "")


def _refusal_facts(doc) -> list[tuple[str, str]]:
    """VER-070: how many model calls a fallback model answered after the chosen one refused, and which tests
    ended because no model answered, as parts of the summary's Model line; none when nothing was refused."""
    from .verify.report import _counted, model_refusals

    refusals = model_refusals(doc)
    chosen = short_model(str(doc["meta"].get("model") or "")) or "the chosen model"
    total = refusals["model_calls"]
    parts = [(f"{chosen} refused {f['calls']}" + (f" of {total}" if total else "")
              + f" calls{' (' + f['refusal_category'] + ')' if f.get('refusal_category') else ''}; "
              + f"{short_model(str(f['model']))} answered instead", "warn")
             for f in refusals["fallbacks"]]
    if stopped := refusals["stopped"]:
        n = len(stopped)
        parts.append((f"{n} test{'s' if n != 1 else ''} stopped because no model answered: "
                      + ", ".join(_counted(stopped)), "warn"))
    return parts


def cmd_export(args: argparse.Namespace) -> int:
    doc, errors = read_report(Path(args.verification))
    if errors:
        return _blocked(f"The report {args.verification} cannot be exported", errors)
    ann = build_annotations(doc, verification_report=str(args.verification))
    out = Path(args.output or "analyzer-verification.json")
    if args.fmt == "yaml":
        import yaml
        out.write_text(yaml.safe_dump(ann, sort_keys=False, allow_unicode=True), encoding="utf-8")
    else:
        import json
        out.write_text(json.dumps(ann, indent=2), encoding="utf-8")
    print(f"wrote {len(ann['annotations'])} annotations → {out}")
    return EXIT_OK


_FILES = "--assessment appsec-assessment.yaml --scope scope.yaml"


def _banner(st: Style) -> str:
    head = (logo(st, version_string(), columns() - 1) if st.enabled else
            [f"AppSec Verifier {version_string()} — verify static assessment findings against a running app."])
    return "\n".join(head) + as_called(
        "\n\n"
        "Guided run:\n"
        "  appsec-verifier ASSESSMENT   asks only what has no default, then verifies\n\n"
        "Commands:\n"
        "  verify     verify selected findings against a target (safe mode by default)\n"
        "  preflight  check assessment, scope, target, logins and model; verifies nothing\n"
        "  check      show which tests this machine is ready for\n"
        "  scope      resolve and validate an authorisation scope file\n"
        "  export     re-emit verdicts for AppSec Analyzer\n"
        "  analyze-run  summarize one saved verification directory offline\n"
        "  runs       list earlier runs, or remove them after your yes\n"
        "  update     update a pipx installation of the Verifier, after your yes\n\n"
        "Examples:\n"
        "  appsec-verifier appsec-assessment.yaml\n"
        f"  appsec-verifier preflight {_FILES} --offline\n"
        f"  appsec-verifier verify {_FILES} \\\n"
        "      --identities identities.yaml --min-severity high --profile claude\n\n"
        "Options and examples of a command: appsec-verifier COMMAND --help, of the guided run:\n"
        "appsec-verifier ASSESSMENT --help. Quick start: README.md. All options: docs/cli.md."
    )


def _wrap(text: str) -> str:
    """A help description, wrapped for an 80-column terminal; the formatter keeps it as written."""
    return textwrap.fill(text, 78)


class _Parser(argparse.ArgumentParser):
    """Help with the description and examples as written. A usage error shows the
    short usage, the error and where to find the examples, not every option.
    Options are taken only as written: an abbreviation such as `--show-cost` is
    an error that names the option meant, not a silent match."""

    def __init__(self, *args, hint: str | None = None, **kwargs):
        kwargs.setdefault("formatter_class", argparse.RawDescriptionHelpFormatter)
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)
        self.hint = hint or f"Options and examples: {self.prog} --help"

    def format_usage(self):
        return as_called(super().format_usage())

    def format_help(self):
        return as_called(super().format_help())

    def error(self, message):
        if message.startswith("unrecognized arguments: "):
            known = self._option_names()
            unknown = [arg.split("=")[0] for arg in message.split(": ", 1)[1].split() if arg.startswith("--")]
            # An option of another command is no typo: say which command takes it, not "did you mean" itself.
            elsewhere = [f"{arg} is an option of {' and '.join(owners)}" for arg in unknown
                         if (owners := self._commands_with(arg))]
            # Compare names without the shared "--" prefix, which makes short unrelated flags look similar.
            names = [name[2:] for name in known if name.startswith("--")]
            meant = ["--" + match[0] for arg in unknown
                     if not self._commands_with(arg) and (match := difflib.get_close_matches(arg[2:], names, 1))]
            if meant:
                message += f"; did you mean {', '.join(meant)}?"
            if elsewhere:
                message += f"; {', '.join(elsewhere)}"
        self.exit(EXIT_BLOCKED,
                  f"{self.format_usage()}{as_called(self.prog)}: error: {message}\n{as_called(self.hint)}\n")

    def _commands_with(self, option: str) -> list[str]:
        """The commands of this parser that take `option`, for an option given to the wrong command."""
        return [name for action in self._actions if isinstance(action, argparse._SubParsersAction)
                for name, sub in action.choices.items() if option in sub._option_names()]

    def _option_names(self) -> list[str]:
        """The long options of this parser and its commands, for the suggestion after an unknown one."""
        names = []
        for action in self._actions:
            names += [name for name in action.option_strings if name.startswith("--")]
            if isinstance(action, argparse._SubParsersAction):
                names += [name for sub in action.choices.values() for name in sub._option_names()]
        return names


_PROFILE_CHOICES = ["claude", "codex-cli", "copilot-cli", "codex", "anthropic-api", "kimi"]
_PROFILE_HELP = ("claude (Claude CLI, default when interactive), codex-cli (ChatGPT login), copilot-cli "
                 "(Copilot login), codex (OPENAI_API_KEY), anthropic-api (ANTHROPIC_API_KEY), "
                 "kimi (MOONSHOT_API_KEY)")
_EFFORT_HELP = ("reasoning effort of an agent CLI profile for this run: low, medium or high, with claude also xhigh "
                "or max (default: claude low, codex-cli and copilot-cli medium)")


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="appsec-verifier", add_help=False)
    p.add_argument("-h", "--help", action="store_true", help=argparse.SUPPRESS)   # prints the banner
    p.add_argument("--version", action="store_true", help="print version and exit")
    sub = p.add_subparsers(dest="command")

    sc = sub.add_parser(
        "scope", help="resolve and validate an authorisation scope file",
        description="Validates a scope file and prints what may be contacted. Contacts nothing.",
        epilog="Example:\n  appsec-verifier scope --scope scope.yaml --target http://localhost:3000/rest/products")
    sc.add_argument("--scope", metavar="FILE", required=True, help="scope file to validate")
    sc.add_argument("--target", metavar="URL", help="also say whether this URL lies inside the scope")

    vf = sub.add_parser(
        "verify", help="verify selected findings against a target (safe mode by default)",
        usage="appsec-verifier verify --assessment FILE (--scope FILE | --url URL) [options]",
        hint="To be asked for the settings instead: appsec-verifier ASSESSMENT\n"
             "Options and examples: appsec-verifier verify --help",
        description=_wrap("Tests the selected findings against the target and writes a report. Before the first "
                          "request it asks once; --yes confirms without asking."),
        epilog="Examples:\n"
               "  High and Critical findings, with the test accounts of identities.yaml:\n"
               f"    appsec-verifier verify {_FILES} \\\n"
               "      --identities identities.yaml --min-severity high --profile claude\n\n"
               "  Only XSS and IDOR, at most USD 2, without questions (CI):\n"
               f"    appsec-verifier verify {_FILES} \\\n"
               "      --category xss,idor --cost-limit 2 --profile anthropic-api --non-interactive --yes")
    _add_run_options(vf, guided=False)

    pf = sub.add_parser(
        "preflight", help="check assessment, scope, target, logins and model; verifies nothing",
        usage="appsec-verifier preflight --assessment FILE (--scope FILE | --url URL) [options]",
        description=_wrap("Checks the assessment, scope, proxy, identities, source checkout, target, logins and "
                          "model, and tests no finding. The target and the logins are contacted only after one "
                          "confirmation."),
        epilog="Examples:\n"
               "  The files only; contacts nothing:\n"
               f"    appsec-verifier preflight {_FILES} \\\n"
               "      --identities identities.yaml --offline\n\n"
               "  Also the target, the logins and the model, after one confirmation:\n"
               f"    appsec-verifier preflight {_FILES} \\\n"
               "      --identities identities.yaml --profile claude")
    pf.add_argument("--assessment", metavar="FILE", required=True, help="appsec-assessment.yaml to check")
    pf.add_argument("--scope", metavar="FILE", help="scope file; without it, --url alone")
    pf.add_argument("--url", "--target", dest="target", metavar="URL",
                    help="URL to check (default: base_url of the scope); must lie inside the scope")
    pf.add_argument("--identities", metavar="FILE", help="test accounts by role; each login is tried once")
    pf.add_argument("--source", metavar="DIR",
                    help="checkout of the application's source code; checked for readability, and its routes "
                         "count in the test plan as in verify")
    _add_account_options(pf)
    pf.add_argument("--allow-intrusive", action="store_true",
                    help="show the test plan verify --allow-intrusive would run; sends no write request")
    pf.add_argument("--profile", choices=_PROFILE_CHOICES, metavar="PROFILE", help=f"model profile: {_PROFILE_HELP}")
    pf.add_argument("--model", help="model of the profile (default: the profile's model)")
    pf.add_argument("--effort", metavar="LEVEL", help=_EFFORT_HELP)
    _add_claude_token_option(pf)
    pf.add_argument("--offline", action="store_true",
                    help="contact nothing: neither the target, its login endpoints, nor the model provider")
    pf.add_argument("--test-model", action="store_true",
                    help="send one fixed prompt to the model; needs --cost-limit, or --max-calls 1 for "
                         "codex-cli and copilot-cli")
    pf.add_argument("--cost-limit", type=float, metavar="USD", help="with --test-model: spending limit of the call")
    pf.add_argument("--max-calls", type=int, metavar="N", help="with --test-model: call limit (subscription profiles)")
    pf.add_argument("--show-costs", action="store_true",
                    help="with --test-model: show the call's cost even with subscription billing "
                         "(default: API billing only)")
    pf.add_argument("--non-interactive", "--ci", dest="non_interactive", action="store_true",
                    help="no prompts; contacting the target then needs --yes")
    pf.add_argument("--yes", action="store_true", help="confirm contacting the target without a prompt")
    pf.add_argument("--json", action="store_true", help="print the result as JSON on stdout; never prompts")

    ck = sub.add_parser(
        "check", help="show which tests this machine is ready for",
        description=_wrap("Shows whether the model profile, the proof browser for cross-site scripting and the "
                          "sign-in in a browser can be used here, what cannot be tested without them, and how to "
                          "add them. Needs no assessment. Contacts nothing and installs nothing."),
        epilog="Example:\n  appsec-verifier check")
    ck.add_argument("--profile", choices=_PROFILE_CHOICES, metavar="PROFILE", default="claude",
                    help=f"model profile: {_PROFILE_HELP}")
    ck.add_argument("--json", action="store_true", help="print the result as JSON")

    ex = sub.add_parser(
        "export", help="re-emit a verification.yaml for AppSec Analyzer",
        description=_wrap("Converts the verdicts of a finished run into a file meant for AppSec Analyzer, "
                          "which does not read it yet. Contacts nothing."),
        epilog="Example:\n  appsec-verifier export --verification verification/verification.yaml")
    ex.add_argument("--verification", metavar="FILE", required=True, help="verification.yaml of a finished run")
    ex.add_argument("--output", metavar="FILE", help="file to write (default: analyzer-verification.json)")
    ex.add_argument("--format", dest="fmt", choices=["json", "yaml"], default="json", help="default: json")

    analysis = sub.add_parser(
        "analyze-run", help="summarize one saved verification directory offline",
        epilog="Example:\n  appsec-verifier analyze-run verification")
    analysis.add_argument("directory", type=Path, help="directory containing verification.yaml")
    analysis.add_argument("--show-costs", action="store_true", help="show available model costs at API prices")
    analysis.add_argument("--reasons", action="store_true",
                          help="also show the recorded reasons of refused steps; they are text of the agent log and "
                          "can name requests of the target")

    rn = sub.add_parser(
        "runs", help="list earlier runs, or remove them after your yes",
        description=_wrap("Lists the runs written without --output, by project and newest first, with target, "
                          "mode, verdicts, whether the run finished, and size. With --remove or --remove-older-than "
                          "it lists the runs to remove and removes them after you confirm. A run in progress stays. "
                          "Contacts nothing."),
        epilog="Examples:\n"
               "  appsec-verifier runs\n"
               "  appsec-verifier runs --remove dvwa/2026-11-13T14-30-05\n"
               "  appsec-verifier runs --remove-older-than 30")
    rn.add_argument("--remove", nargs="+", metavar="PROJECT/RUN", help="remove these runs, named as the list shows")
    rn.add_argument("--remove-older-than", type=_days, metavar="DAYS",
                    help="remove the runs that wrote nothing for more than DAYS days")

    sub.add_parser("update", help="update a pipx installation of the Verifier, after your yes",
                   description=_wrap("Reinstalls the Verifier with pipx from the source it was installed from, "
                                     "after you confirm."))

    return p


def build_guided_parser() -> argparse.ArgumentParser:
    """`appsec-verifier ASSESSMENT [options]`: the guided run (VER-031). It takes
    the `verify` options; those given replace the defaults and are not asked."""
    p = _Parser(
        prog="appsec-verifier", usage="appsec-verifier ASSESSMENT [options]",
        hint="Options and examples: appsec-verifier ASSESSMENT --help",
        description=_wrap("Guided run: reads the assessment, tests findings of severity high and above with the "
                          "claude profile, asks for the target URL when there is no scope file, then verifies "
                          "after one confirmation. Options given here replace the defaults. Without a terminal, "
                          "or with --non-interactive, nothing is asked."),
        epilog="Examples:\n"
               "  Ask for the target URL, everything else by default:\n"
               "    appsec-verifier appsec-assessment.yaml\n\n"
               "  This target, medium and above, another model; only the confirmation is asked:\n"
               "    appsec-verifier appsec-assessment.yaml --target http://localhost:3000 \\\n"
               "      --min-severity medium --profile codex-cli")
    _add_run_options(p, guided=True)
    return p


def _add_account_options(group) -> None:
    """--account, --admin-account and --login-url (VER-041)."""
    group.add_argument(
        "--account", action="append", metavar="USER[=VAR]",
        help="a test account by user name, instead of --identities; its password comes from the environment "
             "variable VAR or is asked hidden. Repeat for a second account",
    )
    group.add_argument(
        "--admin-account", action="append", metavar="USER[=VAR]",
        help="a privileged test account; it sends only GET, HEAD and OPTIONS, also with --allow-intrusive",
    )
    group.add_argument(
        "--browser-login", action="store_true",
        help="sign the test accounts in yourself, in a Chrome window the run opens at the target (single sign-on, "
             "several steps, a second factor), instead of --identities or --account; needs a terminal",
    )
    group.add_argument(
        "--login-url", metavar="URL",
        help="where --account signs in (default: the login entry point the assessment names for the target, "
             "else the login form the target URL leads to)",
    )


def _add_run_options(vf: argparse.ArgumentParser, *, guided: bool) -> None:
    """The options of `verify`, shared with the guided run. The guided run takes
    the assessment as its argument and asks for the scope when it is missing."""
    src = vf.add_argument_group("target and input")
    if guided:
        src.add_argument(
            "assessment",
            metavar="ASSESSMENT",
            help="appsec-assessment.yaml from AppSec Analyzer (older names work too)",
        )
        src.add_argument(
            "--scope",
            metavar="FILE",
            help="scope file: what may be contacted, until when, by whom "
            "(default: scope.yaml next to the assessment or here)",
        )
    else:
        src.add_argument(
            "--assessment",
            metavar="FILE",
            required=True,
            help="appsec-assessment.yaml from AppSec Analyzer (older names work too)",
        )
        src.add_argument("--scope", metavar="FILE", help="scope file: what may be contacted, until when, by whom")
    src.add_argument(
        "--url",
        "--target",
        dest="target",
        metavar="URL",
        help="URL to start from (default: base_url of the scope); must lie inside the scope. "
        "Without --scope, only this URL's host and port are contacted",
    )
    src.add_argument(
        "--identities", metavar="FILE",
        help="test accounts by role; credentials come from environment variables, sign-in in your browser or a "
             "login program",
    )
    _add_account_options(src)
    src.add_argument("--source", metavar="DIR", help="checkout of the application's source code, read by the agent")
    src.add_argument(
        "--no-plan",
        action="store_true",
        help="do not let the model plan the run before the first test; the findings run in the order of the test plan",
    )
    src.add_argument(
        "--no-earlier-hints",
        action="store_true",
        help="do not give the agent the requests with which an earlier run of this project confirmed a finding "
        "against this target, e.g. to compare Verifier versions",
    )

    sel = vf.add_argument_group(
        "findings to test",
        "Without these, findings of severity high and above."
        if guided
        else "Without these, every finding that can be tested dynamically.",
    )
    sel.add_argument("--category", metavar="LIST",
                     help="classes or techniques, comma-separated, e.g. xss,idor,sqli; quick for XSS and SQL or "
                          "NoSQL injection a read can reach")
    sel.add_argument("--severity", metavar="LIST", help="exact severities, comma-separated, e.g. critical,high")
    sel.add_argument(
        "--min-severity",
        choices=["low", "medium", "high", "critical"],
        metavar="LEVEL",
        help="lowest severity to test: low, medium, high or critical",
    )
    sel.add_argument(
        "--strict-severity",
        action="store_true",
        help="keep the severity selection exact (the default; accepted for compatibility)",
    )
    sel.add_argument(
        "--only", metavar="IDS", help="finding ids, comma-separated, e.g. T-003,T-009; overrides the other selectors"
    )
    sel.add_argument("--class", dest="cls", metavar="LIST", help="(advanced) weakness classes, comma-separated")
    sel.add_argument("--cwe", metavar="LIST", help="(advanced) CWEs, comma-separated, e.g. CWE-79,CWE-639")

    model = vf.add_argument_group("model")
    model.add_argument(
        "--profile",
        choices=_PROFILE_CHOICES,
        metavar="PROFILE",
        help=f"{_PROFILE_HELP}; required with --non-interactive",
    )
    model.add_argument("--model", help="model of the profile (default: the profile's model)")
    model.add_argument("--effort", metavar="LEVEL", help=_EFFORT_HELP)
    _add_claude_token_option(model)

    lim = vf.add_argument_group("limits", "Without these, the values in data/limits.yaml apply.")
    lim.add_argument("--cost-limit", type=float, metavar="USD", help="spending limit for model calls")
    lim.add_argument("--max-calls", type=int, metavar="N", help="model calls for the run")
    lim.add_argument("--max-requests", type=int, metavar="N", help="requests to the target for the run")
    lim.add_argument("--max-attempts", type=int, metavar="N", help="agent steps per finding")
    lim.add_argument("--max-duration", type=float, metavar="SECONDS", help="run time")
    lim.add_argument("--rate", type=float, metavar="N", help="requests per second; 0 for no rate limit")
    lim.add_argument("--parallel", type=int, metavar="N",
                     help=f"findings tested at the same time, 1 to {MAX_PARALLEL} (default {DEFAULT_PARALLEL}, "
                          f"{SUBSCRIPTION_PARALLEL} with codex-cli and copilot-cli); the limits stay "
                          "those of the run, and a finding that may send write requests is tested alone")

    mode = vf.add_argument_group("mode")
    mode.add_argument(
        "--allow-intrusive",
        action="store_true",
        help="also send marked write requests (POST, PUT, PATCH), unless the scope file says "
        "allow_state_change: false. Default: GET, HEAD and OPTIONS only",
    )
    mode.add_argument(
        "--read-only",
        action="store_true",
        help="no write requests, even with --allow-intrusive",
    )
    mode.add_argument(
        "--declared-access-only",
        action="store_true",
        help="confirm access-control findings only against restrictions the scope declares; by default the "
        "Verifier assumes the restriction a comparison implies where none is declared, and the report says so",
    )
    # The assumption is the default; the flag that once asked for it is still accepted and changes nothing.
    mode.add_argument("--accept-finding-restrictions", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument(
        "--non-interactive",
        "--ci",
        dest="non_interactive",
        action="store_true",
        help="ask nothing; every setting comes from the options",
    )
    mode.add_argument("--yes", action="store_true", help="confirm the test without a prompt; the report records it")
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="resolve selection and scope, then stop: writes nothing, contacts nothing",
    )
    mode.add_argument(
        "--test-all",
        action="store_true",
        help="also test findings this run cannot confirm (e.g. a login is needed but no test "
        "identity is given) and findings the Analyzer's code review contradicts; by default they are listed and "
        "not tested",
    )
    mode.add_argument("--headful", action="store_true", help="show the proof browser (local debugging)")

    out = vf.add_argument_group("output")
    detail = out.add_mutually_exclusive_group()
    detail.add_argument("--verbose", action="store_true", help="show individual steps and detailed results")
    detail.add_argument("--quiet", action="store_true", help="keep setup, warnings and summary, hide routine progress")
    out.add_argument(
        "--output",
        metavar="DIR",
        help="directory for the report and the evidence (default: a new private directory for each run, on Linux "
        "in ~/.local/share/appsec-verifier/runs/PROJECT/)",
    )
    out.add_argument("--report", action="store_true", help="standalone report (default)")
    out.add_argument(
        "--print", dest="print_results", action="store_true",
        help="print all findings with full reasons, including unsupported findings"
    )
    out.add_argument(
        "--show-costs",
        action="store_true",
        help="show model costs on the console even with subscription billing (default: API billing "
        "only; a subscription CLI reports none). Changes no limit",
    )
    report = out.add_mutually_exclusive_group()
    report.add_argument(
        "--resume",
        action="store_true",
        help="continue the report in --output, or without it the newest run for this assessment and target: "
        "findings with a verdict keep it, the others are tested",
    )
    report.add_argument(
        "--overwrite",
        action="store_true",
        help="replace a report already in --output (without this or --resume, such a report stops the run)",
    )
    out.add_argument(
        "--log-reasoning",
        action="store_true",
        help="ask the test agent to state with each step what it concludes and why; saved in agent-log.jsonl and "
        "shown on the console, with refused steps also shown without --verbose (more model output per step)",
    )
    out.add_argument(
        "--console-log",
        nargs="?",
        const="plain",
        choices=("plain", "color"),
        default=None,
        help="also save the console output as console.log in the output directory, without the status line; "
        "plain leaves out the colour codes (default), color keeps the console's colour",
    )
    out.add_argument(
        "--annotate",
        action="store_true",
        help="also write copies of the assessment and of the Analyzer's HTML and Markdown reports next to it, with the "
        "verdict, rating after verification and proof of each tested finding; the originals stay unchanged",
    )
    out.add_argument(
        "--screenshots",
        type=screenshot_option,
        metavar="CLASSES",
        help="classes that get screenshots, comma-separated: xss, access-control, injection, "
        "open-redirect, path-traversal, ssrf, session; or none (default: all)",
    )


COMMANDS = ("scope", "verify", "preflight", "check", "export", "runs", "analyze-run", "update")


def _stdin_is_terminal() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except KeyboardInterrupt:       # a verify run already handles it and writes its report (runner.py)
        print("\ninterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED
    except BrokenPipeError:         # the reader of a pipe, such as `head`, has what it wanted
        with open(os.devnull, "w") as sink:     # so Python's flush at exit does not fail again
            os.dup2(sink.fileno(), sys.stdout.fileno())
        return EXIT_ERROR
    except Exception as exc:        # noqa: BLE001 - a defect ends the command with a message, not a traceback
        sys.stdout.flush()
        print("\n" + "\n".join(printable(line) for line in unexpected_error(exc).split("\n")), file=sys.stderr)
        return EXIT_ERROR


def _main(argv: list[str] | None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and not argv[0].startswith("-") and argv[0] not in COMMANDS:
        from .guided import run_guided
        args = build_guided_parser().parse_args(argv)
        if (code := _use_claude_token_variable(args)) is not None:
            return code
        return run_guided(args, interactive=not args.non_interactive and _stdin_is_terminal())
    args = build_parser().parse_args(argv)
    if args.version:
        print(version_string())
        return EXIT_OK
    if args.command == "scope":
        return cmd_scope(args)
    if args.command in ("verify", "preflight") and (code := _use_claude_token_variable(args)) is not None:
        return code
    if args.command == "verify":
        return cmd_verify(args)
    if args.command == "preflight":
        return cmd_preflight(args)
    if args.command == "check":
        from .readiness import check_command
        return check_command(args.profile, as_json=args.json)
    if args.command == "export":
        return cmd_export(args)
    if args.command == "analyze-run":
        from .verify.analysis import analyze

        try:
            print(analyze(args.directory, show_costs=args.show_costs, reasons=args.reasons))
        except (OSError, ValueError):
            print("Cannot analyze this directory. Check verification.yaml and its size.", file=sys.stderr)
            return EXIT_BLOCKED
        return EXIT_OK
    if args.command == "runs":
        from .runs import runs_command
        return runs_command(args.remove, args.remove_older_than)
    if args.command == "update":
        from .update import UpdateError, update_installation
        try:
            return update_installation()
        except UpdateError as exc:
            print(f"{called_as()}: error: {exc}", file=sys.stderr)
            return EXIT_BLOCKED
    print(_banner(Style.for_stream(sys.stdout)))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
