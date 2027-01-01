"""`claude` profile: Claude CLI (`claude -p`) with its login or external
credentials, as AppSec Analyzer uses it (VER-023, VER-028, VER-060). The counterpart is
the Analyzer's `scripts/runtime/analyst_host.py`; this profile is stricter
(`--setting-sources ""`, `--permission-mode dontAsk`) and stays so.

Each step is one `claude -p` call without built-in tools, MCP servers, settings,
customizations, skills or session persistence, in an empty working directory.
Every call checks the session's init event: any tool besides StructuredOutput,
an MCP server, a permission denial, or a call of any other tool counts as a
confinement breach. Only a call named like one of the Verifier's own actions is
not: nothing ran, and the first such call is taken as the answer if it is a valid
step, otherwise the planner asks for the step once more (VER-015). The cost
the CLI reports is charged in USD; with a subscription login it is the
API-equivalent value, not a charge, and the console shows it only with
--show-costs. A stop the model reports instead of an answer, such as a
refusal, is named as with anthropic-api and not repeated (VER-015); the
category the CLI reports for a refusal, such as `cyber`, goes with it. When the
CLI's fallback model answered after a refusal, the action log names that model
and the category (VER-017). As in
AppSec Analyzer, the CLI bills the API when ANTHROPIC_API_KEY is set or its
login reports an API key or a cloud provider.

A step prompt goes to the CLI as one message of several text blocks with cache
markers, so a finding's next step reads the steps before it from the provider's
prompt cache (VER-060). The CLI by itself marks only the system prompt and the
end of the message, which changes with every call. It forwards a caller's
markers and drops only its own with DISABLE_PROMPT_CACHING, as observed with
Claude CLI 2.1.357 and used by AppSec Analyzer; its documentation does not
describe the first.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile

from .hosts import (
    ACTION_CALLED,
    STOP_FAILURES,
    HostReply,
    HostUnavailable,
    call_process,
    check_model_name,
    classify,
    host_env,
    model_id,
    png_base64,
    refusal_category,
    run_process,
    usage_counts,
)
from .steps import ACTION_NAMES, STEP_SCHEMA, called_step, prompt_blocks

# claude-sonnet-5 at effort low: claude-sonnet-5-5 refuses many security calls (`cyber`) and the CLI falls back with
# a cold cache; at low effort claude-sonnet-5 was the cheapest and fastest setting the effort PoC of 2026-12-13
# measured, with no confirmation lost against medium (VER-023).
DEFAULT_MODEL = "claude-sonnet-5"
DEFAULT_EFFORT = "low"
# The first block of every step prompt. Its marker ends the part all findings with the same instructions share: the
# CLI's marker on the system prompt is off then, and the finding's own text follows.
_HEAD = "The finding and its recorded steps follow.\n"
# A marker finds an earlier entry at most 20 blocks back. The controls the Verifier sends by itself can add many steps
# between two calls, so a second marker stands this many blocks before the last one.
_LOOKBACK = 18
_SUBTYPE = re.compile(r"error_[a-z_]{1,40}")
_ALLOWED_SESSION_TOOLS = {"StructuredOutput"}   # the tool --json-schema adds; nothing else
# ANTHROPIC_API_KEY and CLAUDE_CODE_OAUTH_TOKEN pass through: like Analyzer, the
# CLI uses them when set and its own login otherwise.
_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "TMPDIR", "CLAUDE_CONFIG_DIR",
        "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")


class ClaudeHost:
    label = "Claude CLI"
    profile = "claude"
    # The Claude CLI's --effort levels; the operator may choose one per run, else the documented one is sent (VER-023).
    EFFORTS = ("low", "medium", "high", "xhigh", "max")
    effort: str | None = DEFAULT_EFFORT

    def __init__(self, binary: str, version: str, *, model: str, auth: str, environ, run=run_process,
                 api_billing: bool = False):
        self.binary, self.version, self.model, self.auth = binary, version, model, auth
        self.api_billing = api_billing
        self.env = host_env(environ, _ENV)
        self.env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        # A login's calls would write the cache for an hour at twice the input price; a finding's steps follow each
        # other within minutes, and every read renews an entry (VER-060).
        self.env["FORCE_PROMPT_CACHING_5M"] = "1"
        self.run = run
        self.broken: str | None = None

    @classmethod
    def resolve(cls, *, model: str | None, environ, which=shutil.which, run=run_process) -> ClaudeHost:
        model = check_model_name(model or DEFAULT_MODEL)
        binary = which("claude")
        if not binary:
            raise HostUnavailable("Claude CLI (`claude`) was not found on PATH")
        env = host_env(environ, _ENV)
        api_billing = False
        try:
            with tempfile.TemporaryDirectory(prefix="appsec-verifier-claude-check-") as cwd:
                code, out, _ = run([binary, "--version"], input="", cwd=cwd, env=env, timeout=30)
                version = out.strip() if code == 0 else ""
                if env.get("ANTHROPIC_API_KEY"):
                    auth, api_billing = "API key", True
                elif env.get("CLAUDE_CODE_OAUTH_TOKEN"):
                    auth = "OAuth token"
                else:
                    code, out, _ = run([binary, "auth", "status", "--json"], input="", cwd=cwd, env=env, timeout=30)
                    status = json.loads(out or "{}")
                    if not (isinstance(status, dict) and status.get("loggedIn") is True):
                        raise HostUnavailable("Claude CLI is not logged in; run `claude auth login`")
                    auth = "login"
                    api_billing = bool(status.get("apiKeySource")) or status.get("apiProvider") not in (
                        None, "firstParty")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise HostUnavailable(f"could not query Claude CLI: {type(exc).__name__}") from exc
        return cls(binary, version, model=model, auth=auth, environ=environ, run=run, api_billing=api_billing)

    supports_images = True   # through --input-format stream-json, for an evidence review (VER-042)
    caps_call_cost = True    # --max-budget-usd stops a call at the allowance it is given (VER-015, VER-065)

    def command(self, system: str, max_usd: float | None, *, schema=None, stream_input=False) -> list[str]:
        return [
            self.binary, "-p",
            "--model", self.model,
            "--safe-mode",                      # no CLAUDE.md, skills, plugins, hooks, MCP servers, agents
            "--restricted",                     # no command- or code-running tools
            "--tools", "",                      # no built-in tools at all
            "--strict-mcp-config",              # no MCP servers (none are passed)
            "--setting-sources", "",            # no user/project/local settings
            "--disable-slash-commands",
            "--no-session-persistence",         # no transcript on disk
            "--permission-mode", "dontAsk",
            "--permission-prompts", "none",     # anything that would prompt is denied
            "--output-format", "stream-json", "--verbose",
            *(["--input-format", "stream-json"] if stream_input else []),   # one user message of several blocks
            "--json-schema", json.dumps(schema if schema is not None else STEP_SCHEMA),
            "--system-prompt", system,
            *(["--max-budget-usd", f"{max_usd:.2f}"] if max_usd is not None else []),
            *(["--effort", self.effort] if self.effort else []),
        ]

    def call(self, system: str, prompt: str, timeout: float, budget, *, schema=None, images=()) -> HostReply:
        content, env = None, None
        if images:
            content = [*({"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                                      "data": png_base64(image)}} for image in images),
                       {"type": "text", "text": prompt}]
        elif len(blocks := prompt_blocks(prompt)) > 1:
            content, env = _marked(blocks), {"DISABLE_PROMPT_CACHING": "1"}
        if content is not None:
            prompt = json.dumps({"type": "user", "message": {"role": "user", "content": content}}) + "\n"
        with tempfile.TemporaryDirectory(prefix="appsec-verifier-claude-") as cwd:
            result = call_process(self, self.command(system, budget.call_allowance(), schema=schema,
                                                     stream_input=content is not None),
                                  input=prompt, cwd=cwd, timeout=timeout, env=env)
        if isinstance(result, HostReply):
            return result
        code, out, err = result
        try:
            init, final, refused, fallback, called = _events(out)
        except ValueError:
            return HostReply(error="output is not JSON lines")
        cost = (final or {}).get("total_cost_usd")
        usd = float(cost) if isinstance(cost, int | float) and not isinstance(cost, bool) else None
        usage = usage_counts((final or {}).get("usage"))
        breach = _breach(init, final, {name for name, _ in called})
        if breach:
            return HostReply(usd=usd, breach=breach, usage=usage)
        if code != 0 or final is None or final.get("is_error"):
            stop = (final or {}).get("stop_reason")
            if refused is not None or stop == "refusal":
                # The model or its safeguard declined and no fallback answered; the stream names the category.
                kind = f"{refused}, " if refused else ""
                return HostReply(usd=usd, error=f"{STOP_FAILURES['refusal']} ({kind}exit {code})", usage=usage)
            if isinstance(stop, str) and stop in STOP_FAILURES:
                # The model's own stop, as anthropic-api names it: on a refusal after its structured answer the CLI
                # drops the answer and reports subtype success with is_error (Claude CLI 2.1.330).
                return HostReply(usd=usd, error=f"{STOP_FAILURES[stop]} (exit {code})", usage=usage)
            subtype = (final or {}).get("subtype")
            detail = " ".join(str(x) for x in (subtype, (final or {}).get("result"), err) if x)
            # The CLI's own error kind (e.g. error_max_turns) says why; a fixed token, never provider prose.
            kind = f"{subtype}, " if isinstance(subtype, str) and _SUBTYPE.fullmatch(subtype) else ""
            return HostReply(usd=usd, error=f"{classify(detail)} ({kind}exit {code})", usage=usage)
        if init is None:
            return HostReply(usd=usd, error="session did not report its tool set", usage=usage)
        if any(name not in _ALLOWED_SESSION_TOOLS for name, _ in called):
            # What the model answered after the failed tool call rests on an outage that was none; the first call
            # does not. An answer before it leaves open which of the two the model meant.
            step = called_step(*called[0], schema if schema is not None else STEP_SCHEMA)
            if step is None:
                return HostReply(usd=usd, error=ACTION_CALLED, usage=usage)
            return HostReply(step=step, usd=usd, usage=usage, fallback=fallback, called_as_tool=True)
        return HostReply(step=final.get("structured_output"), usd=usd, usage=usage, fallback=fallback)


def _marked(blocks: list[str]) -> list[dict]:
    """The step prompt's blocks as message content with at most four cache markers, the API's limit: after the fixed
    first block, the seed and the last recorded step, and one further back. The last block changes with every call; a
    marker there would be written and never read."""
    content = [{"type": "text", "text": text} for text in (_HEAD, *blocks)]
    last = len(content) - 2
    for n in {0, 1, last, max(1, last - _LOOKBACK)}:
        content[n]["cache_control"] = {"type": "ephemeral"}
    return content


def _events(stdout: str) -> tuple[dict | None, dict | None, str | None, dict | None, list[tuple]]:
    """The init and result events, the category of a refusal no later turn or fallback model overcame ("" when
    the CLI names none, None without a refusal), the fallback model that answered after a refusal, and the name and
    input of each tool call of the model, in order."""
    init = final = refused = fallback = None
    called: list[tuple] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if not isinstance(event, dict):
            continue
        kind, subtype = event.get("type"), event.get("subtype")
        if kind == "system" and subtype == "init":
            init = event
        elif kind == "result":
            final = event
        elif kind == "system" and subtype == "model_refusal_no_fallback":
            refused = refusal_category(event.get("api_refusal_category")) or ""
        elif kind == "system" and subtype == "model_refusal_fallback":
            refused = None
            category = refusal_category(event.get("api_refusal_category"))
            fallback = {"fallback_model": model_id(event.get("fallback_model")) or "unknown",
                        **({"refusal_category": category} if category else {})}
        elif kind == "assistant" and isinstance(event.get("message"), dict):
            content = event["message"].get("content")
            called += [(str(block.get("name")), block.get("input"))
                       for block in (content if isinstance(content, list) else [])
                       if isinstance(block, dict) and str(block.get("type")).endswith("tool_use")]
            stop = event["message"].get("stop_reason")
            details = event["message"].get("stop_details")
            if stop == "refusal":
                refused = refusal_category(details.get("category") if isinstance(details, dict) else None) or ""
            elif stop is not None:
                refused = None       # a later complete turn overcame the refusal
    return init, final, refused, fallback, called


def _breach(init: dict | None, final: dict | None, called: set[str]) -> str | None:
    if init is not None:
        tools = init.get("tools")
        if not isinstance(tools, list):
            return "the session did not report its tool set"
        extra = set(map(str, tools)) - _ALLOWED_SESSION_TOOLS
        if extra:
            return f"the session offered tools {sorted(extra)}"
        if init.get("mcp_servers"):
            return "the session loaded MCP servers"
    if final is not None and final.get("permission_denials"):
        return "the session attempted a tool call"
    if called - _ALLOWED_SESSION_TOOLS - ACTION_NAMES:    # a fixed reason: the name is the model's own text
        return "the session attempted a tool call"
    return None
