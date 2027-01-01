"""The progress of a `verify` run on the console, in the look of AppSec Analyzer (VER-005, VER-013, VER-015,
VER-016, VER-017, VER-024, VER-026, VER-039, VER-042, VER-046, VER-065, VER-066, VER-072, VER-073, VER-076,
VER-079, VER-081, VER-084, VER-088).

A grouped finding shows its result at its first confirmation and again after its other locations (VER-082).
Compact progress heads each test with the finding's title and code location in a rule and, under it, its severity,
category and request, shows a refused step or a stop as a block without the grid's columns (VER-079), and combines
all variants once their shared review is complete. Its duration
sums the time spent on that finding, including reviews and excluding unrelated work.
In colour, compact progress has no grid: the run's elapsed time, ETA and time budget stand once under each finding's
heading, the result stands under it on the left, and its duration and the run's spend at the right edge. Findings
tested at the same time show no run times under their headings, since these would jump back from one to the next.
With --verbose each event is one grid entry, ``TIME  FINDING  EVENT  PROGRESS  ELAPSED  ETA  BUDGET  DETAIL``.
FINDING is the finding under test with its position among the findings that get a probe. EVENT is
``start`` and ``done`` for a finding's bounds, ``agent`` when an agent starts or finishes, ``·`` for an
agent step, ``proof`` for the proof check, ``↻`` for a step the step contract refused and ``⚠`` for a
limit that stopped the finding. A blank line sets each finding apart.
A refused step names the action the agent attempted. With --log-reasoning (VER-079) each step also shows the
agent's reasoning on a row of its own, a refusal's reason stands in full, and a step the Verifier refused is
shown without --verbose as well.
The findings of a category (VER-026) stand between lines outside the grid, unlike AppSec Analyzer's phases,
whose bounds are grid entries, since FINDING here holds findings: before them an underlined heading,
``SQL injection: testing 2 findings`` with the name in bold, after them its name with the count of each result in
that result's colour and the time the category took. The further variants and locations of findings tested
once follow under a heading of their own, ``Second round: 5 further variants``, and without a
closing line.
The ``start`` entry gives the finding's title, then its severity and the requests the assessment names. Under a
category's heading it leaves out the class, and the title when it only repeats the category's name; under the
further variants the class follows the severity. The ``agent`` entry after it says that the test agent started:
its model in AppSec Analyzer's short form (``Sonnet 4.5``) and runtime, its step budget, the identities it may act
as and whether it may read source code. A finding an earlier run-wide limit stopped gets no agent entries, since
no agent starts for it. A step entry first says in plain words what the step does, the agent's note or, without
one, a fixed description, and what its result shows for the proof (a script executed, the marker file read, a
callback hit, highlighted) or that it failed; then the request it tested with its query and body, the status or
error and how long the model took to propose the step. An action's internal name is never shown. The controls the
Verifier sends for an accepted experiment (VER-011, VER-049, VER-053, VER-057) form a block: an entry with what the
experiment tests and the question its controls answer, then one entry per control with what it is (``normal``,
``true``, ``false``, ``break`` …), the value it sends and the result; a second round that repeats the first one's
answers is one entry, and a ``check`` entry says whether the controls confirm the weakness. A ``check`` entry
also says when the proof check sent a claimed verdict back to the agent and why. When the agent finishes, an
``agent`` entry says so, then a ``result`` entry says what the checked proof established, verified or not
verified, in the verdict's colour, or why the finding is undecided (VER-009 to VER-013). No entry is green: a
result's colour says what it asks of the reader (VER-013). The evidence reviewer of VER-042 gets ``agent``
entries for its start and end as well.
The ``done`` entry gives the verdict, marked and highlighted, and for an inconclusive or untested finding
why, led by the kind of reason as the report gives it, otherwise the first sentence of the agent's
rationale; once a finding's last variant is done, a ``rating`` entry follows when the rating after
verification differs from the Analyzer's (VER-039). The evidence reviewer's corrections and issues show
their first sentence as well, as the report does. When the run shows costs (API billing, or
``--show-costs`` as in AppSec Analyzer), an entry after model calls gives the run's spend so far
(``run $0.42``), the ``done`` entry the run's spend against its cost limit, and the status line the run's
spend as it grows; on a terminal the amounts are highlighted. Unlike AppSec Analyzer, which gives a step's
own cost as well, the grid shows only the running total. Under the ``done`` entry a line names each
screenshot the finding produced, with its path in the output directory: ``proof`` when the Verifier checked
the verdict's proof, otherwise ``img``. PROGRESS counts findings with at least one finished attempt.
ELAPSED and BUDGET use the run budget's clock. ETA extrapolates from finished runs,
excluding pre-flight time. Unlike the Analyzer, the grid also shows the time budget left.

On a terminal, and with colour forced off one, an entry's parts stand on rows of their own, a step's technical
detail and reasoning grey under the FINDING column, and a long row wraps at spaces under its column, at most
``MAX_COLUMNS`` wide as in AppSec Analyzer; where that column leaves too little room, the entry continues under
the time, as there. The lines between the entries, a category's heading and closing line, wrap at the
same width. On a terminal a status line under
the grid is redrawn every ``TICK_SECONDS`` with a spinner, a progress bar, the category and the finding's place in
it (``Cross-Site Scripting (XSS) 2 of 3``), the run's spend, the running step (``Sonnet 4.5 plans`` while the
model call runs, otherwise the request) and its age. While the question for a higher cost ceiling waits
(budget_prompt.py), the status line is away. Off a terminal (CI, logs) a line follows after ``HEARTBEAT_SECONDS``
without output, and without colour each entry is one plain line. Text from the assessment, the model or the
target passes the run's redaction and `printable` before it is shown, so no credential value, line break or
escape sequence from it reaches the console.

When a run tests findings at the same time (VER-065), `ParallelProgress` keeps the grid as above: each finding's
entries stand together in the planned order, with the times they happened, and a line before the first category
says so. On a terminal each finding under test has a row above the status line, as AppSec Analyzer shows the
components it analyses side by side: a spinner, the finding's id and title, a bar of the steps its agent has taken,
the running step and its age. The status line then names no single finding: it gives the run's spend, the findings
running and the runs done, and PROGRESS counts findings.

With ``--console-log``, `console_log` copies what `verify` prints to standard output and standard error to
``console.log`` in the output directory, without colour codes or, ``color``, with the console's colour; the
status line is left out.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from collections import Counter
from collections.abc import Sequence
from contextlib import contextmanager

from .agent.experiments import agent_controls
from .locations import located, location_results, plan_part, tested_text
from .planning import category, category_name, evidence_id
from .preflight import printable
from .static_evidence import (
    ATTRIBUTION,
    CODE_STANDS,
    CONTRADICTED_IN_CODE,
    IN_CODE,
    NO_RESULT,
    WEAKNESS_IN_CODE,
    review_reason,
)
from .term_style import MAX_COLUMNS as _WIDEST
from .term_style import Style, columns, trim_break
from .verify.effort import RunEffort, short_reason
from .verify.probes import proof_shown
from .verify.report import (
    _ORDER,
    _VERDICT_LABEL,
    VERIFIED_VERDICTS,
    _display_group,
    _first_sentence,
    _lead,
    _overall,
    not_verified_text,
    review_flags,
    why_not_confirmed,
)
from .verify.supporting import SUPPORTING, explanation

UNITS_LABEL = "running"     # the ID column of the first row of findings under test (VER-026)
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_ANSI = re.compile(r"\033\[[0-9;]*m")
# As the report's squares (verify/report.py, VER-013): red a verified weakness, yellow undecided, grey not verified by
# the tested requests. A finding shown without exploit (VER-066) in the colour of a confirmed one, set apart by its
# mark and, unlike every other verdict, not in bold, so a confirmed finding stands out more.
_VERDICT_ROLES = {"confirmed": "critical", "shown-without-exploit": "critical", "not-reproducible": "muted",
                  "blocked-by-control": "muted", IN_CODE: "bold", WEAKNESS_IN_CODE: "muted",
                  CONTRADICTED_IN_CODE: "muted", SUPPORTING: "high",
                  "inconclusive": "warn", "not-attempted": "muted"}
# What a checked negative verdict's proof showed, on the proof line (VER-013).
_NEGATIVE_SHOWN = {"blocked-by-control": "the application refused the attack",
                   "not-reproducible": "the attack showed no effect"}
# The results compact progress sets on a background (VER-073): proven at runtime, and confirmed by static analysis.
_BADGE_ROLES = {"confirmed": "verified_badge", IN_CODE: "code_badge"}
_VERDICT_MARKS = {"confirmed": "●", "shown-without-exploit": "◐", "not-reproducible": "○", "blocked-by-control": "⊘",
                  IN_CODE: "◆", WEAKNESS_IN_CODE: "◇", CONTRADICTED_IN_CODE: "◌", SUPPORTING: "?", "inconclusive": "?"}
_EVENT_ROLES = {"start": "accent", "agent": "agent", "rating": "accent", "↻": "warn", "⚠": "warn"}
_SEVERITIES = ("critical", "high", "medium", "low")
_FURTHER = "Further tests of findings tested once"     # the group after the categories (VER-026)
_NBSP = "\xa0"       # keeps the run's spend and the model time whole across a wrap, as in AppSec Analyzer
# A redraw begins a synchronized update and hides the cursor, then shows it again; terminals without
# synchronized updates ignore the mode. The cursor stays at the line start, as in AppSec Analyzer.
_FRAME_OPEN = "\033[?2026h\033[?25l\r"
_FRAME_CLOSE = "\r\033[?25h\033[?2026l"
_CLEAR = "\r\033[K"
_CLIP = 80
_TEXT = 12      # where the text under a result or refused step starts in the view without the grid
_ROOM = 30      # the narrowest a wrapped entry's rows get before the entry continues under the time
_MODEL_ID = re.compile(r"(?:claude-)?(haiku|sonnet|opus|fable)(?:-(\d+)(?:-(\d{1,2}))?)?(?:-\d{8})?")


def short_model(model: str) -> str:
    """A model as the grid names it, as AppSec Analyzer's ``short_model`` does: ``Sonnet 5.5`` for
    ``claude-sonnet-5-5``, ``Haiku`` for ``haiku``; an ID of another form without its vendor prefix."""
    match = _MODEL_ID.fullmatch(model)
    if not match:
        return model.removeprefix("claude-")
    family, major, minor = match.groups()
    return " ".join(part for part in (family.capitalize(), f"{major}.{minor}" if minor else major) if part)


def duration(seconds: float) -> str:
    """``45s``, ``3m05s``, ``1h02m``."""
    seconds = max(0, round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, rest = divmod(seconds, 60)
    return f"{minutes}m{rest:02d}s" if minutes < 60 else f"{minutes // 60}h{minutes % 60:02d}m"


def spent_text(cost: float, limit: float, *, api_prices: bool = False) -> str:
    """``$0.42 of $10.00``; ``… at API prices`` when a subscription pays and the amount is only the
    API-equivalent value the Claude CLI reports."""
    return f"${cost:.2f} of ${limit:.2f}" + (" at API prices" if api_prices else "")


def _line(*parts) -> list[tuple]:
    """One row of an entry as segments ``(text, *roles)``: the parts joined by `` · ``, empty ones left
    out. A part is a string, a segment, or a list of segments."""
    line: list[tuple] = []
    for part in parts:
        segments = [(part,)] if isinstance(part, str) else [part] if isinstance(part, tuple) else part
        if not any(segment[0] for segment in segments):
            continue
        if line:
            line.append((" · ",))
        line.extend(segments)
    return line


def _spans(text: str, first: int, rest: int) -> list[tuple[int, int]]:
    """Where ``text`` breaks into rows of at most ``first``, then ``rest`` characters: at the last space
    that fits, which is dropped with a ``·`` beside it, or inside a word longer than the row."""
    spans, start, width = [], 0, first
    while len(text) - start > width:
        cut = text.rfind(" ", start, start + width + 1)
        if cut <= start:
            spans.append((start, start + width))
            start += width
        else:
            spans.append((start, cut))
            start = cut + 1
        width = rest
    spans.append((start, len(text)))
    return [trim_break(text, a, b) for a, b in spans]


def _minutes(seconds: float) -> str:
    """``<1m``, ``13m``, ``1h05m``."""
    if seconds < 60:
        return "<1m"
    hours, minutes = divmod(int(seconds // 60), 60)
    return f"{minutes}m" if not hours else f"{hours}h{minutes:02d}m"


_REASONING = 1200      # VER-079: the agent's reasoning and a refusal's reason in full (agent/steps.py)


def _clip(text, limit: int = _CLIP) -> str:
    text = printable(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _variant_detail(plan) -> str | None:
    """For a location or variant, its name and its own request, so siblings of one finding do not read alike."""
    variant = plan_part(plan)
    variants = (getattr(plan, "verification_context", {}) or {}).get("variants") or []
    if not variant or not variants:
        return " · ".join([variant, *map(str, getattr(plan, "endpoints", ())[:2])]) if variant else None
    request = variants[0].get("request") or {}
    path = request.get("path")
    route = f"{request.get('method', 'GET')} {path}" if path else None
    return f"{variant} · {route}" if route else variant


def _named_request(plan) -> str:
    """The request the assessment names for this test, with its inputs where it declares them, as in the test plan:
    ``GET /search · q (query)``; empty without one."""
    variants = (getattr(plan, "verification_context", None) or {}).get("variants") or []
    request = (variants[0].get("request") or {}) if variants else {}
    if not request.get("path"):
        return ", ".join(str(e).removesuffix(" (login)") for e in getattr(plan, "endpoints", ())[:2])
    inputs = ", ".join(f"{i.get('name') or ''} ({i.get('location') or ''})" for i in request.get("inputs") or [])
    return f"{request.get('method') or 'GET'} {request['path']}" + (f" · {inputs}" if inputs else "")


def _action(tool: str, args: dict) -> str:
    """What a tool call does, in a few words: ``GET /rest/basket/2 as alice``, with the query and the
    body the agent chose, where an injection's payload sits."""
    if tool == "http_request":
        path = str(args.get("path", ""))
        text = f"{_clip(args.get('method') or 'GET', 10)} {_clip(path)}"
        params = args.get("params")
        if isinstance(params, dict) and params:
            query = "&".join(f"{key}={value}" for key, value in params.items())
            text += _clip(("&" if "?" in path else "?") + query, 60)
        if isinstance(args.get("json"), dict):
            text += " " + _clip(json.dumps(args["json"], ensure_ascii=False, separators=(",", ":")), 60)
    elif tool == "browser_check":
        text = f"browser {_clip(args.get('path', ''))}"
    elif tool == "read_source":
        line = args.get("around_line")
        text = f"source {_clip(args.get('path', ''))}" + (f":{line}" if isinstance(line, int) else "")
    else:
        text = _clip(tool, 40)
    return text + (f" as {_clip(args['role'], 40)}" if args.get("role") else "")


# An experiment's form by the first plan field it sets: what it tests and the question its controls answer.
_EXPERIMENT_FORMS = (
    ("exposure", "exposure check of {path}",
     "is the declared content served without credentials, unlike the path next to it?"),
    ("signed_in", "comparison of {path} signed in and without credentials",
     "does the request without credentials get the account's answer, unlike a random path?"),
    ("error_probe", "engine-error test of {input}",
     "does a syntax-breaking character raise an engine error that its balanced counterpart does not?"),
    ("name_template", "name test of {input}",
     "does an unknown name raise an evaluation error that names the language knows do not?"),
    ("auth_artifact", "login bypass test of {input}",
     "does the true condition get a login artifact that opens the protected resource, and the false one not?"),
    ("sql_marker", "marker test of {input}",
     "does each condition's computed marker come back in its own answer only?"),
    ("expression_template", "expression test of {input}",
     "does each answer show the value its own expression computes?"),
)
# A control's label in the action log (AgentTools.control_labels) as the block names it; the value it sends tells
# a second pair from the first.
_CONTROL_NAMES = {"baseline": "normal", "true, second pair": "true", "false, second pair": "false",
                  "delayed, second pair": "delayed", "anonymous": "without credentials"}
_CONTROL_INPUTS = {"query": "params", "path": "path_inputs", "body": "body_inputs"}  # where a plan's input sits
_ROUND = re.compile(r"(.*) #(\d+)")
# What a step does in plain words, when it has no note of the agent's: the Verifier's own steps and a step whose
# note a host dropped. The step's technical detail stands on the row under it.
_DOING = {
    "http_request": "Sending a request to the target",
    "browser_check": "Opening the page in the proof browser",
    "read_source": "Reading the source code",
    "find_source": "Looking for a file in the source code",
    "search_source": "Searching the source code",
    "read_context": "Reading the finding's analysis context",
    "read_response": "Rereading recorded answers",
    "derive_request": "Deriving a request from an earlier step",
    "check_prerequisite": "Checking a prerequisite in recorded answers",
    "plan_test": "Planning a test",
    "revise_observation": "Correcting what the experiment observes",
    "send_controls": "Sending the experiment's controls",
    "archive_probe": "Uploading a test archive",
    "presentation_request": "Asking the test agent to present its evidence",
    "presentation_feedback": "Sending the presentation back for correction",
    "qa_feedback": "Technical QA asks for a follow-up",
}
_DESCRIBED = ("http_request", "browser_check", "read_source")     # the tools `_action` describes in detail


def _experiment_title(plan: dict, role: str) -> list[str]:
    """What an experiment tests, with its input and identity, and the question its controls answer."""
    where = {"path": _clip(plan.get("path", "")),
             "input": f"{_clip(plan.get('input_name', ''), 40)} ({_clip(plan.get('input_location', ''), 10)})"}
    form = next(((field, title, question) for field, title, question in _EXPERIMENT_FORMS if plan.get(field)), None)
    timing = plan.get("kind") == "timing"
    if form:
        field, title, question = form
    elif agent_controls(plan):
        field, title = "", ("timing" if timing else "boolean") + " test of {input} with values the agent chose"
        question = ("does the delayed value answer later?" if timing
                    else "do the true and false values answer differently?")
    else:
        field, title = "", ("timing" if timing else "boolean") + " test of {input}"
        question = ("does the delayed condition answer 2 to 5 seconds later than the normal one?" if timing else
                    "do the true and false conditions answer differently, each alike in every round?")
    title = title.format(**where)
    if field not in ("exposure", "signed_in"):
        title += f" as {_clip(role, 40)}" if role else ""
        title += "" if field == "auth_artifact" else ", each control twice"
    return [title + ":", question]


def _control_value(plan: dict, args: dict) -> str:
    """The value a control sends in the experiment's input; for a comparison, the path it reads."""
    if plan.get("exposure") or plan.get("signed_in") or not plan.get("input_name"):
        return _clip(args.get("path", "")) if plan else _action("http_request", args)
    name = str(plan["input_name"])
    location = _CONTROL_INPUTS.get(plan.get("input_location"), plan.get("input_location"))
    values = args.get(location) if isinstance(args.get(location), dict) else {}

    def text(value):
        return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    if name in values:
        return _clip(text(values[name]), 100)
    shown = [f"{key}={text(value)}" for key, value in values.items() if str(key).startswith(name + "[")]
    return _clip("&".join(shown), 100) if shown else _action("http_request", args)


def _status(result: dict) -> list:
    """A tool result's status and size."""
    parts = [str(result["status"])] if isinstance(result.get("status"), int) else []
    if isinstance(result.get("length"), int):
        parts.append(f"{result['length']} B")
    elif result.get("body_withheld"):          # an engine error or login artifact, never shown to a model
        parts.append("body withheld")
    return parts


def _proof_words(result: dict) -> list:
    """What a tool result shows that a proof needs, highlighted."""
    parts = []
    if "executed" in result:
        parts.append(("script executed", "critical", "bold") if result["executed"] else "no script executed")
    if result.get("marker_read"):
        parts.append(("marker file read", "critical", "bold"))
    if result.get("callback_hit"):
        parts.append(("callback hit", "critical", "bold"))
    return parts


def _outcome(result: dict) -> list[tuple]:
    """A tool result as segments; what a proof needs stands out."""
    if result.get("error"):
        return [(f"error: {_clip(result['error'], 160)}",)]
    return _line(*_status(result), *_proof_words(result)) or [("done",)]


class _StatusGuard:
    """Stands in for a terminal stream while the status line is live: whatever else in the process
    prints there first removes the status line, which the next tick draws again below it."""

    def __init__(self, stream, progress: RunProgress):
        self.stream, self._progress = stream, progress

    def write(self, text: str) -> int:
        with self._progress._lock:
            if text:
                self._progress._clear()
            return self.stream.write(text)

    def __getattr__(self, name: str):
        return getattr(self.stream, name)


class ConsoleLog:
    """The copy of the console for ``console.log``. What is printed before the output directory exists is
    held until `start` names the file, and dropped if the run ends before that; from then on every line is
    written as it comes, so a cut-off run keeps its log. The status line's redraws are not copied, and
    ``plain`` leaves out the colour codes."""

    def __init__(self, *, plain: bool = False):
        self._plain = plain
        self._lock = threading.Lock()
        self._held: list[str] = []
        self._fh = None
        self.path = None

    def start(self, path, *, append: bool = False) -> None:
        """Write to ``path``, owner-only; ``append`` continues it (--resume), otherwise it is replaced."""
        from .output_files import open_log

        with self._lock:
            self._fh = open_log(path, append)
            self._fh.write("".join(self._held))
            self._held = []
            self.path = path

    def write(self, text: str) -> None:
        if text == _CLEAR or text.startswith(_FRAME_OPEN):
            return
        if self._plain:
            text = _ANSI.sub("", text)
        with self._lock:
            if self._fh is not None:
                self._fh.write(text)
            else:
                self._held.append(text)

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None
            self._held = []


class _Tee:
    """Stands in for standard output or error during `verify`: writes go to the console and to the log."""

    def __init__(self, stream, log: ConsoleLog):
        self.stream, self._log = stream, log

    def write(self, text: str) -> int:
        written = self.stream.write(text)
        self._log.write(text)
        return written

    def __getattr__(self, name: str):
        return getattr(self.stream, name)


@contextmanager
def console_log(*, plain: bool = False):
    """Copy standard output and error to a `ConsoleLog` until the block ends."""
    log = ConsoleLog(plain=plain)
    out, err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _Tee(out, log), _Tee(err, log)
    try:
        yield log
    finally:
        sys.stdout, sys.stderr = out, err
        log.close()


class RunProgress:
    """The run's progress grid on ``stream`` (standard error by default).

    The runner calls `begin`, then `finding`, `agent_finished` and `finished` per finding with a probe;
    the agent loop calls `activity` before each model or tool call and `step` with each action-log record.
    `close` stops the status line and must run however the run ends.
    """

    TICK_SECONDS = 0.2
    HEARTBEAT_SECONDS = 120
    BAR_WIDTH = 12
    MAX_COLUMNS = _WIDEST       # AppSec Analyzer's DEFAULT_COLUMNS: longer lines are hard to read on a wide window

    def __init__(self, stream=None, *, model: str | None = None, runtime: str | None = None,
                 max_steps: int | None = None, roles=(), source: bool = False, redact=None, timing=None,
                 spent=None, cost_limit: float = 0.0, api_prices: bool = False,
                 live: bool | None = None, clock=time.time, env=None, out_dir=None, detail="verbose",
                 reasoning: bool = False):
        self.detail = detail
        self.reasoning = reasoning is True     # VER-079: the run asks the agent for its reasoning
        self.effort = RunEffort()
        self._completed = set()
        self._finding_seconds = Counter()
        self._attempts_done = 0
        self._outlook = []
        self._variant_names = {}
        self._further = "variant"
        self._testing = False
        self._stream = sys.stderr if stream is None else stream
        self._out_dir = out_dir           # where the evidence paths of a result lie
        env = os.environ if env is None else env
        self.st = Style.for_stream(self._stream, env)
        if live is None:
            try:
                live = self._stream.isatty() and env.get("TERM") != "dumb"
            except (AttributeError, ValueError):
                live = False
        self.live = live
        self._sections = self.st.enabled and detail == "compact"     # titled sections instead of the grid
        self._together = False      # ParallelProgress: findings are tested at the same time
        self._block = False         # a refused step's block stands above the finding's result
        self._short = False         # the ETA exceeds the time budget left
        self._model = _clip(short_model(str(model)), 40) if model else "the model"
        self._redact = redact
        # The test agent's start entry: what tests the finding, with which budget and authority.
        who = " via ".join(part for part in (self._model if model else "", _clip(runtime or "", 40)) if part)
        names = _clip(self._text(", ".join(str(role) for role in roles)), 60)
        self._agent = _line(who, f"≤{max_steps} steps" if max_steps else "",
                            f"identities {names}" if names else "no identities",
                            "source code" if source else "")
        self._timing = timing
        self._warned_time = False
        self._spent, self._cost_limit, self._api_prices = spent, cost_limit, api_prices   # spent: None hides costs
        self._step_spent_at = 0.0       # the spend when the finding began or an entry last showed it
        self._clock = clock
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._shown = False
        self._paused = False        # a question waits for the operator: no status line, no heartbeat
        self._status_lines = 1      # the rows the status line takes, with the findings tested at the same time
        self._units = None          # ParallelProgress: () -> (the findings under test, the runs finished)
        self._on_resume = None      # ParallelProgress: called when a question to the operator is over
        self._frame = 0
        self.total = self.number = 0            # findings of the grid, and the number of the one under test
        self.runs = self.runs_started = self.runs_done = 0     # each variant counts for the time estimate
        self._numbers: dict = {}                # each finding's number; it keeps it when tested again later
        self._kinds: dict = {}                  # each finding's category (VER-026)
        self._locations: dict = {}              # the locations of each grouped finding, in test order (VER-082)
        self._order: list = []                  # the findings in the order the run tests them
        self._group: str | None = None          # the category shown, or _FURTHER
        self._group_size = 0                    # its findings, or for _FURTHER its runs
        self._group_ids: list = []              # its findings that have started
        self._group_runs = 0                    # its runs that have started
        self._group_verdicts: dict = {}         # the verdicts of its findings' runs, for its closing line
        self._group_at = self._group_end = 0.0  # when its first run started and its last finished
        self._last_id = None
        self._id = ""
        self._id_width = 0
        self._steps, self._noted = 0, False
        self._explained = False         # a proof entry said why the finding has no proof
        self._reviewing = False         # an evidence reviewer started and has not finished
        self._planned = False           # a plan of the current finding was already accepted
        self._plan: dict = {}           # the finding's latest accepted plan, whose controls a block shows
        self._series: dict | None = None    # the control block being shown: its rows, and a later round's held back
        self._review_from = None        # when the current evidence review started
        self._review_time = 0.0         # time of the finding's evidence review, kept off its done line
        self._activity, self._activity_at = "", 0.0
        self._asked: tuple[int, float] | None = None     # (step, when the model call for it began)
        self._took: tuple[int, float] | None = None      # (step, how long the model took to propose it)
        self._fallback_told = False     # VER-070: the run said once that a fallback model answers after refusals
        self.started = self.last = self._finding_at = clock()
        self._completion = (0, self.started)  # ETA: the runs finished, and when the last finished

    # ── events ────────────────────────────────────────────────────────────────

    def begin(self, plans: list) -> None:
        """Start the grid for the findings with a probe; without any, nothing is shown. `plans` holds one entry
        per variant, in the order the run tests them; the grid numbers findings, so the variants of one finding
        share its number, and PROGRESS counts distinct findings with a finished attempt."""
        self._order = list(dict.fromkeys(plan.id for plan in plans))
        self._kinds = {plan.id: category(getattr(plan, "cls", None), getattr(plan, "technique", None))
                       for plan in plans}
        self._locations = {}
        for plan in plans:
            if (place := getattr(plan, "location", None)) and place not in self._locations.setdefault(plan.id, []):
                self._locations[plan.id].append(place)
        self._numbers = {}
        self._group, self._group_verdicts, self._last_id = None, {}, None
        self.runs, self.runs_started, self.runs_done = len(plans), 0, 0
        self.total = total = len(self._order)
        self.effort = RunEffort(total, self.runs)
        self._completed.clear()
        self._finding_seconds.clear()
        self._attempts_done = 0
        self._outlook = []
        self._variant_names = {evidence_id(p): name for p in plans if (name := plan_part(p))}
        # What the second round holds: further variants, or tests where a finding has several locations (VER-082).
        self._further = "test" if any(getattr(p, "location", None) for p in plans) else "variant"
        self._warned_time = False
        if not total:
            return
        self.started = self.last = self._clock()
        self._completion = (0, self.started)
        self._id_width = len(f"{total}/{total} ") + max(len(_clip(plan.id, 16)) for plan in plans)
        if self.detail == "quiet":
            return
        sys.stdout.flush()      # the run settings above, when both streams go to one log
        if not self._sections:
            self._write("")
            fields = self._fields("PROGRESS", "ELAPSED", "ETA", "BUDGET" if self._timing else "")
            self._write(self.st(f"{'TIME':<8}  {'FINDING':<{self._id_width}}  {'EVENT':<7}  "
                                f"{fields}  DETAIL", "muted", "bold"))
        self._thread = threading.Thread(target=self._ticker, name="appsec-verifier-progress", daemon=True)
        if self.live:
            if not isinstance(sys.stderr, _StatusGuard):
                sys.stderr = _StatusGuard(sys.stderr, self)
            if sys.stdout.isatty() and not isinstance(sys.stdout, _StatusGuard):
                sys.stdout = _StatusGuard(sys.stdout, self)
        self._thread.start()

    def finding(self, plan, *, agent: bool = True) -> None:
        """The finding's ``start`` entry; ``agent`` off when no agent starts for it."""
        with self._lock:
            self._testing = agent
            if agent:
                self.effort.start(plan.id)
            self._end_series()
            # A finding that comes back after another one is tested again or, once confirmed, only recorded
            # (VER-026); from then on only those follow.
            again = plan.id in self._numbers and plan.id != self._last_id
            kind = _FURTHER if again or self._group == _FURTHER else self._kinds.get(plan.id) or category(
                getattr(plan, "cls", None), getattr(plan, "technique", None))
            if kind != self._group:
                self._close_group()
                self._open_group(kind, plan.id)
            elif self.number and self.detail == "verbose":
                self._write("")         # sets the finding apart from the one before
            if plan.id not in self._group_ids:
                self._group_ids.append(plan.id)
            self._group_runs += 1
            self.runs_started += 1
            self._last_id = plan.id
            # Another variant of the same finding keeps its number, also when it is tested later (VER-026).
            self.number = self._numbers.setdefault(plan.id, len(self._numbers) + 1)
            self._id = _clip(plan.id, 16)
            self._steps, self._activity, self._noted, self._explained = 0, "", False, False
            self._planned, self._plan = False, {}
            self._review_from, self._review_time = None, 0.0
            self._asked = self._took = None
            self._finding_at = self._clock()
            self._step_spent_at = self._spent() if self._spent is not None else 0.0
            if self.detail != "verbose":
                if self.detail == "compact" and agent:
                    self._heading(plan, again)
                return
            title = _clip(self._text(plan.title or plan.cwe or "")) or "-"
            # Under a category's heading the class goes unsaid, and a title that only repeats the category's name.
            grouped = kind != _FURTHER
            if grouped and title.casefold() == category_name(kind).casefold():
                title = ""
            severity = _clip(self._text(plan.severity or ""), 10).lower()
            # A variant names its own request and key, so its line differs from its siblings'; otherwise the
            # finding's named requests.
            requests = _variant_detail(plan) or ", ".join(str(e) for e in getattr(plan, "endpoints", ())[:2])
            self._record("start", *([[(title, "bold")]] if title else []),
                         _line((severity, severity if severity in _SEVERITIES else "muted"),
                               "" if grouped else _clip(plan.cls or "-", 20), _clip(self._text(requests), 120)))
            if agent:
                self._record("agent", _line(("▶ test agent started", "agent", "bold"), self._agent))

    def _heading(self, plan, again: bool) -> None:
        """Compact progress before a test (VER-073): the finding, its title and code location in a rule across the
        grid's width, under it its severity, category and the request the assessment names. A finding with several
        locations says which one is tested, and a test after the other findings that it is the second round. Last comes
        the approach of the run's plan (VER-084), once per finding."""
        title = _clip(self._text(plan.title or plan.cwe or "")) or "-"
        code = self._text(getattr(plan, "location", None) or getattr(plan, "instance", None) or "").replace("\\", "/")
        spot = _clip(code.rsplit("/", 1)[-1], 60)
        if spot and spot not in title:      # the Analyzer puts the location of most findings into the title
            title += f" — {spot}"
        name = f"{self.number}/{self.total} {self._id} · {title}"
        width = min(columns(), self.MAX_COLUMNS) - 1
        fill = width - len(name) - 4
        state = self._state(self._clock()) if self._sections and not self._together else ""
        self._block = False
        self._write("")
        self._write(self._fit([("── ", "muted"), (name, "agent", "bold"),
                               *([(" " + "─" * fill, "muted")] if fill > 0 else [])], hang=3))
        severity = _clip(self._text(plan.severity or ""), 10).lower()
        spots = self._locations.get(plan.id, [])
        place = getattr(plan, "location", None)
        which = f"location {spots.index(place) + 1} of {len(spots)}" if len(spots) > 1 and place in spots else ""
        request = _clip(self._text(_named_request(plan)), 120)
        # Without a request the path says which part of the application is tested: many files share a name.
        where = _clip(code, 120) if not request and _clip(code, 120) not in title else ""
        self._write(self._spread([("   ",), *_line(
            (severity, severity if severity in _SEVERITIES else "muted"),
            category_name(self._kinds.get(plan.id) or category(plan.cls, getattr(plan, "technique", None))),
            "second round" if again else "", which,
            where, request or "no request in the assessment")], state, hang=3))
        part = (getattr(plan, "context", None) or {}).get("run_plan") or {}     # VER-084
        if part.get("approach") and not again:
            self._write(self._fit([("   ",), ("Plan  ", "muted"), (_clip(self._text(part["approach"]), 400),)], hang=9))

    def activity(self, step: int, of: int, tool: str | None = None, args: dict | None = None) -> None:
        """What runs now, for the status line and the heartbeat: a model call or a tool call."""
        what = self.doing(step, of, tool, args)
        with self._lock:
            now = self._clock()
            if tool is None:
                self._asked = (step, now)
            elif self._asked is not None and self._asked[0] == step:
                self._took = (step, now - self._asked[1])
            self._activity, self._activity_at = what, now

    def doing(self, step: int, of: int, tool: str | None = None, args: dict | None = None) -> str:
        """``step 3/12 · Sonnet 4.5 plans``: the step and what runs in it, a model call or a tool call."""
        what = f"{self._model} plans" if tool is None else _action(tool, self._text(args or {}))
        return f"step {step}/{of} · {what}"

    def step(self, record: dict) -> None:
        """One line per tool call, refused step and stopping limit of the action log (VER-017)."""
        record = self._text(record)
        number = record.get("step")
        with self._lock:
            self._activity = ""
            if isinstance(number, int):
                self._steps = number
            head = f"step {number}"
            control = record.get("control") if isinstance(record.get("control"), str) else ""
            if control and record.get("tool") == "http_request":
                self._control(head, control, record)
                return
            self._end_series()
            if record.get("tool") == "experiment":
                self._experiment_result(head, record)
                return
            note = _clip(record["note"]) if isinstance(record.get("note"), str) else ""
            # VER-079: the agent's reasoning on a row of its own, and a refusal's reason in full.
            why = ([[("why: " + _clip(record["reasoning"], _REASONING), "muted")]]
                   if self.reasoning and isinstance(record.get("reasoning"), str) and record["reasoning"] else [])
            full = _REASONING if self.reasoning else 160
            args = record.get("args") if isinstance(record.get("args"), dict) else {}
            action = _action(str(record["tool"]), args) if "tool" in record else ""
            # VER-017: a fallback model that answered after the chosen one refused is named in place of "model".
            fallback = record.get("answered_by") if isinstance(record.get("answered_by"), str) else ""
            who = short_model(fallback).replace(" ", _NBSP) if fallback else "model"
            if fallback and not self._fallback_told:
                # VER-070: once per run, what a step naming another model means.
                self._fallback_told = True
                other = short_model(fallback)
                category = record.get("refusal_category") if isinstance(record.get("refusal_category"), str) else ""
                self._record("!", _line(f"{self._model} refused" + (f" ({_clip(category, 40)})" if category else "")
                                        + f": {other} answers instead",
                                        f"here and in every step that names {other}"), role="warn")
            took = f"{who}{_NBSP}{duration(self._took[1])}" if self._took and self._took[0] == number else ""
            if fallback and not took:
                took = f"answered{_NBSP}by{_NBSP}{short_model(fallback).replace(' ', _NBSP)}"
            cost = self._run_cost() if record.get("stopped") or record.get("refused") or action else []
            self._noted = self._noted or bool(record.get("stopped") or record.get("refused"))
            if record.get("tool") == "proof_feedback":
                # The proof check refused a claimed confirmation and the agent gets another try (agent/loop.py).
                result = record.get("result") if isinstance(record.get("result"), dict) else {}
                missing = result.get("missing") if isinstance(result.get("missing"), list) else []
                reason = _clip(missing[0], 200) if missing else "the class's proof is missing"
                self._record("check", _line(head, [("✗ verdict not accepted", "warn", "bold"), (f": {reason}", "warn")],
                                            "back to the agent", cost), role="warn")
            elif record.get("stopped"):
                # A test agent that made no progress was stopped; it did not reach a budget (limits.py).
                stop = "stopped" if record.get("stopped") == "stagnation" else "stopped by limit"
                reason = f"{stop}: {_clip(record.get('reason', ''), 240)}"
                if self.detail != "verbose" and record.get("stopped") == "stagnation":
                    reason = "Stopped after repeated failed actions"
                if self.detail == "compact":
                    said = "".join(text for text, *_ in _line(note, action, reason))
                    self._step_block(head, [(f"⚠ {said}", "warn")], "", cost)
                else:
                    self._record("⚠", _line(head, note, action, reason, cost))
            elif record.get("refused"):
                # The step contract refused what the planner proposed; the proposal names what was attempted.
                if self.detail == "compact":
                    if self.reasoning:
                        proposal = record.get("proposal")
                        self._step_block(head, [("✗ ", "warn"), (note or "Proposing a step", "bold")],
                                         took, cost, record.get("reasoning"),
                                         proposal if proposal not in ("", "{}", "null") else "", record["refused"],
                                         named="Proposal")
                    return
                attempted = (_line(f"attempted: {_clip(record['proposal'], full)}")
                             if isinstance(record.get("proposal"), str) and record["proposal"] not in ("", "{}", "null")
                             else [])
                self._record("↻", _line(head, f"refused: {_clip(record['refused'], full)}", cost),
                             below=[*([[(text, "muted") for text, *_ in attempted]] if attempted else []), *why])
            elif record.get("tool") == "technical_review":
                # The technical QA's outcome after the agent, no step of its own (agent/loop.py); with an objection
                # it stands beside the verdict, so its first one is shown (VER-046).
                result = record.get("result") if isinstance(record.get("result"), dict) else {}
                issues = [i for i in result.get("issues") or [] if isinstance(i, dict)]
                detail = _clip(str(issues[0].get("detail") or ""), 240) if issues else ""
                head = f"Technical QA: {_clip(str(result.get('status') or ''), 40)}"
                if result.get("status") == "stopped" and result.get("reason"):
                    head = _clip(self._text(str(result["reason"])), 240)     # why, e.g. a failed model call
                if self.detail == "verbose" or result.get("status") != "clear":
                    self._record("qa", _line(head, detail, cost))
            elif action:
                # The request tested against the target in its own colour, on its own row under the note when
                # there is one.
                result = record.get("result") if isinstance(record.get("result"), dict) else {}
                if record["tool"] == "plan_test" and result.get("accepted"):
                    # One row: the request and, for a revision, the plan's own note. The report keeps the whole
                    # plan (Test planning, verify/report.py).
                    reason = (args.get("strategy") or {}).get("revision_reason") or args.get("note") or ""
                    label = "plan revised" if self._planned else "test plan"
                    self._planned, self._plan = True, args
                    # VER-015: a first plan whose proof needs more steps than are left raises the bound.
                    bound = f"≤{result['max_steps']} steps" if isinstance(result.get("max_steps"), int) else ""
                    self._record("plan", _line(label, _clip(args.get("path", "")), bound,
                                               _clip(reason, 180) if reason else ""))
                    return
                # First what the step does in plain words and what it showed for the proof, or that it failed; on
                # a grey row under it the request, its status and size, the model's time and the run's spend.
                tool = str(record["tool"])
                if self.detail == "compact":
                    if self.reasoning and result.get("error_kind") in ("refused", "schema"):
                        self._step_block(head, [("✗ ", "warn"), (note or _DOING.get(tool, tool), "bold")],
                                         took, cost, record.get("reasoning"),
                                         action if tool in _DESCRIBED else "", result.get("error"))
                    return
                said = [("failed", "warn")] if result.get("error") else _line(*_proof_words(result))
                first = _line(head, [(note or _DOING.get(tool, tool),), *([(" → ",), *said] if said else [])])
                status = ([(f"error: {_clip(result['error'], full)}",)] if result.get("error")
                          else _line(*_status(result)))
                detail = [(action,), *([(" → ",), *status] if status else [])] if tool in _DESCRIBED else status
                tail = [(text, "muted") if not roles else (text, *roles)
                        for text, *roles in _line(detail, took, cost)]
                # A step the Verifier refused, by its schema or its rules, is marked as one (VER-079).
                event = "↻" if self.reasoning and result.get("error_kind") in ("refused", "schema") else "·"
                if detail:
                    self._record(event, first, hang=len(head) + 3, below=[tail, *why])
                else:
                    self._record(event, _line(first, tail), below=why)

    def _step_block(self, head: str, title: list[tuple], took: str, cost: list[tuple], idea=None, action=None,
                    refused=None, *, named: str = "Request") -> None:
        """A refused step or a stop in compact progress (VER-079), under the finding's heading and so without its ID
        and the run's columns: time, step and what was attempted, then on labelled rows the agent's reasoning, the
        request or proposal and the reason for the refusal. Without colour and terminal one line, as each entry."""
        now = self._clock()
        meta = [(text, "muted") for text, *_ in _line(took, cost)]
        rows = [(label, _clip(text, _REASONING), role) for label, text, role in (
            ("Idea", idea, "muted"), (named, action, "muted"), ("Refused", refused, "warn"))
            if isinstance(text, str) and text]
        stamp = time.strftime("%H:%M:%S", time.localtime(now))
        lead = [(f"  {stamp}  ", "muted"), (f"{head:<7}  ",)]
        first = [*lead, *title, *([("  ",), *meta] if meta else [])]
        if self.st.enabled or self.live:
            left = _TEXT if self._sections else sum(len(text) for text, *_ in lead)
            label_width = max((len(label) for label, *_ in rows), default=0) + 2
            self._write("")
            if self._sections:
                self._block = True
                self._write(self._spread([(f"{stamp}  ", "muted"), *title, (f"  {head}", "muted")], took, hang=_TEXT))
            else:
                self._write(self._fit(first, hang=left + 2))
            for label, text, role in rows:
                self._write(self._fit([(" " * left,), (f"{label:<{label_width}}", "muted"), (text, role)],
                                      hang=left + label_width))
        else:
            self._write(self._fit(_line(first, *(f"{label}: {text}" for label, text, _ in rows))))
        self.last = now

    def _control(self, head: str, label: str, record: dict) -> None:
        """One control the Verifier generated and sent for the accepted plan (agent/loop.py), in the plan's block:
        the block's first control opens it with what the experiment tests. A control of a later round is held back
        until the block ends, where one entry stands for a round that repeats the first one's answers."""
        args = record.get("args") if isinstance(record.get("args"), dict) else {}
        result = record.get("result") if isinstance(record.get("result"), dict) else {}
        match = _ROUND.fullmatch(label)
        name, round_ = (match.group(1), int(match.group(2))) if match else (label, 1)
        role = _clip(args["role"], 40) if args.get("role") else ""
        if name == "as the account":
            name = f"signed in as {role}" if role else "signed in"
        else:
            name = ("break" if name.startswith("break ") else "balanced" if name.startswith("balance ")
                    else _CONTROL_NAMES.get(name, name))
        outcome = _outcome(result)
        if self._plan.get("kind") == "timing" and type(result.get("elapsed_ms")) is int:
            outcome = _line(outcome, f"{result['elapsed_ms'] / 1000:.1f}s")
        row = {"head": head, "round": round_, "name": _clip(name, 60), "value": _control_value(self._plan, args),
               "outcome": outcome}
        if self._series is None:
            self._series = {"rows": [], "held": []}
            title = (_experiment_title(self._plan, role) if self._plan
                     else ["controls the Verifier generated for the accepted plan:"])
            self._record("·", _line(title[0]), *([[(title[1], "muted")]] if len(title) > 1 else []))
        if self._series["held"] or round_ > 1:
            self._series["held"].append(row)
        else:
            self._series["rows"].append(row)
            self._control_row(row)

    def _control_row(self, row: dict) -> None:
        self._record("·", _line(row["head"], [(row["name"], "agent")], [(row["value"],), (" → ",), *row["outcome"]]),
                     hang=len(row["head"]) + 3)

    def _end_series(self) -> None:
        """Close the control block: the held rows of a later round, or one entry when they repeat the first round."""
        series, self._series = self._series, None
        if not series or not series["held"]:
            return
        held, first = series["held"], series["rows"]

        def shown(row):
            return row["name"], row["value"], "".join(segment[0] for segment in row["outcome"])

        if (len(held) <= len(first) and all(row["round"] > 1 for row in held)
                and all(shown(a) == shown(b) for a, b in zip(held, first, strict=False))):
            start, end = held[0]["head"].split()[-1], held[-1]["head"].split()[-1]
            steps = f"step {start}" if len(held) == 1 else f"steps {start}–{end}"
            self._record("·", _line(steps, f"round {held[0]['round']}: same answers as round 1"))
            return
        for row in held:
            self._control_row(row)

    def _experiment_result(self, head: str, record: dict) -> None:
        """Whether the controls just sent confirm the weakness, as the Verifier's check told the agent (VER-011)."""
        result = record.get("result") if isinstance(record.get("result"), dict) else {}
        if result.get("proof") == "holds" and result.get("level") == "shown-without-exploit":
            self._record("check", _line(head, [("◐ the controls show the weakness without an exploit", "critical")]),
                         role="critical")
            return
        if result.get("proof") == "holds":
            self._record("check", _line(head, [("✓ the controls confirm the weakness", "critical", "bold")]),
                         role="critical")
            return
        if result.get("proof") == "negative-only":
            text = [("the controls can support a negative verdict only", "warn", "bold"),
                    (": the agent chose their values", "warn")]
        else:
            reason = _clip(str(result.get("reason") or "the class's proof is missing"), 200)
            text = [("✗ the controls do not confirm it", "warn", "bold"), (f": {reason}", "warn")]
        self._record("check", _line(head, text), role="warn")

    def evidence_review(self, finding: str, stage: str, round_: int, detail: str) -> None:
        """Presentation work has its own rows; it never counts as a target test step (VER-042)."""
        with self._lock:
            old_id = self._id
            self._id = _clip(self._text(finding), 16)
            label = "initial" if stage == "review" and round_ == 0 else f"correction {round_}/2"
            text = self._text(detail)
            if stage == "issue":
                key, _, issue = text.partition(": ")
                variant = self._variant_names.get(key)
                text = f"{self._text(variant)} · {issue}" if variant else issue or text
            # The reviewer's words, first sentence each, as the report shows them.
            text = _clip(_first_sentence(text), 160) if stage in ("revise", "issue") else _clip(text, 300)
            self._activity = f"{self._id} · evidence {stage} · {label}" if stage in ("review", "revise") else ""
            self._activity_at = self._clock()
            cost = self._run_cost()
            if stage == "review" and round_ == 0:       # the reviewer's first call: it starts
                self._reviewing = True
                self._review_from = self._clock()
                self._record("agent", _line(("▶ evidence reviewer started", "agent", "bold"), text, cost))
            elif stage == "quality" and self._reviewing:
                self._reviewing = False
                # The review's own time, shown here and left out of the variant's done line.
                took = 0.0
                if self._review_from is not None:
                    took = self._clock() - self._review_from
                    self._review_time += took
                    if self.detail == "compact":
                        self._finding_seconds[finding] += max(0.0, took)
                    self._review_from = None
                self._record("agent", _line(("■ evidence reviewer finished", "agent", "bold"), text, duration(took),
                                            cost))
            elif stage == "issue":
                self._record(stage, _line(text, cost))
            else:
                self._record(stage, _line(label, text, cost))
            self._id = old_id

    def agent_finished(self, plan, result) -> None:
        """The test agent's end, then whether its verdict's proof was checked or why there is none (VER-013)."""
        with self._lock:
            self._end_series()
            self._activity = ""
            steps = f"{self._steps} step" + ("s" if self._steps != 1 else "") if self._steps else ""
            self._record("agent", _line(("■ test agent finished", "agent", "bold"), steps,
                                        duration(self._clock() - self._finding_at)))
            proof = result.proof if isinstance(result.proof, dict) else {}
            negative = _NEGATIVE_SHOWN.get(result.verdict)
            if proof.get("checked") is True and (result.verdict == "confirmed" or negative):
                # VER-013: a checked proof in the verdict's colour; for a negative verdict what the refusal showed.
                cited = [n for n in proof.get("steps") or [] if isinstance(n, int)]
                where = f"step{'s' if len(cited) > 1 else ''} {', '.join(map(str, cited))}" if cited else ""
                shown = negative or (proof_shown(proof, plan.cls) or (None,))[0]
                role = _VERDICT_ROLES[result.verdict]
                said = "✓ verified" if result.verdict == "confirmed" else "✓ not verified"
                self._record("result", _line([(said, role, "bold"), *([(f": {shown}", role)] if shown else [])],
                                             where), role=role)
                return
            in_code = result.verdict == "inconclusive" and (
                getattr(plan, "confirmed_in_code", False) or getattr(plan, "weakness_in_code", False)
                or bool(getattr(plan, "contradicted_in_code", None)))
            if result.supporting_evidence and result.verdict == "inconclusive":
                said = f"{NO_RESULT} · supporting evidence" if in_code else _VERDICT_LABEL[SUPPORTING]
                self._record("result", [(said, "high", "bold"),
                                        (" · " + explanation(result.supporting_evidence), "high")], role="high")
                self._explained = True
                return
            missing = proof.get("missing") if proof.get("checked") is False else None
            if isinstance(missing, list) and missing:
                why = missing[0]                # what the proof check missed in a claimed confirmation
            elif result.limits_hit == "stagnation":
                why = "the test agent made no progress and was stopped"   # the ⚠ entry above says why
            elif result.limits_hit:
                why = f"stopped by the {result.limits_hit} limit"      # the ⚠ entry above has the detail
            else:
                why = result.rationale or "no verdict"
            why = _clip(self._text(why), 200)
            if in_code:        # VER-081: the runtime test's note, without the colour of an undecided finding
                self._record("result", [(f"runtime test: {NO_RESULT}: {why}", "muted")], role="muted")
                self._explained = True
                return
            said = "✗ undecided" if result.verdict == "inconclusive" else "✗ no checked proof"
            self._record("result", [(said, "warn", "bold"), (f": {why}", "warn")], role="warn")
            self._explained = True

    def finished(self, plan, result, rating: dict | None = None) -> None:
        """The finding's verdict, marked and highlighted; with ``rating`` (VER-039) its change, if any."""
        verdict = printable(result.verdict)
        row = {"verdict": verdict, "supporting_evidence": result.supporting_evidence,
               "confirmed_in_code": getattr(plan, "confirmed_in_code", False),
               "weakness_in_code": getattr(plan, "weakness_in_code", False),
               "contradicted_in_code": getattr(plan, "contradicted_in_code", None)}
        with self._lock:
            if self._testing:
                self._completed.add(plan.id)
                self._attempts_done += 1
            self.runs_done += 1
            self._group_verdicts.setdefault(plan.id, []).append(row)
            self._group_end = self._clock()
            if self._units is None:
                self._completion = (self.runs_done, self._group_end)
            self._activity = ""
            if self.detail != "verbose":
                # A deferred sibling can be the one that triggers the shared evidence review.
                if self.detail == "compact" and self._testing:
                    elapsed = self._group_end - self._finding_at - self._review_time
                    self._finding_seconds[plan.id] += max(0.0, elapsed)
                self._run(self._group_end)  # Keep the warning even when this variant gets no row.
                return
            group = _display_group([row])
            label = _VERDICT_LABEL.get(group, verdict)      # as the report and the results at the end name it
            role = _VERDICT_ROLES.get(group)
            label += f" ({_clip(result.confidence, 10)})" if result.confidence and group not in CODE_STANDS else ""
            mark = _VERDICT_MARKS.get(group)
            parts = [(f"{mark} {label}" if mark else label, *([role] if role else []),
                      *([] if verdict == "shown-without-exploit" else ["bold"]))]
            # An evidence review of the finding has its own row with its time (evidence_review).
            parts.append(duration(max(0.0, self._clock() - self._finding_at - self._review_time)))
            if self._spent is not None:
                parts.append([("run" + _NBSP,), *self._spend()])
            # An inconclusive or untested finding always says why, as the report does (VER-024); otherwise the
            # first sentence of the rationale, unless a refused step, a limit or the proof entry already said so.
            variants = (getattr(plan, "verification_context", None) or {}).get("variants") or []
            why = why_not_confirmed({"verdict": result.verdict, "rationale": result.rationale,
                                     "limits_hit": result.limits_hit, "proof": result.proof,
                                     "observations": result.observations, "class": plan.cls, "poc": result.poc},
                                    variants[0] if getattr(plan, "variant_id", None) and len(variants) == 1 else None)
            why = _clip(self._text(why), 320) if why else (
                _clip(_first_sentence(self._text(result.rationale)), 160)
                if result.rationale and not self._noted and not self._explained else "")
            if group in CODE_STANDS:
                why = f"Runtime test: {NO_RESULT}. {why}".rstrip()
            if group == CONTRADICTED_IN_CODE:
                why = f"{ATTRIBUTION}: {_clip(self._text(review_reason([row])), 320)} {why}"
            negative = not_verified_text({"verdict": result.verdict, "proof": result.proof, "poc": result.poc,
                                          "finding_ref": {"instance": getattr(plan, "instance", None),
                                                          "cwe": getattr(plan, "cwe", None)}})
            if negative:        # VER-013: from the finding and the recorded steps, not the agent's words
                why = _clip(self._text(negative), 400)
            self._record("done", _line(*parts), *([_line(why)] if why else []), role=role)
            if rating and rating.get("changed"):
                self._rating(rating)
            self._verification_digest(plan, result)
            for entry in result.evidence or []:
                if isinstance(entry, dict) and entry.get("kind") == "screenshot" and entry.get("path"):
                    path = os.path.join(self._out_dir, entry["path"]) if self._out_dir else entry["path"]
                    self._record("img", _line(f"screenshot {printable(path)}"))

    def finding_result(self, plan, rows: list[dict], rating: dict, further: int = 0) -> None:
        """One compact outcome after the last sibling, including deferred and blocked variants. A grouped finding has
        one at its first confirmation, with `further` locations to test after the other findings, and one when these
        are done (VER-082)."""
        with self._lock:
            seconds = self._finding_seconds.pop(plan.id, 0)
            if plan.id not in self._completed:
                return
            group = _display_group(rows)
            lead = _lead(rows)
            role = _VERDICT_ROLES.get(group, "muted")
            mark = _VERDICT_MARKS.get(group, "–")
            severity = _clip(self._text(plan.severity or "unknown"), 20).lower()
            confidence = _clip(lead.get("confidence") or "unavailable", 12)
            # The verdict leads and carries the colour; the severity stands in its own under the heading (VER-073).
            verdict = (f"{mark} {_VERDICT_LABEL[group]}", *((role,) if group == "shown-without-exploit"
                                                           else (role, "bold")))
            if self.st.enabled and (badge := _BADGE_ROLES.get(group)):
                verdict = (f" {verdict[0]} ".replace(" ", _NBSP), badge, "bold")
            assessed = [severity, *([f"confidence {confidence}"] if group not in CODE_STANDS else [])]
            parts: list = []        # what the test showed, after the verdict, its ratings, time and spend
            if len(rows) > 1 or located(rows):
                parts.append(tested_text(rows, further))
                if group in VERIFIED_VERDICTS:
                    parts.extend(_clip(self._text(said), 320) for said in location_results(rows, _overall))
            if further:
                parts.append(f"{further} more after the other findings")
            if group == CONTRADICTED_IN_CODE:
                parts.append(f"{ATTRIBUTION}: {_clip(self._text(review_reason(rows)), 320)}")
            if group in CODE_STANDS:
                parts.append(f"runtime test: {NO_RESULT}, {short_reason(lead) if lead else 'Mixed variant results'}")
            elif group in ("inconclusive", "not-attempted"):
                parts.append(short_reason(lead) if lead else
                             f"Mixed {'location' if located(rows) else 'variant'} results")
            elif group in VERIFIED_VERDICTS and (lead.get("proof") or {}).get("checked"):
                if shown := proof_shown(lead["proof"], lead.get("class")):
                    parts.append(shown[0])
            parts.extend((flag, "warn") for flag in review_flags(rows))
            # The last sibling may have been blocked and had no start event of its own.
            self._id, self.number = _clip(plan.id, 16), self._numbers[plan.id]
            if self._sections:
                self._result(verdict, assessed, duration(seconds), parts)
            else:
                spend = [("run" + _NBSP,), *self._spend()] if self._spent is not None else ""
                self._record("done", _line(verdict, *assessed, duration(seconds), spend, *parts), role="bold")
            if rating.get("changed"):
                self._rating(rating)

    def _result(self, verdict: tuple, assessed: list[str], took: str, parts: list) -> None:
        """A finding's result in sections: the verdict first, what the test showed under it, and its duration and the
        run's spend at the right edge."""
        now = self._clock()
        if self._block:
            self._write("")
            self._block = False
        # A verdict on a background brings its own space, so every mark stands in the same column.
        stamp = time.strftime("%H:%M:%S", time.localtime(now)) + (" " if verdict[0].startswith(_NBSP) else "  ")
        spend = f"  {f'${self._spent():.2f}':>7}" if self._spent is not None else ""
        self._write(self._spread([(stamp, "muted"), verdict, ("  ",), *((text, "muted") for text, in _line(*assessed))],
                                 f"{took:>6}{spend}", hang=_TEXT))
        if parts:
            self._write(self._fit([(" " * _TEXT,), *_line(*parts)], hang=_TEXT))
        self._run(now)
        if self._outlook and self._short:
            self._write(self._fit([(" " * _TEXT,), *self._outlook], hang=_TEXT))
        self.last = now

    def _verification_digest(self, plan, result) -> None:
        """A short account of how the finding was verified, under its done line: the Idea, the
        Test and the Result in plain words (verify/narrative.py). The verdict is the done line
        above, so it is not repeated. Built from agent-log.jsonl; never fails a run."""
        if not self._out_dir or result.verdict == "not-attempted":
            return
        try:
            from .verify.narrative import load_passes, narrative_console, records_between

            passes = load_passes(os.path.join(self._out_dir, "agent-log.jsonl")).get(plan.id) or []
            records = records_between(passes, self._finding_at, self._clock())
            r = {"verdict": result.verdict, "class": getattr(plan, "cls", None), "proof": result.proof,
                 "poc": result.poc, "rationale": result.rationale, "observations": result.observations,
                 "finding_ref": {"id": plan.id, "path": getattr(plan, "path", None)}}
            lines = narrative_console(r, records)
        except Exception:                           # the digest is a convenience; never break the run for it
            return
        if not lines:
            return
        self._record("·", _line(("how the verification went", "muted")))
        for label, text in lines:
            self._record("·", [(f"{label:<7}", "muted"), (" ",), (_clip(self._text(text), 200),)], hang=8)

    @contextmanager
    def paused(self):
        """Remove the status line and keep it away while a question waits for the operator (VER-015)."""
        with self._lock:
            self._paused = True
            self._clear()
        try:
            yield
        finally:
            with self._lock:
                self._paused = False
                self.last = self._clock()
                if self._on_resume is not None:
                    self._on_resume()

    @contextmanager
    def at(self, now: float, spent: float | None, timing, completion):
        """Show the entries written inside as of an earlier moment, with its spend and budget: the
        entries of a finding that was tested while another one's were shown (VER-065)."""
        with self._lock:
            clock, cost, timer = self._clock, self._spent, self._timing
            latest, self._completion = self._completion, completion
            self._clock = lambda: now
            if timer is not None:
                self._timing = lambda: timing
            if cost is not None:
                self._spent = lambda: spent
            try:
                yield
            finally:
                self._completion = latest
                self._clock, self._spent, self._timing = clock, cost, timer

    def raise_cost_limit(self, limit: float) -> None:
        """The higher cost ceiling the operator typed, for the run's spend shown from now on (VER-015)."""
        with self._lock:
            self._cost_limit = limit

    def close(self) -> None:
        """Stop the ticker and remove the status line; the run's last message follows on a clean line."""
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=1)
        with self._lock:
            self._clear()
            self._close_group()
            if isinstance(sys.stderr, _StatusGuard) and sys.stderr._progress is self:
                sys.stderr = sys.stderr.stream
            if isinstance(sys.stdout, _StatusGuard) and sys.stdout._progress is self:
                sys.stdout = sys.stdout.stream

    # ── rendering ─────────────────────────────────────────────────────────────

    def _text(self, value):
        """``value`` without the credential values the run knows (VER-016)."""
        return self._redact(value) if self._redact is not None else value

    def _open_group(self, kind: str, finding: str) -> None:
        """The heading before a category's findings, ``SQL injection: testing 2 findings``, worded like its closing
        line, or before the further tests of findings tested once,
        ``Second round: 5 further variants`` (VER-026); underlined as long as it is, so it stands out from the
        findings' bold titles."""
        if kind == _FURTHER:
            size, name, noun = self.runs - self.runs_started, "Second round", f"further {self._further}"
        else:
            start = self._order.index(finding) if finding in self._order else len(self._order)
            later = (n for n, other in enumerate(self._order[start:]) if self._kinds.get(other) != kind)
            size, name, noun = max(next(later, len(self._order) - start), 1), category_name(kind), "finding"
        self._group, self._group_size, self._group_ids, self._group_runs = kind, size, [], 0
        self._group_verdicts, self._group_at = {}, self._clock()
        if self.detail != "verbose":
            return
        plural = "" if size == 1 else "s"
        rest = f": {size} {noun}{plural}" if kind == _FURTHER else f": testing {size} {noun}{plural}"
        self._write("")
        self._write(self._fit([(name, "bold"), (rest,)], hang=len(name) + 2))
        self._write(self.st("─" * min(len(name + rest), min(columns(), self.MAX_COLUMNS) - 1), "accent"))

    def _close_group(self) -> None:
        """The line after a category's findings: how many of them it confirmed, the other results, each in its
        colour, and the time it took, ``Cross-Site Scripting (XSS): 2 of 3 confirmed · 1 inconclusive · 4m11s``.
        Nothing for the further variants, or when none of its findings finished."""
        if self.detail != "verbose" or self._group in (None, _FURTHER) or not self._group_verdicts:
            return
        # A finding's result over its runs here, as the report gives it.
        results = Counter(_display_group(rows) for rows in self._group_verdicts.values())
        others = [v for v in (*_ORDER, *sorted(set(results) - set(_ORDER)))
                  if v not in VERIFIED_VERDICTS and results[v]]
        verified = sum(results[v] for v in VERIFIED_VERDICTS)
        line = [(f"{category_name(self._group)}: ",), *_line(
            (f"{verified} of {len(self._group_verdicts)} verified", "critical" if verified else "muted"),
            *((f"{results[v]} {_VERDICT_LABEL.get(v, v)}", _VERDICT_ROLES.get(v, "muted")) for v in others),
            (duration(self._group_end - self._group_at), "muted"))]
        self._group_verdicts = {}
        self._write(self._fit(line, hang=len(category_name(self._group)) + 2))

    def _where(self) -> str:
        """The category under test and the finding's place in it, for the status line (VER-026)."""
        if self._group is None:
            return ""
        if self._group == _FURTHER:
            return f"further {self._further}s {self._group_runs} of {self._group_size}"
        return f"{category_name(self._group)} {len(self._group_ids)} of {self._group_size}"

    def _rating(self, rating: dict) -> None:
        """``severity Medium → High · likelihood Low → High · confirmed with a checked proof`` (verify/rating.py)."""
        before, after = rating.get("analyzer") or {}, rating.get("after_verification") or {}
        changes = [f"{name} {_clip(before.get(name), 20)} → {_clip(after.get(name), 20)}"
                   for name in ("severity", "likelihood") if before.get(name) != after.get(name)]
        why = _clip(str(rating.get("reason", "")).partition(": ")[0], 120)
        self._record("rating", _line(*[(change, "bold") for change in changes], (why, "muted")))

    def _ticker(self) -> None:
        while not self._stop.wait(self.TICK_SECONDS if self.live else 1.0):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - a status redraw must never end the run or print a traceback
                pass

    def tick(self) -> None:
        """On a terminal redraw the status line; off it write a line after a quiet stretch."""
        with self._lock:
            if not self._id or self._stop.is_set() or self._paused:
                return
            now = self._clock()
            age = duration(now - self._activity_at) if self._activity else ""
            spend = self._spend(qualified=False) if self._spent is not None else []
            activity, units, where = self._activity, [], self._where()
            if self._units is not None:     # findings tested at the same time: each has a row above the status line,
                units, done = self._units()     # which names no single finding or category
                activity, age, where = f"{len(units)} running · {done} of {self.runs} done", "", ""
            if self.live:
                self._frame += 1
                line = self._row(SPINNER[self._frame % len(SPINNER)],
                                 [_line(where, spend, activity, age)], now, live=True, named=not units)
                above = [self._unit_row(unit, now, max(len(u["name"]) for u in units), first=i == 0)
                         for i, unit in enumerate(units)]
                if self._outlook:
                    above.append(self._paint(self._outlook, 0, self.MAX_COLUMNS))
                self._status(line, above)
            elif now - self.last >= self.HEARTBEAT_SECONDS:
                names = ", ".join(f"{unit['name'].partition(' ')[0]} step {unit['step']}/{unit['of']}"
                                  for unit in units if unit["of"])
                self._record("heartbeat", _line(spend, (activity + (f": {names}" if names else "")) or "working", age))

    def _unit_row(self, unit: dict, now: float, name_width: int = 36, *, first: bool = False) -> str:
        """A finding under test beside others, as AppSec Analyzer shows a component analysed beside others: a
        spinner, its id and title, a bar of the steps its agent has taken, what runs now and for how long. The
        first row shows `running` in the ID column, so the rows do not read as part of the entry above (VER-026)."""
        st = self.st
        filled = round(self.BAR_WIDTH * min(unit["step"], unit["of"]) / unit["of"]) if unit["of"] else 0
        bar = st("━" * filled, "accent") + st("─" * (self.BAR_WIDTH - filled), "muted")
        # As in AppSec Analyzer the row starts in the DETAIL column, where the status line's bar starts; where the
        # window leaves that column narrower than 40, after the time stamp.
        cols = min(columns(), self.MAX_COLUMNS) - 1
        fields = self._fields("PROGRESS", "ELAPSED", "ETA", "BUDGET" if self._timing else "")
        start = 10 + self._id_width + 2 + 7 + 2 + len(fields) + 2
        if self._sections:
            start = 10 + len(UNITS_LABEL) + 2
        if cols - start < 40:
            start = 10
        # The name takes at most a third of the row beside the bar, so a narrow window still shows what runs.
        room = cols - start - 2 - 2 - self.BAR_WIDTH - 2
        width = max(8, min(36, name_width, room // 3))
        spin = st(SPINNER[self._frame % len(SPINNER)], "accent")
        name = st(_clip(unit["name"], width).ljust(width), "bold")
        age = duration(now - unit["at"])
        lead = f"{'':{start}}"
        if first and start > 10 + len(UNITS_LABEL):
            lead = " " * 10 + st(UNITS_LABEL, "muted") + " " * (start - 10 - len(UNITS_LABEL))
        return f"{lead}{spin} {name}  {bar}  {_clip(unit['text'], max(10, room - width - len(age) - 3))} · {age}"

    def _spend(self, *, qualified: bool = True) -> list[tuple]:
        """The run's spend against its cost limit, ``$0.42 of $10.00``, the amount highlighted as in AppSec
        Analyzer; ``qualified`` adds ``at API prices`` where a subscription pays."""
        amount, _, rest = spent_text(self._spent(), self._cost_limit,
                                     api_prices=qualified and self._api_prices).partition(" ")
        return [(amount, "accent"), (_NBSP + rest.replace(" ", _NBSP),)]

    def _run_cost(self) -> list[tuple]:
        """The run's spend so far, ``run $0.42`` with the amount highlighted, when model calls cost something
        since the finding began or an entry last showed it; nothing when the run shows no costs."""
        if self._spent is None:
            return []
        total = self._spent()
        grew, self._step_spent_at = total > self._step_spent_at, total
        return [("run" + _NBSP,), (f"${total:.2f}", "accent")] if grew else []

    @staticmethod
    def _fields(share: str, elapsed: str, eta: str, budget: str) -> str:
        return f"{share:>8}  {elapsed:>7}  {eta:>6}" + (f"  {budget:>7}" if budget else "")

    def _run(self, now: float) -> tuple[str, str, str, str]:
        """Keep pre-flight time in ELAPSED but out of the measured verification rate."""
        elapsed, remaining = self._timing() if self._timing else (now - self.started, None)
        budget = duration(remaining) if remaining is not None else ("-" if self._timing else "")
        share = f"{100 * len(self._completed) // self.total}%" if self.total else ""
        done, finished_at = self._completion
        complete = len(self._completed)
        coverage = []
        if self.runs != self.total:
            coverage += [f"{complete}/{self.total} findings", f"{self._attempts_done}/{self.runs} variants attempted"]
        eta, self._short = "", False
        if 0 < done < self.runs and self._testing:
            mean = max(0.0, finished_at - self.started) / done
            since = max(0.0, now - finished_at)
            estimate = mean * (self.runs - done - 1) + max(0.0, mean - since)
            eta = _minutes(estimate) if estimate < 60 else "~" + _minutes(estimate)
            if remaining is not None and estimate > 0 and self._attempts_done >= 3 and complete < self.total:
                # The remaining variants are the ETA's work units. Translate the time fraction that fits
                # back to distinct findings, without counting skipped variants as attempted.
                fraction = min(1.0, max(0.0, remaining) / estimate)
                forecast = complete + int((self.total - complete) * fraction)
                coverage.append(f"projected coverage ~{forecast}/{self.total} findings")
            self._short = remaining is not None and remaining < estimate
            if self._short:
                coverage.append((f"short by {duration(estimate - remaining)}", "warn"))
            if remaining is not None and 0 < remaining < estimate and not self._warned_time:
                self._warned_time = True
                self._write(self._fit([(
                    f"Estimated time to finish ({duration(estimate)}) exceeds the remaining time budget ({budget}). "
                    "Some findings may go untested.", "warn")]))
        self._outlook = _line(*coverage)
        return share, duration(elapsed), eta, budget

    def _state(self, now: float) -> str:
        """The run's elapsed time, ETA and time budget left in words, for the view without column titles."""
        _, elapsed, eta, _ = self._run(now)
        remaining = self._timing()[1] if self._timing else None
        return " · ".join(part for part in (
            elapsed, f"{eta} left" if eta else "",
            f"budget {_minutes(max(0.0, remaining))}" if remaining is not None else "") if part)

    def _section_row(self, event: str, lines: list[list[tuple]], now: float, *, live: bool = False,
                     role: str | None = None, named: bool = True) -> str:
        """An entry other than a result, or the status line, in the view without the grid."""
        stamp = (time.strftime("%H:%M:%S", time.localtime(now)) + "  ", "muted")
        role = "accent" if live else role or _EVENT_ROLES.get(event, "muted")
        if live:
            finding = f"{self.number}/{self.total} {self._id}  " if self._id and named else ""
            line = [stamp, (f"{event} ", role), (finding,)]
            state = f" {self._run(now)[0]} · {self._state(now)}"
            return self._paint(line, 0, 999) + self._bar() + self.st(state, "muted") + self._paint(
                [(" · ",), *lines[0]], 0, 999)
        if event == "⚠":
            lines = [[segment if len(segment) > 1 else (segment[0], "warn") for segment in line] for line in lines]
        return self._spread([stamp, (f"{event} ", role), *_line(*lines)],
                            self._state(now) if event == "·" else "", hang=_TEXT)

    def _row(self, event: str, lines: list[list[tuple]], now: float, *, live: bool = False,
             role: str | None = None, hang: int = 0, named: bool = True, below: Sequence[list[tuple]] = ()) -> str:
        """The grid columns, then the entry's ``lines`` of segments. On a terminal each line starts a row of
        its own and wraps; the rows after the first are indented by ``hang`` more. The lines ``below``, a step's
        technical detail and reasoning, start under the FINDING column, where long text has room. Where the DETAIL
        column leaves fewer than ``_ROOM`` characters, the rows start under the time instead, the grid columns on a
        row of their own, as in AppSec Analyzer, rather than run past the terminal's edge unwrapped. Off a
        terminal, and on the status line, all lines are joined into one."""
        if self._sections:
            return self._section_row(event, lines, now, live=live, role=role, named=named)
        st = self.st
        finding = f"{self.number}/{self.total} {self._id}" if self._id and named else ""
        fields = self._fields(*self._run(now))
        stamp = time.strftime("%H:%M:%S", time.localtime(now))
        bar = f"{self._bar()}  " if live else ""
        head = (f"{st(stamp, 'muted')}  "
                + st(f"{finding:<{self._id_width}}", *(("bold",) if event in ("start", "done") else ()))
                + f"  {st(f'{event:<7}', 'accent' if live else role or _EVENT_ROLES.get(event, 'muted'))}  "
                + st(fields, "muted") + f"  {bar}")
        indent = len(_ANSI.sub("", head))
        if event in ("↻", "⚠"):        # needs attention: all but the highlighted amounts in the warning colour
            lines = [[segment if len(segment) > 1 else (segment[0], "warn") for segment in line] for line in lines]
        under: list[str] = []
        rows: list[str] = []
        cols, start = min(columns(), self.MAX_COLUMNS) - 1, indent
        if (st.enabled or self.live) and not live:
            if cols - indent - hang < _ROOM:
                start = len(stamp) + 2
            width = cols - start
            for line in lines:
                text = "".join(segment[0] for segment in line)
                first = width - (hang if rows else 0)
                spans = _spans(text, max(first, 10), max(width - hang, 10))
                rows += [self._paint(line, a, b) for a, b in spans]
            left = len(stamp) + 2
            for line in below:
                text = "".join(segment[0] for segment in line)
                room = max(cols - left, 10)
                under += [" " * left + self._paint(line, a, b) for a, b in _spans(text, room, room)]
        else:
            line = _line(*lines, *below)
            rows.append(self._paint(line, 0, sum(len(segment[0]) for segment in line)))
        first, *rest = rows or [""]
        lead = [head + first] if start == indent else [head.rstrip(), " " * start + first]
        return "\n".join([*lead, *(" " * (start + hang) + row for row in rest), *under]).rstrip()

    def _spread(self, line: list[tuple], right: str, hang: int = 0) -> str:
        """``line`` with ``right`` grey at the right edge, or after it where the row has no room for both."""
        if not right:
            return self._fit(line, hang)
        gap = min(columns(), self.MAX_COLUMNS) - 1 - sum(len(text) for text, *_ in line) - len(right)
        if gap < 2:
            gap, right = 2, right.strip()
        return self._fit([*line, (" " * gap,), (right, "muted")], hang)

    def _fit(self, line: list[tuple], hang: int = 0) -> str:
        """A line of segments between the grid's entries, wrapped at spaces as the entries are, its further
        rows indented by ``hang``; off a terminal without colour one line, as the entries."""
        text = "".join(segment[0] for segment in line)
        if not (self.st.enabled or self.live):
            return self._paint(line, 0, len(text))
        width = max(min(columns(), self.MAX_COLUMNS) - 1, 20)
        spans = _spans(text, width, max(width - hang, 10))
        return "\n".join((" " * hang if n else "") + self._paint(line, a, b) for n, (a, b) in enumerate(spans))

    def _paint(self, line: list[tuple], start: int, end: int) -> str:
        """Characters ``start`` to ``end`` of a line of segments, each piece in its segment's roles."""
        pieces, pos = [], 0
        for text, *roles in line:
            a, b = max(start, pos), min(end, pos + len(text))
            if a < b:
                pieces.append(self.st(text[a - pos:b - pos].replace(_NBSP, " "), *roles))
            pos += len(text)
        return "".join(pieces)

    def _bar(self) -> str:
        filled = self.BAR_WIDTH * len(self._completed) // self.total if self.total else 0
        return self.st("━" * filled, "accent") + self.st("─" * (self.BAR_WIDTH - filled), "muted")

    def _record(self, event: str, *lines: list[tuple], role: str | None = None, hang: int = 0,
                below: Sequence[list[tuple]] = ()) -> None:
        if self.detail != "verbose" and event not in ("!", "⚠"):
            shown = ("done", "rating", "heartbeat", *(("↻",) if self.reasoning else ()))   # VER-079
            if self.detail == "quiet" or event not in shown:
                return
        now = self._clock()
        self._write(self._row("·" if event == "heartbeat" else event, list(lines), now, role=role, hang=hang,
                              below=below))
        if (self._outlook and event in ("done", "heartbeat") and self.detail == "compact"
                and (self._short or not self._sections)):
            self._write(self._fit([("  ",), *self._outlook], hang=2))
        self.last = now

    def _write(self, line: str) -> None:
        with self._lock:
            self._clear()
            self._stream.write(line + "\n")
            self._stream.flush()

    def _status(self, line: str, above: list[str] | None = None) -> None:
        """Overwrite the status line in place, with the rows ``above`` it; a line too wide for the terminal or
        ``MAX_COLUMNS`` is cut, not wrapped. Each row clears its own tail and the last one the rows a taller
        status left below, as in AppSec Analyzer, so the area does not flicker."""
        width = min(columns(), self.MAX_COLUMNS) - 1
        lines = [*(above or ()), line]
        for index, text in enumerate(lines):
            if len(_ANSI.sub("", text)) > width:
                lines[index] = _ANSI.sub("", text)[: max(width - 1, 0)] + "…"
        up = self._status_lines - 1 if self._shown else 0
        tall = up or len(lines) > 1
        self._stream.write(_FRAME_OPEN + (f"\033[{up}A" if up else "") + "\033[K\n".join(lines) + "\033[K"
                           + ("\033[J" if tall else "") + _FRAME_CLOSE)
        self._stream.flush()
        self._shown, self._status_lines = True, len(lines)

    def _clear(self) -> None:
        if self._shown:
            up = self._status_lines - 1
            self._stream.write(f"\r\033[{up}A\033[J" if up else _CLEAR)
            self._stream.flush()
            self._shown, self._status_lines = False, 1


class ParallelProgress:
    """The progress of a run that tests findings at the same time (VER-065), in front of a `RunProgress`.

    A unit is what one thread tests in a row: a finding with the variants that follow it. The units are shown
    in the order they started, which is the planned order, so the grid reads as in a run that tests one finding
    at a time: the first unit's entries appear as they happen, a later unit's are kept and appear, with their
    own times and the run's spend of their moment, once every unit before it has ended. Meanwhile each finding
    under test has a row above the status line. While a question waits for the operator, every entry is kept.
    """

    def __init__(self, progress: RunProgress, parallel: int = 2, *, writes: bool = False):
        self._inner = progress
        self._parallel = parallel
        self._writes = writes       # the run may send writes from its start, so it tests one finding at a time
        self._lock = progress._lock
        self._local = threading.local()
        self._open: list[dict] = []     # the units that have not ended or wait to be shown, in start order
        self._done = 0
        progress._units = self._running
        progress._together = not writes
        progress._on_resume = self._show

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def begin(self, plans: list) -> None:
        inner = self._inner
        inner.begin(plans)
        if inner.total and not self._writes and inner.detail != "quiet":
            if inner._sections:
                inner._write("")
            inner._write(inner._fit([(f"Up to {self._parallel} findings are tested at the same time. The entries of "
                                      "each finding stand together, with the times they happened.", "muted")]))

    def start_unit(self) -> None:
        with self._lock:
            unit = {"calls": [], "ended": False, "name": "", "step": 0, "of": 0, "text": "", "at": 0.0}
            self._open.append(unit)
            self._local.unit = unit

    def end_unit(self) -> None:
        unit = getattr(self._local, "unit", None)
        if unit is None:
            return
        self._local.unit = None
        with self._lock:
            unit["ended"] = True
            self._show()

    def _show(self) -> None:
        """Show what the first unit kept, and after a unit that has ended the next one's."""
        inner = self._inner
        while self._open and not inner._paused:
            unit = self._open[0]
            calls, unit["calls"] = unit["calls"], []
            for name, args, kwargs, now, spent, timing, completion in calls:
                with inner.at(now, spent, timing, completion):
                    getattr(inner, name)(*args, **kwargs)
            if calls:
                inner.last = inner._clock()
            if not unit["ended"]:
                return
            self._open.pop(0)

    def _running(self) -> tuple[list[dict], int]:
        return [unit for unit in self._open if unit["name"] and not unit["ended"]], self._done

    def _event(self, name: str, *args, **kwargs) -> None:
        inner = self._inner
        with self._lock:
            unit = getattr(self._local, "unit", None)
            if unit is None or (self._open[0] is unit and not unit["calls"] and not inner._paused):
                getattr(inner, name)(*args, **kwargs)
            else:
                unit["calls"].append((name, args, kwargs, inner._clock(),
                                      inner._spent() if inner._spent is not None else None,
                                      inner._timing() if inner._timing is not None else None, inner._completion))

    def _note(self, **fields) -> None:
        unit = getattr(self._local, "unit", None)
        if unit is not None:
            with self._lock:
                unit.update(fields, at=self._inner._clock())

    def finding(self, plan, **kwargs) -> None:
        inner = self._inner
        self._note(name=f"{_clip(plan.id, 16)} {_clip(inner._text(plan.title or plan.cwe or ''))}".strip(),
                   step=0, of=0, text="starts")
        self._event("finding", plan, **kwargs)

    def activity(self, step: int, of: int, tool: str | None = None, args: dict | None = None) -> None:
        self._note(step=step, of=of, text=self._inner.doing(step, of, tool, args))
        self._event("activity", step, of, tool, args)

    def step(self, record: dict) -> None:
        self._event("step", record)

    def evidence_review(self, finding: str, stage: str, round_: int, detail: str) -> None:
        if stage in ("review", "revise"):
            self._note(text=f"evidence {stage}")
        self._event("evidence_review", finding, stage, round_, detail)

    def agent_finished(self, plan, result) -> None:
        self._note(text="agent finished")
        self._event("agent_finished", plan, result)

    def finished(self, plan, result, rating: dict | None = None) -> None:
        self._note(name="")
        with self._lock:
            self._done += 1
            # A later finding may wait in the output queue. Measure throughput when it finishes.
            self._inner._completion = (self._done, self._inner._clock())
        self._event("finished", plan, result, rating=rating)

    def finding_result(self, plan, rows: list[dict], rating: dict, further: int = 0) -> None:
        self._event("finding_result", plan, rows, rating, further)
