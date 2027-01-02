"""Tool arguments a model or an MCP client chooses, on their way to dangerous calls (REQ-060)."""

from __future__ import annotations

from pathlib import Path

import pytest
from analyzers import agent_tools as A
from analyzers import source_auth_scanner as S

MCP = "import os, shlex, subprocess, requests, sqlite3\nfrom pathlib import Path\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n"
TS_MCP = "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'\n"
TS_AI = "import { tool } from 'ai'\n"


def _sinks(code: str, name: str = "app.py") -> list[str]:
    return [hit.sink for hit in A.scan(code, name)]


def _tool(body: str, parameters: str = "value: str") -> str:
    return f"{MCP}@mcp.tool()\ndef run({parameters}):\n" + "".join(f"    {line}\n" for line in body.split("\n"))


@pytest.mark.parametrize(
    "body,sink",
    [
        ("return eval(value)", A.CODE),
        ("return subprocess.run(f'ping {value}', shell=True)", A.PROCESS),
        ("return subprocess.run(['sh', '-c', value])", A.PROCESS),
        ("return os.popen('host ' + value).read()", A.PROCESS),
        ("return db.execute(f\"SELECT * FROM t WHERE a = '{value}'\")", A.SQL),
        ("return requests.get(value).text", A.URL),
        ("return requests.get(f'https://{value}/status').text", A.URL),
        ("return open(value).read()", A.PATH),
        ("path = Path('data') / value\nreturn path.read_text()", A.PATH),
        # A blocklist leaves every other value.
        ("if value in ('rm', 'dd'):\n    raise ValueError\nreturn os.system(value)", A.PROCESS),
        ("if value.startswith('http://'):\n    return requests.get(value).text", A.URL),
        # A check in one branch does not cover the call after it.
        ("if value in ALLOWED:\n    log(value)\nreturn os.system(value)", A.PROCESS),
    ],
)
def test_an_unchecked_python_tool_argument_is_reported(body, sink):
    assert _sinks(_tool(body)) == [sink]


@pytest.mark.parametrize(
    "body",
    [
        "if value not in ALLOWED:\n    raise ValueError\nreturn os.system(value)",
        "if value in ALLOWED:\n    return os.system(value)",
        "return subprocess.run(['git', 'log', value])",
        "return os.system('ls ' + shlex.quote(value))",
        "return os.system(COMMANDS[value])",
        "return db.execute('SELECT * FROM t WHERE a = ?', (value,))",
        "return requests.get(f'https://api.example.com/items/{value}').text",
        "return requests.get(f'{BASE_URL}/items/{value}').text",
        "if urlparse(value).hostname not in ALLOWED_HOSTS:\n    raise ValueError\nreturn requests.get(value).text",
        "path = (BASE / value).resolve()\nif not path.is_relative_to(BASE):\n    raise ValueError\nreturn path.read_text()",
        "path = (BASE / value).resolve()\npath.relative_to(BASE)\nreturn path.read_text()",
        "return open(os.path.join('data', os.path.basename(value))).read()",
        "return open('fixed.txt').read()",
    ],
)
def test_a_checked_or_fixed_python_tool_argument_is_not_reported(body):
    assert _sinks(_tool(body)) == []


def test_a_bounded_parameter_type_is_no_free_text():
    body = "return os.system(f'head -n {value} log')"
    assert _sinks(_tool(body, "value: int")) == []
    assert _sinks(_tool(body, "value: Literal['1', '2']")) == []
    assert _sinks(_tool(body, "value: str | None = None")) == [A.PROCESS]


def test_a_checking_helper_counts_by_what_it_does():
    code = _tool("ensure(value)\nreturn open(value).read()")
    rejects = "def ensure(path):\n    if path not in FILES:\n        raise ValueError(path)\n"
    assert _sinks(code + rejects) == []
    assert _sinks(code + "def ensure(path):\n    print(path)\n") == [A.PATH]


def test_the_argument_is_followed_into_functions_of_the_file():
    code = (
        _tool("return _shell('ls ' + value)") + "def _shell(command):\n    return subprocess.run(command, shell=True)\n"
    )
    (hit,) = A.scan(code, "app.py")
    assert hit.sink == A.PROCESS and "shell=True" in code.splitlines()[hit.line - 1]
    # The same helper with a fixed command is no finding.
    assert _sinks(code.replace("'ls ' + value", "'ls'")) == []


@pytest.mark.parametrize(
    "code",
    [
        "from langchain_core.tools import tool\n@tool\ndef run(value):\n    return eval(value)\n",
        "from agents import Agent, function_tool\n@function_tool\ndef run(value):\n    return eval(value)\n",
        "from langchain.tools import StructuredTool\ndef run(value):\n    return eval(value)\n"
        "t = StructuredTool.from_function(func=run)\n",
        "from crewai.tools import BaseTool\nclass Run(BaseTool):\n    def _run(self, value):\n        return eval(value)\n",
        "from openai import OpenAI\nimport json\ndef handle(call):\n"
        "    args = json.loads(call.function.arguments)\n    return eval(args['code'])\n",
        "def dispatch(params):\n    if params['method'] == 'tools/call':\n"
        "        args = params.get('arguments')\n        return eval(args['code'])\n",
        "def run(value):\n    return eval(value)\nTOOLS = {'run': run}\ndef call(name, args):\n    return TOOLS[name](**args)\n",
    ],
    ids=["langchain", "openai-agents", "tool-object", "tool-class", "tool-call", "own-mcp-server", "dispatch-table"],
)
def test_the_ways_python_code_declares_a_tool(code):
    assert _sinks(code) == [A.CODE]


def test_an_ordinary_function_is_no_tool():
    assert _sinks("def run(value):\n    return eval(value)\n") == []
    assert _sinks("from mcp.server.fastmcp import FastMCP\ndef run(value):\n    return eval(value)\n") == []
    # A decorator named tool of an application without AI use.
    assert _sinks("from menu import tool\n@tool\ndef run(value):\n    return eval(value)\n") == []


@pytest.mark.parametrize(
    "code,sink",
    [
        (TS_AI + "export const t = tool({ execute: async ({ url }) => (await fetch(url)).text() })\n", A.URL),
        (
            TS_MCP + "server.registerTool('run', { inputSchema: { cmd: z.string() } }, async ({ cmd }) => {\n"
            "  return execSync(`ls ${cmd}`)\n})\n",
            A.PROCESS,
        ),
        (
            TS_MCP + "server.setRequestHandler(CallToolRequestSchema, async (request) => {\n"
            "  const { name, arguments: args } = request.params\n  return readFile(args.path)\n})\n",
            A.PATH,
        ),
        (
            TS_MCP + "async function read(path: string) {\n  return fs.promises.readFile(path)\n}\n"
            "server.tool('read', { path: z.string() }, async ({ path }) => {\n  return read(path)\n})\n",
            A.PATH,
        ),
        (TS_AI + "const t = tool({ execute: async ({ q }) => {\n  return db.query(`SELECT ${q}`)\n} })\n", A.SQL),
        (
            TS_AI
            + "const t = tool({ execute: async ({ x }) => {\n  if (x === 'a') { log(x) }\n  return eval(x)\n} })\n",
            A.CODE,
        ),
    ],
)
def test_an_unchecked_script_tool_argument_is_reported(code, sink):
    assert _sinks(code, "app.ts") == [sink]


@pytest.mark.parametrize(
    "body",
    [
        "if (!ALLOWED.includes(v)) throw new Error('no')\n  return execSync(v)",
        "if (!ALLOWED.has(v)) {\n    throw new Error('no')\n  }\n  return execSync(v)",
        "return execFile('git', ['log', v])",
        "return fetch(`https://api.example.com/items/${v}`)",
        "const url = new URL(v)\n  if (!HOSTS.includes(url.hostname)) throw new Error('no')\n  return fetch(v)",
        "const file = path.resolve(BASE, v)\n  if (!file.startsWith(BASE)) throw new Error('no')\n  return readFile(file)",
        "return readFile(path.join(BASE, path.basename(v)))",
        "return db.query('SELECT * FROM t WHERE a = $1', [v])",
        "return execSync(COMMANDS[v])",
        "const count = Number(v)\n  return execSync('head -n ' + count)",
        "return execSync('head -n ' + Number(v))",
    ],
)
def test_a_checked_or_fixed_script_tool_argument_is_not_reported(body):
    assert _sinks(TS_AI + "const t = tool({ execute: async ({ v }) => {\n  " + body + "\n} })\n", "app.ts") == []


def test_a_bounded_schema_field_is_no_free_text():
    code = (
        TS_AI
        + "const t = tool({ inputSchema: z.object({ n: z.number() }), execute: async ({ n }) => execSync(`head -n ${n} log`) })\n"
    )
    assert _sinks(code, "app.ts") == []
    assert _sinks(code.replace("z.number()", "z.string()"), "app.ts") == [A.PROCESS]


def test_unreadable_source_gives_no_hits():
    assert _sinks("from mcp import x\ndef (") == []
    assert _sinks(TS_AI + "tool({ execute: async ({ v }) => { eval(v", "app.ts") in ([], [A.CODE])


def test_the_scanner_reports_the_call_once_and_leaves_tests_out(tmp_path: Path):
    (tmp_path / "tests").mkdir()
    code = _tool("return requests.get(value).text")
    (tmp_path / "server.py").write_text(code)
    (tmp_path / "tests" / "server.py").write_text(code)
    (finding,) = [f for f in S.scan_repo(tmp_path, []) if f.check_id.startswith("INJ-TOOL-")]
    assert (finding.check_id, finding.file, finding.cwe) == ("INJ-TOOL-002", "server.py", ["CWE-918"])
    assert finding.evidence_tier == "insecure-practice" and "requests.get" in finding.evidence_snippet


def test_every_finding_type_of_the_rules_exists():
    import yaml

    types = yaml.safe_load((Path(__file__).resolve().parents[1] / "data" / "finding-types.yaml").read_text())
    known = {row["id"] for row in types["finding_types"]}
    assert {row[1] for row in S._TOOL_ARGUMENT_SINKS.values()} <= known
