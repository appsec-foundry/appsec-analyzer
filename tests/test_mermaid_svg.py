"""The built-in renderer draws the Mermaid diagrams of the HTML report as plain SVG (REQ-014).

It replaces the Mermaid CLI where that cannot run, such as in the container image
and in `appsec-analyzer export`. Diagram text comes from models and analyzed
repositories, so every drawing must pass the saved-report SVG check and keep
labels as text.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from exporters.export_pdf import MERMAID_FENCE_RE  # noqa: E402
from renderers.mermaid_svg import MAX_SOURCE, render_svg  # noqa: E402

from appsec_analyzer.export_assets import validate_svg  # noqa: E402

SVG = "{http://www.w3.org/2000/svg}"

SEQUENCE = """sequenceDiagram
    autonumber
    actor Attacker
    participant API as Login and 2FA Routes
    participant DB
    Note over API: Juice Shop Express Server - routes/search.ts:23
    Attacker->>API: GET /rest/products/search with OR 1=1
    API->>DB: SQL built by string interpolation
    DB-->>API: First matching row
    API-->>Attacker: 200 OK
    alt Current state — F-008
        Attacker->>API: The attacker sends the exploit
        API-->>Attacker: Exploit succeeds
    else After M-042 — Use parameterized queries
        Attacker->>API: The attacker retries
        API-->>Attacker: Request rejected
    end
"""

FLOWCHART = """flowchart TB
    subgraph Client
        web["Angular Frontend"]
    end
    subgraph TBSERVER["Trust boundary<br/>+2 more"]
    subgraph Application
        api["Express Server"]
        auth["Session Surface"]
    end
    subgraph Data
        db[("SQLite Store")]
    end
    end
    web -.->|WebSocket · Internal| api
    web -->|HTTP · Internal| auth
    api --> db
    classDef critical fill:#f3dada,stroke:#b71c1c,color:#7f0000,stroke-width:3px
    class api critical
"""

REFERENCE_REPORTS = (
    "tests/fixtures/golden/juice-shop/golden/threat-model.md",
    "tests/fixtures/e2e/golden/threat-model.md",
    "tests/fixtures/run_invariants/juice-shop-thorough/threat-model.md",
)


def _texts(svg: str) -> list[str]:
    return ["".join(node.itertext()) for node in ET.fromstring(svg).iter(f"{SVG}text")]


def test_a_sequence_diagram_shows_its_participants_messages_notes_and_blocks():
    svg = render_svg(SEQUENCE)
    assert svg is not None
    validate_svg(svg.encode())
    texts = " ".join(_texts(svg))
    for expected in ("Attacker", "Login and 2FA Routes", "DB", "routes/search.ts:23", "Exploit succeeds", "alt"):
        assert expected in texts
    assert "[Current state — F-008]" in texts and "[After M-042 — Use parameterized queries]" in texts
    assert [text for text in _texts(svg) if text.isdigit()] == [str(n) for n in range(1, 9)]


def test_a_flowchart_shows_its_nodes_subgraphs_edges_and_class_colours():
    svg = render_svg(FLOWCHART)
    assert svg is not None
    validate_svg(svg.encode())
    texts = " ".join(_texts(svg))
    for expected in ("Angular Frontend", "Express Server", "SQLite Store", "Client", "Trust boundary", "+2 more"):
        assert expected in texts
    assert "Application" in texts and "WebSocket · Internal" in texts and "HTTP · Internal" in texts
    root = ET.fromstring(svg)
    edges = [path for path in root.iter(f"{SVG}path") if path.get("marker-end")]
    assert len(edges) == 3 and sum(1 for path in edges if path.get("stroke-dasharray")) == 1
    assert any(rect.get("fill") == "#f3dada" for rect in root.iter(f"{SVG}rect"))


def test_every_diagram_of_the_reference_reports_is_drawn_and_passes_the_svg_check():
    blocks = [
        match.group(1)
        for path in REFERENCE_REPORTS
        for match in MERMAID_FENCE_RE.finditer((ROOT / path).read_text(encoding="utf-8"))
    ]
    assert len(blocks) > 20
    for block in blocks:
        svg = render_svg(block)
        assert svg is not None, block.splitlines()[0]
        validate_svg(svg.encode())


def test_labels_stay_text_and_only_plain_colours_reach_the_drawing():
    source = """flowchart LR
    a["<script>alert(1)</script> #quot;x#quot; onload=#quot;y"] -->|<img src=x onerror=alert(1)>| b
    b --> c["\x01 &lt;tag&gt;"]
    classDef evil fill:url(https://evil.example/x),stroke:expression(alert(1)),color:#ffffff
    class a evil
    style b fill:#abc,stroke-width:9999px
"""
    svg = render_svg(source)
    assert svg is not None
    validate_svg(svg.encode())
    root = ET.fromstring(svg)
    assert {node.tag.rsplit("}", 1)[-1] for node in root.iter()} <= set(
        "svg title defs marker path rect text circle ellipse polygon".split()
    )
    texts = " ".join(_texts(svg))
    assert "<script>alert(1)</script>" in texts and '"x" onload="y' in texts and "<tag>" in texts
    values = [value for node in root.iter() for value in node.attrib.values()]
    assert not any("url(http" in value or "expression" in value or "9999" in value for value in values)
    assert not any(key.lower().startswith("on") for node in root.iter() for key in node.attrib)

    sequence = render_svg(
        "sequenceDiagram\n    participant P as <b>Bold</b> #lt;tag#gt;\n    P->>Q: javascript:alert(1)\n"
    )
    assert sequence is not None
    validate_svg(sequence.encode())
    assert "Bold <tag>" in " ".join(_texts(sequence)) and "javascript:alert(1)" in " ".join(_texts(sequence))


@pytest.mark.parametrize(
    "source",
    [
        "",
        "gantt\n    title A plan",
        "classDiagram\n    A <|-- B",
        "flowchart RL\n    a --> b",
        "flowchart LR\n    a --> b\n    click a callback",
        "flowchart LR\n    subgraph S\n    a --> b",
        "flowchart LR\n    a --> a",
        "sequenceDiagram\n    A->>B: hi\n    end",
        "sequenceDiagram\n    rect rgb(0, 0, 0)\n    A->>B: hi\n    end",
        "sequenceDiagram\n    A<<->>B: both ways",
    ],
)
def test_syntax_the_renderer_does_not_draw_stays_text(source):
    assert render_svg(source) is None


def test_large_input_is_bounded():
    assert render_svg("flowchart LR\n" + "    a --> b\n" * (MAX_SOURCE // 10)) is None
    assert render_svg("flowchart LR\n" + "".join(f"    n{i} --> n{i + 1}\n" for i in range(500))) is None
    svg = render_svg(f'flowchart LR\n    a["{"x" * 5000}"] --> b')
    assert svg is not None and len(svg) < 20_000


def test_drawings_are_repeatable_and_their_ids_do_not_clash_on_one_page():
    assert render_svg(SEQUENCE) == render_svg(SEQUENCE)

    def ids(svg: str) -> set[str]:
        return {node.get("id") for node in ET.fromstring(svg).iter() if node.get("id")}

    assert ids(render_svg(SEQUENCE)) and ids(render_svg(FLOWCHART))
    assert not ids(render_svg(SEQUENCE)) & ids(render_svg(FLOWCHART))
