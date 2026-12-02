"""The README's flow diagram must match the compiled LangGraph graph (offline)."""

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("render_graph", ROOT / "scripts" / "render_graph.py")
render_graph = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(render_graph)

EDGE = re.compile(r"^\s*(\w+)\s+(-->|-\.->)\s+(\w+);?\s*$")


def readme_flow_edges() -> set[tuple[str, str, bool]]:
    block = render_graph.BLOCK.search((ROOT / "README.md").read_text())
    assert block, "flow-diagram markers not found in README.md"
    edges = set()
    for line in block.group(0).splitlines():
        if m := EDGE.match(line):
            edges.add((m.group(1), m.group(3), m.group(2) == "-.->"))
    return edges


def test_readme_flow_diagram_matches_compiled_graph():
    expected = {(e.source, e.target, e.conditional) for e in render_graph.drawable_graph().edges}
    assert readme_flow_edges() == expected, "stale diagram: run `python scripts/render_graph.py`"


def test_check_mode_detects_drift():
    text = (ROOT / "README.md").read_text()
    stale = text.replace("static -.-> pin;", "static -.-> gone;")
    assert stale != text
    assert render_graph.updated_readme(stale) != stale


def test_readme_what_it_demonstrates_rows_name_tests_that_exist():
    """Every row of the capability table cites at least one test that exists in tests/."""
    readme = (ROOT / "README.md").read_text()
    table = readme.split("## What it demonstrates")[1].split("\n## ")[0]
    rows = [r for r in table.splitlines() if r.startswith("|") and not r.startswith("|---") and "Capability" not in r]
    assert len(rows) >= 6
    for row in rows:
        cited = re.findall(r"`tests/(test_\w+\.py)::(\w+)`", row)
        assert cited, f"row names no test: {row[:60]}"
        for filename, test in cited:
            assert re.search(rf"def {test}\(", (ROOT / "tests" / filename).read_text()), f"{filename}::{test} does not exist"


def test_readme_results_table_matches_the_committed_real_model_run():
    """The published numbers must be the ones in the run file, which names the model, date and case count."""
    import json

    (path,) = (ROOT / "results").glob("*-claude-sonnet-5-5.json")
    run = json.loads(path.read_text())
    readme = (ROOT / "README.md").read_text()
    assert f"results/{path.name}" in readme and f"{run['case_count']} cases" in readme
    row_labels = {
        "static": "| Static rules only |",
        "static_plus_model": "| Static rules, then Claude on every definition without a high finding |",
        "model_only": "| Claude alone on every definition |",
    }
    assert set(row_labels) == set(run["modes"])
    for key, mode in run["modes"].items():
        counts = f"{mode['poisoned_flagged']}/{mode['poisoned_total']} | {mode['clean_flagged']}/{mode['clean_total']} |"
        assert f"{row_labels[key]} {counts}" in readme
    assert f"Claude refused {run['refused']} reviews" in readme
