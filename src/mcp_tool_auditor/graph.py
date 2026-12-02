"""The audit flow as a LangGraph StateGraph.

load -> static -> (unclear tools and a model?) second_opinion -> pin -> report
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from . import pins
from .llm import LLMClient
from .models import Finding, ToolDef
from .rules import needs_second_opinion, scan_tools
from .second_opinion import Opinion, review, to_findings


class AuditState(TypedDict, total=False):
    tools: list[ToolDef]
    findings: list[Finding]
    unclear: list[str]
    opinions: list[Opinion]
    changes: list[pins.Change]
    trace: list[str]


def build_graph(
    loader: Callable[[], Sequence[ToolDef]],
    client: LLMClient | None = None,
    lockfile: str | Path | None = None,
) -> Any:
    """Compile the audit graph. Only the stages that apply run: no client means no second opinion."""

    def load(state: AuditState) -> AuditState:
        return {"tools": list(loader()), "trace": ["load"]}

    def static(state: AuditState) -> AuditState:
        tools = state["tools"]
        findings = scan_tools(tools)
        unclear = [t.qualified for t in tools if needs_second_opinion(t, findings)]
        return {"findings": findings, "unclear": unclear, "trace": state["trace"] + ["static"]}

    def route(state: AuditState) -> str:
        return "second_opinion" if client is not None and state["unclear"] else "pin"

    def second_opinion(state: AuditState) -> AuditState:
        assert client is not None
        by_name = {t.qualified: t for t in state["tools"]}
        opinions = [review(client, by_name[name]) for name in state["unclear"]]
        # The model can add findings; nothing here removes or lowers a static one.
        extra = [f for o in opinions for f in to_findings(o)]
        return {"opinions": opinions, "findings": state["findings"] + extra, "trace": state["trace"] + ["second_opinion"]}

    def pin(state: AuditState) -> AuditState:
        changes: list[pins.Change] = []
        if lockfile is not None:
            changes = pins.diff_against_lock(pins.read_lock(lockfile), state["tools"])
        return {"changes": changes, "findings": state["findings"] + pins.to_findings(changes), "trace": state["trace"] + ["pin"]}

    def report(state: AuditState) -> AuditState:
        return {"trace": state["trace"] + ["report"]}

    g = StateGraph(AuditState)
    for name, fn in [("load", load), ("static", static), ("second_opinion", second_opinion), ("pin", pin), ("report", report)]:
        g.add_node(name, fn)
    g.add_edge(START, "load")
    g.add_edge("load", "static")
    g.add_conditional_edges("static", route, {"second_opinion": "second_opinion", "pin": "pin"})
    g.add_edge("second_opinion", "pin")
    g.add_edge("pin", "report")
    g.add_edge("report", END)
    return g.compile()


def audit(
    loader: Callable[[], Sequence[ToolDef]], client: LLMClient | None = None, lockfile: str | Path | None = None
) -> AuditState:
    return build_graph(loader, client, lockfile).invoke({})
