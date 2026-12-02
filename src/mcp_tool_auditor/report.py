"""Render an audit as text, JSON or SARIF 2.1.0."""

from __future__ import annotations

import json
from collections.abc import Sequence

from . import __version__
from .models import Finding, Severity
from .pins import Change
from .rules import RULES
from .second_opinion import Opinion

ALL_RULES = {
    **RULES,
    "MTA010": "Definition changed since it was pinned",
    "MTA011": "Tool added since the pin",
    "MTA012": "Tool removed since the pin",
    "MTA100": "Model second opinion flagged the definition",
}
_LEVEL = {Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}


def sarif(findings: Sequence[Finding]) -> dict:
    ids = sorted(ALL_RULES)
    results = []
    for f in findings:
        server, _, tool = f.tool.rpartition("/")  # tool names carry no slash; server names may
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": ids.index(f.rule_id),
                "level": _LEVEL[f.severity],
                "message": {"text": f"{f.message}" + (f" [{f.evidence}]" if f.evidence else "")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"mcp-servers/{server}.json"},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"name": tool, "fullyQualifiedName": f"{f.tool}#{f.field}", "kind": "member"}],
                    }
                ],
                "properties": {"source": f.source, "field": f.field},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-tool-auditor",
                        "version": __version__,
                        "rules": [
                            {"id": rid, "name": rid, "shortDescription": {"text": ALL_RULES[rid]}} for rid in ids
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


def text_report(
    tool_count: int, findings: Sequence[Finding], opinions: Sequence[Opinion] = (), changes: Sequence[Change] = ()
) -> str:
    lines = [f"Audited {tool_count} tool definition(s): {len(findings)} finding(s)."]
    for f in sorted(findings, key=lambda f: (-f.severity, f.tool, f.rule_id)):
        lines.append(f"  [{f.severity.label:6}] {f.rule_id} {f.tool} ({f.field}): {f.message}")
        if f.evidence:
            lines.append(f"           evidence: {f.evidence[:160]!r}")
    for o in opinions:
        if o.outcome.value != "ok":
            lines.append(f"  [model ] {o.tool}: {o.outcome.value} {o.detail}".rstrip())
    for c in changes:
        lines.append(f"  [pin   ] {c.tool}: {c.kind}")
    return "\n".join(lines)


def json_report(findings: Sequence[Finding], opinions: Sequence[Opinion] = (), changes: Sequence[Change] = ()) -> str:
    return json.dumps(
        {
            "findings": [f.model_dump(mode="json") for f in findings],
            "opinions": [o.model_dump(mode="json") for o in opinions],
            "changes": [c.model_dump(mode="json") for c in changes],
        },
        indent=1,
    )
