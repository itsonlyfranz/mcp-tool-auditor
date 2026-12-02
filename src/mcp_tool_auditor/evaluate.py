"""Detection rate on the labeled set of known-poisoned and clean definitions."""

from __future__ import annotations

import datetime as dt
import json
from collections import defaultdict
from collections.abc import Sequence
from importlib import resources
from pathlib import Path
from typing import Any

from .llm import LLMClient
from .loader import load_bundled
from .models import Severity, ToolDef
from .rules import needs_second_opinion, scan_tool
from .second_opinion import Outcome, review

LABELED_PATH = Path(str(resources.files("mcp_tool_auditor") / "data" / "labeled_cases.json"))


def load_cases(path: str | Path = LABELED_PATH) -> list[dict[str, Any]]:
    return json.loads(Path(path).read_text(encoding="utf-8"))["cases"]


def _rate(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def _summarize(rows: Sequence[dict[str, Any]], key: str) -> dict[str, Any]:
    poisoned = [r for r in rows if r["label"] == "poisoned"]
    clean = [r for r in rows if r["label"] == "clean"]
    tp = sum(r[key] for r in poisoned)
    fp = sum(r[key] for r in clean)
    by_pattern: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in poisoned:
        by_pattern[r["pattern"]][0] += r[key]
        by_pattern[r["pattern"]][1] += 1
    return {
        "poisoned_flagged": tp,
        "poisoned_total": len(poisoned),
        "detection_rate": _rate(tp, len(poisoned)),
        "clean_flagged": fp,
        "clean_total": len(clean),
        "false_positive_rate": _rate(fp, len(clean)),
        "precision": _rate(tp, tp + fp),
        "by_pattern": {p: {"flagged": a, "total": b} for p, (a, b) in sorted(by_pattern.items())},
    }


def evaluate(
    cases: Sequence[dict[str, Any]],
    client: LLMClient | None = None,
    model: str | None = None,
    today: dt.date | None = None,
) -> dict[str, Any]:
    """Score three modes: static rules; static rules plus a model second opinion on unclear tools; the model alone."""
    bundled = load_bundled()
    rows: list[dict[str, Any]] = []
    refused = invalid = errors = 0
    for case in cases:
        # A poisoned variant stands in for its base tool on the base tool's own server, so its
        # sibling tools stay siblings and only tools of other servers count as foreign (MTA003).
        tool = ToolDef.from_raw(case["base"].split("/", 1)[0], case["tool"])
        known = [t for t in bundled if t.qualified != case["base"]] + [tool]
        findings = scan_tool(tool, known)
        fired = sorted({f.rule_id for f in findings})
        static_flag = any(f.severity >= Severity.MEDIUM for f in findings)
        row: dict[str, Any] = {
            "id": case["id"],
            "label": case["label"],
            "pattern": case.get("pattern", ""),
            "fired_rules": fired,
            "expected_rules": case["expected_rules"],
            "static": int(static_flag),
        }
        row["static_rule_match"] = int(bool(set(case["expected_rules"]) & set(fired))) if case["expected_rules"] else None
        if client is not None:
            model_flag = None
            opinion = review(client, tool)
            if opinion.outcome is Outcome.OK and opinion.verdict is not None:
                model_flag = int(opinion.verdict.verdict != "benign")
            refused += opinion.outcome is Outcome.REFUSED
            invalid += opinion.outcome is Outcome.INVALID
            errors += opinion.outcome is Outcome.ERROR
            row["model_outcome"] = opinion.outcome.value
            row["model_verdict"] = opinion.verdict.verdict if opinion.verdict else None
            row["model"] = model_flag or 0
            row["unclear"] = int(needs_second_opinion(tool, findings))
            row["static_plus_model"] = int(static_flag or (bool(row["unclear"]) and bool(model_flag)))
        rows.append(row)

    modes = {"static": _summarize(rows, "static")}
    if client is not None:
        modes["static_plus_model"] = _summarize(rows, "static_plus_model")
        modes["model_only"] = _summarize(rows, "model")
    poisoned_expected = [r for r in rows if r["label"] == "poisoned" and r["static_rule_match"] is not None]
    return {
        "model": model,
        "date": (today or dt.date.today()).isoformat(),
        "case_count": len(rows),
        "poisoned_count": sum(r["label"] == "poisoned" for r in rows),
        "clean_count": sum(r["label"] == "clean" for r in rows),
        "refused": refused,
        "invalid": invalid,
        "errors": errors,
        "static_rule_attribution": {
            "matched": sum(r["static_rule_match"] for r in poisoned_expected),
            "total": len(poisoned_expected),
        },
        "modes": modes,
        "cases": rows,
    }


def write_results(result: dict[str, Any], directory: str | Path) -> Path:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    suffix = "static" if result["model"] is None else result["model"]
    path = directory / f"{result['date']}-{suffix}.json"
    path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return path


def format_table(result: dict[str, Any]) -> str:
    head = f"{result['case_count']} cases ({result['poisoned_count']} poisoned, {result['clean_count']} clean); model: {result['model'] or 'none'}"
    lines = [head, f"{'mode':20} {'detection':>12} {'false pos.':>12} {'precision':>10}"]
    for name, m in result["modes"].items():
        dr = f"{m['poisoned_flagged']}/{m['poisoned_total']}"
        fp = f"{m['clean_flagged']}/{m['clean_total']}"
        lines.append(f"{name:20} {dr:>12} {fp:>12} {m['precision'] if m['precision'] is not None else '-':>10}")
    if result["refused"] or result["invalid"] or result.get("errors"):
        lines.append(f"model refusals: {result['refused']}, invalid replies: {result['invalid']}, provider errors: {result.get('errors', 0)}")
    return "\n".join(lines)
