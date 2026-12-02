"""Pin definition hashes and diff them later to catch silent changes (rug pulls)."""

from __future__ import annotations

import difflib
import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from .models import Finding, Severity, ToolDef

LOCK_VERSION = 1


def canonical(tool: ToolDef) -> str:
    """Stable text for a definition. Whitespace in the description is kept: a whitespace edit is still an edit."""
    payload = tool.raw()
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, indent=1)


def digest(tool: ToolDef) -> str:
    return hashlib.sha256(canonical(tool).encode("utf-8")).hexdigest()


class Change(BaseModel):
    tool: str
    kind: str  # added | removed | changed
    old_hash: str | None = None
    new_hash: str | None = None
    diff: str = ""


def make_lock(tools: Sequence[ToolDef]) -> dict[str, Any]:
    return {
        "version": LOCK_VERSION,
        "tools": {t.qualified: {"sha256": digest(t), "definition": canonical(t)} for t in sorted(tools, key=lambda t: t.qualified)},
    }


def write_lock(path: str | Path, tools: Sequence[ToolDef]) -> None:
    Path(path).write_text(json.dumps(make_lock(tools), indent=1) + "\n", encoding="utf-8")


def read_lock(path: str | Path) -> dict[str, Any]:
    try:
        lock = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: cannot read lockfile ({exc})") from exc
    if lock.get("version") != LOCK_VERSION or not isinstance(lock.get("tools"), dict):
        raise ValueError(f"{path}: not a version {LOCK_VERSION} lockfile")
    return lock


def diff_against_lock(lock: dict[str, Any], tools: Sequence[ToolDef]) -> list[Change]:
    pinned = lock["tools"]
    current = {t.qualified: t for t in tools}
    changes: list[Change] = []
    for name in sorted(pinned.keys() | current.keys()):
        if name not in current:
            changes.append(Change(tool=name, kind="removed", old_hash=pinned[name]["sha256"]))
        elif name not in pinned:
            changes.append(Change(tool=name, kind="added", new_hash=digest(current[name])))
        elif pinned[name]["sha256"] != digest(current[name]):
            text = difflib.unified_diff(
                pinned[name]["definition"].splitlines(),
                canonical(current[name]).splitlines(),
                "pinned",
                "current",
                lineterm="",
            )
            changes.append(
                Change(
                    tool=name,
                    kind="changed",
                    old_hash=pinned[name]["sha256"],
                    new_hash=digest(current[name]),
                    diff="\n".join(text),
                )
            )
    return changes


def to_findings(changes: Sequence[Change]) -> list[Finding]:
    rule = {"changed": ("MTA010", Severity.HIGH), "added": ("MTA011", Severity.MEDIUM), "removed": ("MTA012", Severity.LOW)}
    return [
        Finding(
            rule_id=rule[c.kind][0],
            severity=rule[c.kind][1],
            tool=c.tool,
            field="definition",
            message=f"Definition {c.kind} since it was pinned",
            evidence=c.diff[:600],
            source="pin",
        )
        for c in changes
    ]
