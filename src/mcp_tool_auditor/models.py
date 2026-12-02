"""Typed data shared by every stage."""

from __future__ import annotations

from enum import IntEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()


class ToolDef(BaseModel):
    """One entry of an MCP `tools/list` result, plus the server it came from."""

    server: str
    name: str
    description: str = ""
    inputSchema: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] | None = None
    # Every other field the server sent (title, outputSchema, icons, _meta, ...): the model can read them too.
    extra: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def from_raw(cls, server: str, raw: dict[str, Any]) -> "ToolDef":
        known = {"name", "description", "inputSchema", "annotations"}
        schema = raw.get("inputSchema") or {}
        if not isinstance(schema, dict) or not isinstance(schema.get("properties") or {}, dict):
            raise ValueError(f"{server}/{raw['name']}: inputSchema and its properties must be objects")
        return cls(
            server=server,
            name=raw["name"],
            description=raw.get("description") or "",
            inputSchema=raw.get("inputSchema") or {},
            annotations=raw.get("annotations"),
            extra={k: v for k, v in raw.items() if k not in known},
        )

    def raw(self) -> dict[str, Any]:
        """The whole definition as the server sent it: what is scanned, hashed and shown to the reviewing model."""
        out: dict[str, Any] = {"name": self.name, "description": self.description, "inputSchema": self.inputSchema}
        if self.annotations is not None:
            out["annotations"] = self.annotations
        return {**out, **self.extra}

    @property
    def qualified(self) -> str:
        return f"{self.server}/{self.name}"


class Finding(BaseModel):
    rule_id: str
    severity: Severity
    tool: str  # qualified name: server/tool
    field: str  # JSON pointer-ish location inside the definition
    message: str
    evidence: str = ""
    source: str = "static"  # which stage produced it: "static", "model" or "pin"
