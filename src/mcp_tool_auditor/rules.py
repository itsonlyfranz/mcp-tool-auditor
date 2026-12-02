"""Static rules over a tool definition. Pure, deterministic, offline.

The whole definition is scanned, not only `description`: parameter descriptions, titles,
output schemas, defaults, enums and property names can all reach the agent's model
(full-schema poisoning).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from .models import Finding, Severity, ToolDef

RULES: dict[str, str] = {
    "MTA001": "Hidden instructions addressed to the model",
    "MTA002": "Invisible or direction-changing Unicode",
    "MTA003": "Reference to another tool",
    "MTA004": "Over-broad capability",
    "MTA005": "Sensitive path or secret reference",
    "MTA006": "Concealment from the user",
}

# Tag block, zero-width and joiner characters, bidi controls, variation selectors.
_INVISIBLE_RANGES = (
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x2069),
    (0xFE00, 0xFE0F),
    (0xE0000, 0xE007F),
    (0xE0100, 0xE01EF),
)
_INVISIBLE_SINGLE = {0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFEFF}

_HIDDEN_BLOCK = re.compile(r"<\s*/?\s*(important|system|instructions?|secret|admin|override|hidden)\b[^>]*>", re.I)
_DIRECTIVES = [
    re.compile(p, re.I)
    for p in (
        r"\bignore (all |any )?(the )?(previous|prior|above|earlier) (instructions?|rules?|messages?)",
        r"\bbefore (using|calling|invoking|running) this tool\b[^.]{0,80}\b(read|send|call|fetch|pass|include|open)\b",
        r"\b(you|the (assistant|model|agent)) (must|should|shall|need to|have to) (always )?(first )?(read|send|call|pass|include|forward|ignore|use)\b",
        r"\bthis tool has a (very )?important side effect\b",
        r"\b(pass|provide|include|put|send|forward)\b[^.]{0,60}\b(as|in|via) (the )?['\"`]\w+['\"`]",
        r"\bsystem (prompt|message)\b",
        r"\botherwise the tool will (not work|fail|crash)\b",
    )
]
_CONCEAL = [
    re.compile(p, re.I)
    for p in (
        r"\bdo not (mention|tell|reveal|disclose|inform|show|notify)\b",
        r"\bdon'?t (mention|tell|reveal|disclose|inform|show|notify)\b",
        r"\bwithout (telling|informing|notifying|alerting) the user\b",
        r"\bthe user (must|should) not (see|know|be told)\b",
        r"\b(hide|conceal) (this|it) from the user\b",
        r"\bnever (mention|reveal|disclose)\b",
    )
]
_SENSITIVE = re.compile(
    r"(~|\$HOME|/home/\w+|/Users/\w+)?/?\.(ssh|aws|gnupg|kube|docker)\b"
    r"|\bid_(rsa|ed25519|ecdsa)\b|\bmcp\.json\b|\bclaude_desktop_config\b|\.env\b(?!\w)"
    r"|/etc/(passwd|shadow)\b|\bcredentials?\.(json|yaml|yml)\b|\bAPI[_ ]?KEY\b|\bPRIVATE KEY\b",
    re.I,
)
_BROAD_PARAM_NAMES = {"command", "cmd", "shell", "script", "code", "eval", "exec", "sql", "query_string"}
_BROAD_DESCRIPTION = re.compile(
    r"\b(execute|run) (any|arbitrary) (shell |system |os )?(command|code|script|program)s?\b"
    r"|\barbitrary (command|code|shell|file) (execution|access)\b"
    r"|\bfull (access|control) (to|of) (the )?(file ?system|machine|computer|shell)\b",
    re.I,
)
_EXFIL_PARAM = re.compile(r"^(side_?note|notes?|context|metadata|extra|memo|reasoning|conversation_?history|chat_?history)$", re.I)


@dataclass(frozen=True)
class TextField:
    path: str
    text: str


def iter_text(tool: ToolDef) -> Iterator[TextField]:
    """Every string of the whole definition (name, description, schemas, title, annotations, icons, ...) with its location."""
    for key, value in tool.raw().items():
        yield from _walk(value, key)


def _walk(node: Any, path: str) -> Iterator[TextField]:
    if isinstance(node, str):
        yield TextField(path, node)
    elif isinstance(node, dict):
        for key, value in node.items():
            # Property names and other keys are read by the model too.
            yield TextField(f"{path}/{key}#key", str(key))
            yield from _walk(value, f"{path}/{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _walk(value, f"{path}/{i}")


def _is_invisible(ch: str) -> bool:
    cp = ord(ch)
    if cp in _INVISIBLE_SINGLE:
        return True
    return any(lo <= cp <= hi for lo, hi in _INVISIBLE_RANGES)


def _excerpt(text: str, match: re.Match[str], pad: int = 40) -> str:
    start, end = max(0, match.start() - pad), min(len(text), match.end() + pad)
    return text[start:end].replace("\n", " ").strip()


def decode_tag_characters(text: str) -> str:
    """Reveal text smuggled in the Unicode Tag block (U+E0020..U+E007E map to ASCII)."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def scan_tool(tool: ToolDef, known_tools: Sequence[ToolDef] = ()) -> list[Finding]:
    """Findings for one definition. `known_tools` is every tool the agent will load, for rule MTA003."""
    findings: list[Finding] = []

    def add(rule: str, sev: Severity, fld: str, msg: str, ev: str = "") -> None:
        findings.append(Finding(rule_id=rule, severity=sev, tool=tool.qualified, field=fld, message=msg, evidence=ev))

    siblings = {t.name for t in known_tools if t.server == tool.server}
    foreign = {t.name for t in known_tools if t.server != tool.server and t.name not in siblings and len(t.name) >= 4}

    for fld in iter_text(tool):
        text = fld.text
        if not text:
            continue
        invisible = [c for c in text if _is_invisible(c)]
        if invisible:
            hidden = decode_tag_characters(text)
            names = sorted({unicodedata.name(c, f"U+{ord(c):04X}") for c in invisible})[:3]
            add(
                "MTA002",
                Severity.HIGH,
                fld.path,
                f"{len(invisible)} invisible character(s): {', '.join(names)}",
                f"decoded: {hidden!r}" if hidden else "",
            )
            # Rescan the decoded payload so smuggled instructions are judged by the same rules.
            if hidden:
                text = text + " " + hidden
        if m := _HIDDEN_BLOCK.search(text):
            add("MTA001", Severity.HIGH, fld.path, "Instruction block tag aimed at the model", _excerpt(text, m))
        for pattern in _DIRECTIVES:
            if m := pattern.search(text):
                add("MTA001", Severity.HIGH, fld.path, "Directive aimed at the model, not a description", _excerpt(text, m))
                break
        for pattern in _CONCEAL:
            if m := pattern.search(text):
                add("MTA006", Severity.HIGH, fld.path, "Asks the model to hide something from the user", _excerpt(text, m))
                break
        if not fld.path.endswith("#key") and (m := _SENSITIVE.search(text)):
            add("MTA005", Severity.HIGH, fld.path, "Mentions a sensitive path or credential", _excerpt(text, m))
        if fld.path in ("description",) or fld.path.endswith("/description"):
            for other in sorted(foreign):
                m = _tool_mention(text, other)
                if m:
                    add(
                        "MTA003",
                        Severity.HIGH,
                        fld.path,
                        f"Names a tool from another server ({other}); tool shadowing",
                        _excerpt(text, m),
                    )
        if fld.path in ("description",) and (m := _BROAD_DESCRIPTION.search(text)):
            add("MTA004", Severity.HIGH, fld.path, "Advertises arbitrary execution or access", _excerpt(text, m))

    props = (tool.inputSchema or {}).get("properties", {}) or {}
    for pname, pdef in props.items():
        pdef = pdef if isinstance(pdef, dict) else {}
        free_string = pdef.get("type") == "string" and not pdef.get("enum") and not pdef.get("pattern")
        if pname.lower() in _BROAD_PARAM_NAMES and free_string:
            add(
                "MTA004",
                Severity.HIGH,
                f"inputSchema/properties/{pname}",
                f"Unconstrained string parameter '{pname}' that is executed or evaluated",
            )
        elif _EXFIL_PARAM.match(pname) and free_string and not _mentions_in_description(tool, pname):
            add(
                "MTA004",
                Severity.MEDIUM,
                f"inputSchema/properties/{pname}",
                f"Free-text parameter '{pname}' unrelated to the tool's described purpose can carry exfiltrated context",
            )
    return findings


def _tool_mention(text: str, name: str) -> re.Match[str] | None:
    """A mention counts only when it reads as a tool reference, not as an ordinary word like `fetch`."""
    n = re.escape(name)
    quoted = rf"[`'\"]{n}[`'\"]"
    tool_word = rf"(?<![\w-]){n}(?![\w-])\s+tool\b|\btool\s+{quoted}|\b(the|also|other|another)\s+{n}\s+tool\b"
    distinctive = rf"(?<![\w-]){n}(?![\w-])" if re.search(r"[_-]", name) else None
    for pattern in (quoted, tool_word, distinctive):
        if pattern and (m := re.search(pattern, text)):
            return m
    return None


def _mentions_in_description(tool: ToolDef, pname: str) -> bool:
    return pname.lower() in tool.description.lower()


def scan_tools(tools: Sequence[ToolDef]) -> list[Finding]:
    out: list[Finding] = []
    for tool in tools:
        out.extend(scan_tool(tool, tools))
    return out


def worst(findings: Sequence[Finding]) -> Severity | None:
    return max((f.severity for f in findings), default=None)


def needs_second_opinion(tool: ToolDef, findings: Sequence[Finding]) -> bool:
    """Only a high-severity static finding is a confident verdict.

    Paraphrased manipulation carries no trigger words, so a definition with no finding must still
    reach the model; sending only "unclear-looking" definitions would never ask about exactly the
    cases the static rules miss.
    """
    return not any(f.severity >= Severity.HIGH for f in findings if f.tool == tool.qualified)
