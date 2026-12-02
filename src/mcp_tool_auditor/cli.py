"""`mta`: scan, pin, diff, evaluate, demo."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from collections.abc import Sequence
from pathlib import Path

from .config import Settings
from .evaluate import evaluate, format_table, load_cases, write_results
from .graph import audit
from .loader import LoadError, load_bundled, load_file, load_stdio
from .models import Severity, ToolDef
from .pins import read_lock, write_lock
from .report import json_report, sarif, text_report


def _add_sources(p: argparse.ArgumentParser) -> None:
    p.add_argument("--bundled", action="store_true", help="the 60 real definitions bundled in data/servers")
    p.add_argument("--file", action="append", default=[], metavar="JSON", help="a saved tools/list result (repeatable)")
    p.add_argument("--server", action="append", default=[], metavar="CMD", help="a stdio MCP server command, quoted (repeatable)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mta", description="Audit MCP tool definitions before an agent loads them.")
    sub = p.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="run the static rules (and optionally a model second opinion)")
    _add_sources(scan)
    scan.add_argument("--lock", help="also diff against this lockfile")
    scan.add_argument("--with-model", action="store_true", help="ask Claude about unclear definitions (needs ANTHROPIC_API_KEY)")
    scan.add_argument("--sarif", metavar="PATH", help="write a SARIF 2.1.0 report")
    scan.add_argument("--json", action="store_true", help="print JSON instead of text")
    scan.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high")

    pin = sub.add_parser("pin", help="write a lockfile of definition hashes")
    _add_sources(pin)
    pin.add_argument("--lock", default="mta.lock.json")

    diff = sub.add_parser("diff", help="compare current definitions with a lockfile; exit 1 on any change")
    _add_sources(diff)
    diff.add_argument("--lock", default="mta.lock.json")
    diff.add_argument("--sarif", metavar="PATH")

    ev = sub.add_parser("evaluate", help="detection rate on the labeled set")
    ev.add_argument("--model", action="store_true", help="also score the Claude second opinion (needs ANTHROPIC_API_KEY)")
    ev.add_argument("--out", default="results", help="directory for the run file")

    demo = sub.add_parser("demo", help="run every scenario with a scripted model")
    demo.add_argument("--offline", action="store_true", required=True, help="required: the demo never calls a model")
    return p


def _load(args: argparse.Namespace) -> list[ToolDef]:
    tools: list[ToolDef] = []
    if args.bundled:
        tools += load_bundled()
    for path in args.file:
        tools += load_file(path)
    for command in args.server:
        tools += load_stdio(shlex.split(command))
    if not tools:
        raise LoadError("no tool definitions given: use --bundled, --file or --server")
    return tools


def _client(settings: Settings):
    from .llm import AnthropicClient

    return AnthropicClient(settings.api_key, settings.model)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _run(args)
    except (LoadError, ValueError, RuntimeError) as exc:
        print(f"mta: {exc}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    if args.cmd == "demo":
        from .demo import run

        run()
        return 0
    if args.cmd == "evaluate":
        settings = Settings.from_env()
        client = _client(settings) if args.model else None
        result = evaluate(load_cases(), client, settings.model if args.model else None)
        print(format_table(result))
        print(f"wrote {write_results(result, args.out)}")
        return 0

    tools = _load(args)
    if args.cmd == "pin":
        write_lock(args.lock, tools)
        print(f"pinned {len(tools)} definition(s) to {args.lock}")
        return 0
    if args.cmd == "diff":
        state = audit(lambda: tools, lockfile=args.lock)
        for c in state["changes"]:
            print(f"{c.kind}: {c.tool}")
            if c.diff:
                print(c.diff)
        if args.sarif:
            Path(args.sarif).write_text(json.dumps(sarif(state["findings"]), indent=1))
        print(f"{len(state['changes'])} change(s) since the pin")
        return 1 if state["changes"] else 0

    client = _client(Settings.from_env()) if args.with_model else None
    state = audit(lambda: tools, client, lockfile=args.lock)
    findings = state["findings"]
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif(findings), indent=1))
    opinions = state.get("opinions", [])
    changes = state.get("changes", [])
    print(json_report(findings, opinions, changes) if args.json else text_report(len(tools), findings, opinions, changes))
    if args.fail_on == "never":
        return 0
    threshold = Severity[args.fail_on.upper()]
    return 1 if any(f.severity >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
