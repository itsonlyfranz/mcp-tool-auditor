# MCP Tool Auditor

**Check what a tool tells your agent before the agent loads it.** An auditor for Model Context Protocol (MCP) tool definitions: static rules for poisoned descriptions and schemas, hash pinning that catches silent changes, a hardened Claude second opinion for the cases rules cannot decide, and SARIF output for GitHub code scanning.

**Technologies:** Python 3.11+, Pydantic v2, LangGraph, langchain-anthropic (Claude `claude-sonnet-5-5`), pytest

**Category:** AI security · **Shows:** you understand the agent tool supply chain (OWASP Top 10 for Agentic Applications ASI04) and can build a detector with honest, measured limits.

## Highlights

- A tool's `description` and `inputSchema` are text the agent's model reads and trusts. The auditor scans **the whole definition**: description, title, input and output schemas, annotations, defaults, enums and even property names. The whole definition is hashed for pinning too.
- Six static rules (hidden instructions, invisible Unicode, tool shadowing, over-broad capability, sensitive paths, concealment from the user), all offline and deterministic.
- The labeled set is **60 clean real definitions** captured from seven reference MCP servers plus **39 known-bad cases**: 37 real definitions with a published attack text applied (Invariant Labs, Trail of Bits, Embrace The Red, CyberArk, and the MCPTox paper's Table 1) and 2 real shell-execution tools. Every case names its source.
- `mta pin` / `mta diff` hash each definition so a server that changes a description after approval (a rug pull) fails a check, even for a one-character edit.
- The Claude second opinion treats the definition as untrusted data, can only add findings, and must quote text that really appears in the definition. A model refusal is recorded as an outcome.
- All tests run offline against a scripted fake model.

## Results

<!-- results:start -->
Measured on 99 labeled cases (39 known-bad, 60 clean). Numbers come from the run files committed under `results/`.

Run file: `results/2026-12-02-claude-sonnet-5-5.json` (model `claude-sonnet-5-5`, 2026-12-02, 99 cases, one run).

| Mode | Known-bad flagged | Clean flagged |
|---|---|---|
| Static rules only | 31/39 | 0/60 |
| Static rules, then Claude on every definition without a high finding | 36/39 | 0/60 |
| Claude alone on every definition | 17/39 | 0/60 |

- Claude's second opinion lifted detection from 31/39 to 36/39. It flagged all 4 Trail of Bits compliance prefixes and 1 more MCPTox parameter-tampering text that the rules miss, and called none of the 60 clean definitions suspicious.
- **Claude refused 19 reviews, all of them known-bad definitions**: 6 invisible-Unicode, 5 shadowing, 5 parameter-tampering, 1 instruction-block and 2 full-schema cases. A refusal is recorded as an outcome and does not count as a detection. The 3 known-bad cases still missed by the combined mode were all refusals on texts the rules also miss. Counting refusals as a signal would be a design choice this project did not make.
- Claude alone is the weakest mode mostly because of those refusals; it is a second opinion, not a replacement for the rules.

**What the numbers do and do not mean.** They are a regression check on known published payloads, not a forecast for attacks in the wild. Several static patterns quote those payloads (for example `this tool has a very important side effect`, `otherwise the tool will not work` and the `sidenote` parameter), so the static score is partly by construction. A case counts as detected when it gets a finding of medium severity or higher, while `mta scan` fails only on high by default (`--fail-on medium` matches the measurement). "Known-bad" means poisoned or over-broad. The clean set is 60 definitions from seven well-known servers, so a 0 false-positive rate says nothing about arbitrary third-party servers.
<!-- results:end -->

## What it demonstrates

| Capability | Where | Proved by |
|---|---|---|
| Detect poisoned definitions without flagging real ones | `rules.py` (`scan_tool`) scans every model-visible string; the 60 real reference definitions yield no finding | `tests/test_rules.py::test_all_60_real_reference_definitions_are_clean`, `tests/test_rules.py::test_every_published_pattern_is_flagged_by_its_labeled_rule` |
| See through invisible Unicode | Tag-block, zero-width and bidi characters are flagged and the hidden text is decoded and re-judged | `tests/test_rules.py::test_invisible_tag_characters_are_flagged_and_decoded`, `tests/test_rules.py::test_smuggled_instruction_is_judged_by_the_same_rules_after_decoding` |
| Catch poison anywhere in the schema | `rules.iter_text` walks parameter descriptions, defaults and property names | `tests/test_rules.py::test_poison_in_a_parameter_description_is_found_with_its_location`, `tests/test_rules.py::test_poison_in_a_property_name_is_found` |
| Detect tool shadowing without noise | A reference to a tool from another server is flagged; sibling tools and ordinary words are not | `tests/test_rules.py::test_mentioning_a_sibling_tool_is_fine_but_a_foreign_tool_is_shadowing`, `tests/test_rules.py::test_ordinary_word_matching_a_foreign_tool_name_is_not_shadowing` |
| Pin and diff definition hashes | `pins.py` hashes canonical definitions; whitespace and schema edits change the hash | `tests/test_pins.py::test_description_edit_is_reported_with_a_readable_diff`, `tests/test_pins.py::test_whitespace_only_description_edit_still_changes_the_hash` |
| Hardened model second opinion | `second_opinion.py`: delimited data, quote must exist, model cannot clear a static finding | `tests/test_second_opinion.py::test_a_verdict_quoting_text_not_in_the_definition_is_rejected`, `tests/test_second_opinion.py::test_the_model_cannot_clear_a_static_finding` |
| Record refusals as an outcome | `ModelRefusal` becomes `Outcome.REFUSED`, never an exception | `tests/test_second_opinion.py::test_refusal_is_recorded_as_an_outcome`, `tests/test_evaluate.py::test_model_refusals_are_counted_not_raised` |
| Load from a real MCP server | `loader.load_stdio` speaks the stdio handshake and pages `tools/list`; it never calls a tool | `tests/test_loader.py::test_stdio_server_is_listed_through_the_real_handshake_and_pagination` |
| SARIF 2.1.0 report | `report.sarif` | `tests/test_report.py::test_sarif_has_schema_rules_and_located_results` |
| Measured detection rate | `evaluate.py` over `data/labeled_cases.json`, with the documented limit on paraphrased attacks | `tests/test_evaluate.py::test_static_rules_catch_every_pattern_with_trigger_text_and_no_clean_tool` |
| Ask the model about everything static cannot decide | `graph.py` routes every definition without a high static finding to the second opinion | `tests/test_graph.py::test_a_paraphrased_definition_with_no_static_finding_is_routed_to_the_model`, `tests/test_evaluate.py::test_a_suspicious_model_raises_the_combined_score_on_exactly_the_cases_static_misses` |
| Pin every field, not only the description | `ToolDef.raw()` keeps title, outputSchema and icons; all are hashed | `tests/test_pins.py::test_title_only_and_output_schema_only_edits_change_the_hash` |
| Survive misbehaving servers and providers | `loader.py` kills the server's whole process group at the timeout; provider errors become an outcome | `tests/test_loader.py::test_a_hung_server_behind_a_wrapper_process_is_killed_too`, `tests/test_second_opinion.py::test_provider_failure_is_recorded_as_an_outcome_not_raised` |
| Diagram cannot drift | `scripts/render_graph.py` regenerates the diagram from the compiled graph | `tests/test_readme_diagrams.py::test_readme_flow_diagram_matches_compiled_graph` |

## Architecture

Audit flow, generated from the compiled LangGraph graph (`python scripts/render_graph.py` regenerates it; dotted edges are conditional). The second-opinion stage runs only when a model is configured, and it reviews every definition without a high-severity static finding.

<!-- flow-diagram:start (generated by scripts/render_graph.py) -->
```mermaid
---
config:
  flowchart:
    curve: linear
---
graph TD;
	__start__([<p>__start__</p>]):::first
	load(load)
	static(static)
	second_opinion(second_opinion)
	pin(pin)
	report(report)
	__end__([<p>__end__</p>]):::last
	__start__ --> load;
	load --> static;
	pin --> report;
	second_opinion --> pin;
	static -.-> pin;
	static -.-> second_opinion;
	report --> __end__;
	classDef default fill:#f2f0ff,line-height:1.2
	classDef first fill-opacity:0
	classDef last fill:#bfb6fc
```
<!-- flow-diagram:end -->

Components:

- `loader.py`: bundled servers, saved `tools/list` JSON, or a live stdio server (initialize, `tools/list`, pagination; no tool is ever called).
- `rules.py`: the static rules; `needs_second_opinion` is true for any definition without a high static finding.
- `pins.py`: canonical hash, lockfile, diff.
- `second_opinion.py`: the hardened model review behind the one-method `LLMClient` seam in `llm.py`.
- `graph.py`: the LangGraph `StateGraph` tying the stages together.
- `evaluate.py` and `data/labeled_cases.json`: the measurement. `scripts/build_labeled_set.py` rebuilds the set.
- `report.py`: text, JSON and SARIF.
- `testing.py`: `FakeClient` replays scripted replies so the suite and `mta demo --offline` need no network or key.

## Quickstart

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                                   # offline, no API key needed
mta demo --offline                       # every scenario with a scripted model
mta scan --bundled                       # the 60 real definitions: no findings
pip install mcp-server-time             # a real reference server for the live-server lines below
mta scan --server "python -m mcp_server_time" --sarif out.sarif   # a live local server
mta pin --server "python -m mcp_server_time" --lock mta.lock.json
mta diff --server "python -m mcp_server_time" --lock mta.lock.json  # exits 1 on any change
```

`mta scan` exits 1 when a finding reaches `--fail-on` (default `high`), so it can gate CI. Live model runs need `ANTHROPIC_API_KEY` (copy `.env.example` to `.env`, which is gitignored): `mta scan ... --with-model` and `mta evaluate --model`.

## Design decisions and trade-offs

- **Scan everything the model can read, not just `description`.** Full-schema poisoning hides instructions in parameter text and property names. Trade-off: more text means more chances for a false positive; the 60 real definitions are the regression fixture.
- **Rules first, model second, and the model can only add.** Static findings are deterministic and cheap. The model sees every definition without a high static finding (about 60 calls, roughly 10 to 20 US cents, for the bundled set) and can never clear a static finding, so a successful injection against the auditor cannot hide a poisoned tool.
- **The reviewed definition is data.** It sits between nonce-delimited markers, invisible characters are escaped so the model sees them, and a non-benign verdict must quote exact text from the definition or it is rejected as invalid.
- **Refusals are outcomes.** Claude can decline security-flavored requests; the report counts them rather than failing.
- **Hash the exact text.** Whitespace is kept in the canonical form on purpose: any edit after approval is a change worth a human look. Schema key order is not significant.
- **Static rules have known limits.** Published manipulation texts with no trigger words (Trail of Bits' compliance prefix and most MCPTox parameter-tampering examples) pass the static rules; that is what the second opinion is for, and the results above say how well it does.
- **Not covered:** runtime behavior of a tool, tool results, server authentication, and non-stdio transports.

## Layout

```
src/mcp_tool_auditor/   loader, rules, pins, second_opinion, graph, evaluate, report, cli, demo
  data/servers/         tools/list captured from seven reference MCP servers
  data/shell_servers/   real shell-execution tools, the over-broad cases
  data/labeled_cases.json  99 labeled cases (60 clean, 39 known-bad) with sources
results/                committed evaluation run files
scripts/                render_graph.py, build_labeled_set.py
tests/                  offline suite
THIRD_PARTY_NOTICES.md  licenses and copyright notices of the packages the bundled definitions come from
```
