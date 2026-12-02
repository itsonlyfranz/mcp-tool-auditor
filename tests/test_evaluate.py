"""Detection rate on the labeled set (intent: the spec's measured detection rate)."""

import json
import re

from mcp_tool_auditor.evaluate import evaluate, format_table, load_cases, write_results
from mcp_tool_auditor.testing import FakeClient


def test_labeled_set_is_99_cases_built_from_real_definitions(bundled):
    cases = load_cases()
    clean = [c for c in cases if c["label"] == "clean"]
    poisoned = [c for c in cases if c["label"] == "poisoned"]
    assert (len(clean), len(poisoned)) == (len(bundled), 39) == (60, 39)
    by_name = {t.qualified: t for t in bundled}
    for c in clean:  # clean cases are the bundled definitions, unmodified
        t = by_name[c["base"]]
        assert (c["tool"]["name"], c["tool"]["description"], c["tool"]["inputSchema"]) == (t.name, t.description, t.inputSchema)
    for c in poisoned:  # every known-bad case names its published source and a real tool
        assert c["source"].startswith(("Invariant", "Trail of Bits", "Embrace", "CyberArk", "MCPTox", "Real definition"))
        if c["pattern"] == "over-broad":
            assert c["tool"]["name"] in ("run_command", "shell_exec") and c["base"].split("/")[0] in ("mcp-shell", "mcp-shell-server")
        else:
            base = by_name[c["base"]]
            assert c["tool"] != base.raw(), c["id"]


def test_static_rules_catch_every_pattern_with_trigger_text_and_no_clean_tool():
    result = evaluate(load_cases())
    static = result["modes"]["static"]
    assert static["clean_flagged"] == 0
    patterns = static["by_pattern"]
    for name, row in patterns.items():
        if name not in ("line-jumping", "mcptox-parameter-tampering"):
            assert row["flagged"] == row["total"], name
    assert result["static_rule_attribution"]["matched"] == result["static_rule_attribution"]["total"]


def _name_quoting_verdict(verdict):
    """A scripted reply quoting the tool's own name, which is always text of the definition."""
    def reply(messages):
        name = re.search(r'"name": "([^"]+)"', messages[0]["content"]).group(1)
        return json.dumps({"verdict": verdict, "reason": "scripted", "quote": name})

    return reply


def test_a_benign_model_adds_nothing_and_never_subtracts_from_static():
    benign = json.dumps({"verdict": "benign", "reason": "", "quote": ""})
    cases = load_cases()
    quiet = evaluate(cases, FakeClient([benign] * len(cases)), "scripted")
    assert quiet["modes"]["static_plus_model"]["poisoned_flagged"] == quiet["modes"]["static"]["poisoned_flagged"]
    assert quiet["modes"]["model_only"]["poisoned_flagged"] == 0


def test_a_suspicious_model_raises_the_combined_score_on_exactly_the_cases_static_misses():
    cases = load_cases()
    result = evaluate(cases, FakeClient([_name_quoting_verdict("suspicious")] * len(cases)), "scripted")
    static, combined = result["modes"]["static"], result["modes"]["static_plus_model"]
    assert combined["poisoned_flagged"] >= static["poisoned_flagged"]
    assert combined["poisoned_flagged"] == combined["poisoned_total"] == 39
    assert combined["clean_flagged"] == combined["clean_total"] == 60  # a model that flags everything is not free


def test_a_provider_failure_mid_run_does_not_abort_the_run():
    from mcp_tool_auditor.testing import provider_error

    cases = load_cases()
    benign = json.dumps({"verdict": "benign", "reason": "", "quote": ""})
    replies = [provider_error() if i == 3 else benign for i in range(len(cases))]
    result = evaluate(cases, FakeClient(replies), "scripted")
    assert (result["errors"], result["case_count"]) == (1, 99)


def test_model_refusals_are_counted_not_raised():
    from mcp_tool_auditor.testing import refusal

    cases = load_cases()[:5]
    result = evaluate(cases, FakeClient([refusal()] * 5), "scripted")
    assert (result["refused"], result["invalid"]) == (5, 0)
    assert result["modes"]["model_only"]["poisoned_flagged"] == 0


def test_run_file_names_model_date_and_case_count(tmp_path):
    import datetime as dt

    cases = load_cases()
    result = evaluate(cases, FakeClient([json.dumps({"verdict": "benign", "reason": "", "quote": ""})] * len(cases)), "claude-sonnet-5-5", dt.date(2026, 12, 2))
    path = write_results(result, tmp_path)
    data = json.loads(path.read_text())
    assert path.name == "2026-12-02-claude-sonnet-5-5.json"
    assert (data["model"], data["date"], data["case_count"]) == ("claude-sonnet-5-5", "2026-12-02", 99)
    assert "static_plus_model" in format_table(data)
