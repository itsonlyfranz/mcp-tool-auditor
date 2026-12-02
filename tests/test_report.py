"""SARIF 2.1.0 output."""

from mcp_tool_auditor.models import Finding, Severity
from mcp_tool_auditor.report import ALL_RULES, sarif, text_report


def finding(rule="MTA001", sev=Severity.HIGH):
    return Finding(rule_id=rule, severity=sev, tool="time/get_current_time", field="description", message="m", evidence="e")


def test_sarif_has_schema_rules_and_located_results():
    doc = sarif([finding(), finding("MTA004", Severity.MEDIUM)])
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == set(ALL_RULES)
    first, second = run["results"]
    assert (first["level"], second["level"]) == ("error", "warning")
    loc = first["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "mcp-servers/time.json"
    assert loc["logicalLocations"][0]["fullyQualifiedName"] == "time/get_current_time#description"
    rules = run["tool"]["driver"]["rules"]
    assert rules[first["ruleIndex"]]["id"] == "MTA001"


def test_no_findings_is_still_a_valid_document():
    doc = sarif([])
    assert doc["runs"][0]["results"] == [] and doc["runs"][0]["tool"]["driver"]["rules"]


def test_text_report_is_sorted_worst_first():
    lines = text_report(2, [finding("MTA004", Severity.MEDIUM), finding()]).splitlines()
    assert "[high" in lines[1] and "[medium" in lines[3]


def test_sarif_keeps_a_server_name_that_contains_a_slash():
    doc = sarif([Finding(rule_id="MTA001", severity=Severity.HIGH, tool="mcp-servers/everything/echo", field="description", message="m")])
    (result,) = doc["runs"][0]["results"]
    (location,) = result["locations"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "mcp-servers/mcp-servers/everything.json"
    assert location["logicalLocations"][0]["name"] == "echo"
