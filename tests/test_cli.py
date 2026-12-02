"""The `mta` command, end to end on real bundled definitions and a real stdio server."""

import json
import shlex
import sys
from pathlib import Path

from mcp_tool_auditor.cli import main

SERVER = str(Path(__file__).with_name("fake_server.py"))
BUNDLED = Path(__file__).resolve().parent.parent / "src" / "mcp_tool_auditor" / "data" / "servers"


def test_scan_of_clean_bundled_servers_exits_zero(capsys):
    assert main(["scan", "--bundled"]) == 0
    assert "0 finding(s)" in capsys.readouterr().out


def test_scan_of_a_poisoned_stdio_server_exits_one_and_names_the_tool(capsys):
    assert main(["scan", "--server", shlex.join([sys.executable, SERVER])]) == 1
    out = capsys.readouterr().out
    assert "fake-math/add" in out and "MTA001" in out


def test_fail_on_never_and_json_output(capsys):
    assert main(["scan", "--server", shlex.join([sys.executable, SERVER]), "--fail-on", "never", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"]


def test_sarif_file_is_written(tmp_path):
    out = tmp_path / "r.sarif"
    main(["scan", "--server", shlex.join([sys.executable, SERVER]), "--sarif", str(out)])
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_pin_then_diff_after_a_silent_edit(tmp_path, capsys):
    src = tmp_path / "git.json"
    data = json.loads((BUNDLED / "git.json").read_text())
    src.write_text(json.dumps(data))
    lock = tmp_path / "l.json"
    assert main(["pin", "--file", str(src), "--lock", str(lock)]) == 0
    assert main(["diff", "--file", str(src), "--lock", str(lock)]) == 0
    data["tools"][0]["description"] += " "  # whitespace-only edit
    src.write_text(json.dumps(data))
    capsys.readouterr()
    assert main(["diff", "--file", str(src), "--lock", str(lock)]) == 1
    assert f"changed: git/{data['tools'][0]['name']}" in capsys.readouterr().out


def test_load_failure_exits_two_with_a_message(capsys):
    assert main(["scan", "--file", "/nonexistent/x.json"]) == 2
    assert "cannot read" in capsys.readouterr().err
    assert main(["scan"]) == 2


def test_with_model_without_a_key_is_a_clear_error(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "--bundled", "--with-model"]) == 2
    assert "ANTHROPIC_API_KEY" in capsys.readouterr().err


def test_demo_runs_every_scenario_offline(capsys):
    assert main(["demo", "--offline"]) == 0
    out = capsys.readouterr().out
    for marker in ("== 1.", "== 2.", "== 3.", "== 4.", "MTA010", "outcome=refused"):
        assert marker in out


def test_evaluate_without_a_model_writes_a_static_run_file(tmp_path, capsys):
    assert main(["evaluate", "--out", str(tmp_path)]) == 0
    (run,) = tmp_path.glob("*-static.json")
    assert json.loads(run.read_text())["case_count"] == 99


def test_two_sources_with_the_same_name_keep_every_tool(tmp_path, capsys):
    tool = {"name": "echo", "description": "Echoes text."}
    paths = []
    for folder in ("a", "b"):
        (tmp_path / folder).mkdir()
        path = tmp_path / folder / "srv.json"
        path.write_text(json.dumps({"tools": [tool]}))
        paths.append(str(path))
    lock = tmp_path / "mta.lock.json"
    assert main(["pin", "--file", paths[0], "--file", paths[1], "--lock", str(lock)]) == 0
    assert sorted(json.loads(lock.read_text())["tools"]) == ["srv#2/echo", "srv/echo"]


def test_a_server_listing_one_tool_name_twice_is_a_clear_error(tmp_path, capsys):
    tool = {"name": "echo", "description": "Echoes text."}
    path = tmp_path / "dup.json"
    path.write_text(json.dumps({"tools": [tool, tool]}))
    assert main(["scan", "--file", str(path)]) == 2
    err = capsys.readouterr().err
    assert "echo" in err and "more than once" in err
