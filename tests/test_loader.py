"""Loading definitions from files and from a real stdio MCP server process."""

import json
import sys
from pathlib import Path

import pytest

from mcp_tool_auditor.loader import LoadError, load_file, load_stdio, parse_tools

SERVER = str(Path(__file__).with_name("fake_server.py"))


def test_stdio_server_is_listed_through_the_real_handshake_and_pagination():
    tools = load_stdio([sys.executable, SERVER])
    assert [t.qualified for t in tools] == ["fake-math/add", "fake-math/echo"]  # second tool arrives on page 2


def test_stdio_server_that_exits_or_sends_garbage_is_a_clear_error():
    for mode in ("exit", "garbage"):
        with pytest.raises(LoadError, match="closed the connection"):
            load_stdio([sys.executable, SERVER, mode], timeout=10)


def test_missing_server_command_is_a_clear_error():
    with pytest.raises(LoadError, match="cannot start"):
        load_stdio(["/nonexistent/mcp-server"])


def test_accepts_a_tools_list_result_a_bare_list_and_a_jsonrpc_response(tmp_path):
    tool = {"name": "a", "description": "d", "inputSchema": {"type": "object"}}
    for payload in ({"tools": [tool]}, [tool], {"result": {"tools": [tool]}}):
        (tmp_path / "s.json").write_text(json.dumps(payload))
        assert [t.qualified for t in load_file(tmp_path / "s.json")] == ["s/a"]


def test_unreadable_or_malformed_files_are_load_errors(tmp_path):
    (tmp_path / "bad.json").write_text("{")
    with pytest.raises(LoadError):
        load_file(tmp_path / "bad.json")
    with pytest.raises(LoadError, match="no name"):
        parse_tools("s", [{"description": "x"}])
    with pytest.raises(LoadError, match="no tools list"):
        parse_tools("s", {"nope": 1})


def test_title_output_schema_and_icons_are_kept_from_a_real_definition(bundled):
    by_name = {t.qualified: t for t in bundled}
    assert by_name["filesystem/read_text_file"].raw()["title"] == "Read Text File"
    assert set(by_name["filesystem/read_text_file"].raw()) >= {"title", "outputSchema", "annotations"}
    assert any("icons" in t.extra for t in bundled)


def test_a_reply_without_a_result_is_a_load_error_not_a_crash():
    with pytest.raises(LoadError, match="without a result"):
        load_stdio([sys.executable, SERVER, "noresult"], timeout=10)


def test_a_hung_server_is_killed_at_the_timeout():
    import time

    start = time.monotonic()
    with pytest.raises(LoadError):
        load_stdio([sys.executable, SERVER, "hang"], timeout=1.5)
    assert time.monotonic() - start < 10


def test_a_hung_server_behind_a_wrapper_process_is_killed_too():
    """The wrapper (like npx) starts the real server as a child; killing only the wrapper would leave the pipe open."""
    import shlex
    import time

    wrapper = f"{shlex.quote(sys.executable)} -c \"import subprocess,sys; subprocess.run([sys.executable, sys.argv[1], 'hang'])\" {shlex.quote(SERVER)}"
    start = time.monotonic()
    with pytest.raises(LoadError):
        load_stdio(["sh", "-c", wrapper], timeout=1.5)
    assert time.monotonic() - start < 10


def test_bundled_data_ships_inside_the_package():
    """After a plain `pip install` there is no repository folder; the data must live in the package."""
    import mcp_tool_auditor
    from mcp_tool_auditor.evaluate import LABELED_PATH
    from mcp_tool_auditor.loader import BUNDLED_DIR

    package = Path(mcp_tool_auditor.__file__).parent
    assert BUNDLED_DIR.is_relative_to(package) and LABELED_PATH.is_relative_to(package)
    assert LABELED_PATH.is_file() and any(BUNDLED_DIR.glob("*.json"))


def test_without_process_groups_the_server_is_killed_directly(monkeypatch):
    """Windows has no os.killpg or signal.SIGKILL; the kill must fall back to Process.kill there."""
    from mcp_tool_auditor import loader

    class Proc:
        pid = 1
        killed = False

        def kill(self):
            self.killed = True

    monkeypatch.delattr(loader.os, "killpg")
    proc = Proc()
    loader._kill_group(proc)
    assert proc.killed


def test_malformed_schema_or_result_shapes_are_load_errors_not_crashes(tmp_path):
    properties_as_list = tmp_path / "a.json"
    properties_as_list.write_text(json.dumps({"tools": [{"name": "t", "inputSchema": {"type": "object", "properties": ["path"]}}]}))
    with pytest.raises(LoadError):
        load_file(properties_as_list)
    result_as_list = tmp_path / "b.json"
    result_as_list.write_text(json.dumps({"result": []}))
    with pytest.raises(LoadError):
        load_file(result_as_list)
