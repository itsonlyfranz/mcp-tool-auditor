"""The bundled tool definitions come from published packages; each one must be named in the third-party notices."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "src" / "mcp_tool_auditor" / "data"


def test_every_bundled_package_is_named_in_the_third_party_notices():
    notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    files = sorted((DATA / "servers").glob("*.json")) + sorted((DATA / "shell_servers").glob("*.json"))
    packages = {json.loads(f.read_text(encoding="utf-8"))["package"] for f in files}
    assert len(packages) == 9
    missing = sorted(p for p in packages if p not in notices)
    assert missing == []
