import pytest

from mcp_tool_auditor.loader import load_bundled


@pytest.fixture(scope="session")
def bundled():
    return load_bundled()
