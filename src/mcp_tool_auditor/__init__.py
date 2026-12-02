"""mcp-tool-auditor: audit MCP tool definitions before an agent loads them."""

__version__ = "0.1.0"

from .models import Finding, Severity, ToolDef  # noqa: E402
from .rules import scan_tool, scan_tools  # noqa: E402

__all__ = ["Finding", "Severity", "ToolDef", "scan_tool", "scan_tools", "__version__"]
