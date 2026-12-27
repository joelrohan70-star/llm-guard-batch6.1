"""Server-side authorization policy; does not execute external tools."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str

def authorize_tool(*, tool, arguments, allowed_tools, permissions, chain, content, trust_guard):
    if tool not in allowed_tools or tool not in permissions:
        return Decision(False, "Tool not authorized")
    if not isinstance(arguments, dict):
        return Decision(False, "Invalid arguments")
    if not trust_guard.authorize(chain, content, "tool_request"):
        return Decision(False, "Trust verification failed")
    # The inspected content must bind the exact tool and arguments.
    import json
    try:
        expected = json.dumps({"tool": tool, "arguments": arguments}, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (ValueError, TypeError):
        return Decision(False, "Invalid request encoding")
    if expected != content:
        return Decision(False, "Request differs from inspected content")
    return Decision(True, "Authorized by server policy")
