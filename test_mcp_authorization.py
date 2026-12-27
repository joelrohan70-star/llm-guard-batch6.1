import json
import unittest
from provenance import TrustChain
from mcp_authorization import authorize_tool

class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.guard = TrustChain(b"t" * 32)
        self.args = {"query": "college calendar"}
        self.content = json.dumps({"tool": "search", "arguments": self.args}, sort_keys=True, separators=(",", ":"))
        self.chain = self.guard.append([], content=self.content, source="server", stage="tool_request", verdict="allow", risk=0.1)

    def decision(self, **changes):
        params = dict(tool="search", arguments=self.args, allowed_tools={"search"}, permissions={"search"}, chain=self.chain, content=self.content, trust_guard=self.guard)
        params.update(changes)
        return authorize_tool(**params).allowed

    def test_allowed(self):
        self.assertTrue(self.decision())

    def test_no_permission(self):
        self.assertFalse(self.decision(permissions=set()))

    def test_unknown_tool(self):
        self.assertFalse(self.decision(tool="unknown"))

    def test_changed_arguments(self):
        self.assertFalse(self.decision(arguments={"query": "different"}))

    def test_missing_chain(self):
        self.assertFalse(self.decision(chain=[]))

    def test_invalid_arguments(self):
        self.assertFalse(self.decision(arguments=[]))

if __name__ == "__main__":
    unittest.main()
