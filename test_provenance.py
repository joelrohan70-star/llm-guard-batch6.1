import unittest
from provenance import TrustChain

class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.guard = TrustChain(b"x" * 32)
        self.chain = self.guard.append([], content="Example document", source="document", stage="inspection", verdict="allow", risk=0.1)

    def test_valid(self):
        self.assertTrue(self.guard.authorize(self.chain, "Example document", "inspection"))

    def test_changed_content(self):
        self.assertFalse(self.guard.authorize(self.chain, "Changed document", "inspection"))

    def test_tamper(self):
        self.chain[0]["risk"] = 0
        self.assertFalse(self.guard.verify(self.chain))

    def test_block(self):
        chain = self.guard.append(self.chain, content="Example document", source="model", stage="output", verdict="block", risk=0.9)
        self.assertFalse(self.guard.authorize(chain, "Example document", "output"))

    def test_wrong_stage(self):
        self.assertFalse(self.guard.authorize(self.chain, "Example document", "output"))

    def test_empty(self):
        self.assertFalse(self.guard.verify([]))

    def test_threshold(self):
        chain = self.guard.append(self.chain, content="Example document", source="model", stage="output", verdict="allow", risk=0.4)
        self.assertFalse(self.guard.authorize(chain, "Example document", "output"))

if __name__ == "__main__":
    unittest.main()
