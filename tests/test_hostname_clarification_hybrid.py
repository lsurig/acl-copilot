import unittest

from llm import resolve_clarification


class HostnameClarificationHybridTests(unittest.TestCase):
    def setUp(self):
        self.original = "Block traffic from Marketing to srv-app02"

    def _hybrid_pending(self, llm_result):
        return {
            "status": "clarification_required",
            "question": "Only the regex interpreter produced a complete interpretation; enter 'REGEX' or 'LLM'.",
            "missing_fields": ["interpretation_confirmation"],
            "interpretations": {
                "llm": llm_result,
                "regex": {"status": "ready", "intent": {}},
            },
        }

    def test_select_llm_then_confirm_host_preserves_original_policy_context(self):
        llm_result = {
            "status": "clarification_required",
            "question": "Should 'srv-app02' be a host or a subnet?",
            # Simulate incomplete/incorrect selector metadata from the model.
            "missing_fields": ["protocol"],
        }
        selected = resolve_clarification(self.original, self._hybrid_pending(llm_result), "LLM")
        self.assertEqual(selected["status"], "clarification_required")

        result = resolve_clarification(self.original, selected, "host")

        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["action"], "block")
        self.assertEqual(intent["source_endpoint"]["address"], "10.20.20.0/24")
        self.assertEqual(intent["destination_endpoint"]["type"], "host")
        self.assertEqual(intent["destination_endpoint"]["address"], "10.0.100.20")
        self.assertEqual(intent["destination_endpoint"]["match_cidr"], "10.0.100.20/32")

    def test_unknown_hostname_does_not_become_a_supported_endpoint(self):
        original = "Block traffic from Marketing to srv-unknown99"
        pending = {
            "status": "clarification_required",
            "question": "Should 'srv-unknown99' be a host or a subnet?",
            "missing_fields": ["destination_endpoint"],
        }

        result = resolve_clarification(original, pending, "host")

        self.assertNotEqual(result.get("status"), "ready")


if __name__ == "__main__":
    unittest.main()
