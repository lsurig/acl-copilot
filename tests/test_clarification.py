"""Clarification contract tests for the current host/subnet policy model.

These replace obsolete tests from the original single-source/server-only PoC.
Department-to-department requests are now supported; when direction is missing,
the correct outcome is a clarification, not an unsupported result.
"""
import json
import unittest

from llm import (
    _resolve_supported_request,
    interpret_request,
    resolve_clarification,
)


class ClarificationTests(unittest.TestCase):
    def interpret(self, text):
        return _resolve_supported_request([{"role": "user", "content": text}])

    def test_missing_source_asks_for_clarification(self):
        result = self.interpret("Block traffic to the server subnet")
        self.assertEqual(result["status"], "clarification_required")
        self.assertIn("source_vlan", result["missing_fields"])

    def test_affirmative_confirms_server_destination(self):
        original = "Block traffic from Finance"
        pending = self.interpret(original)
        self.assertEqual(pending["status"], "clarification_required")

        # New UI path: resolve the answer against the exact pending question.
        result = resolve_clarification(original, pending, "Yes")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 10)
        self.assertEqual(result["intent"]["destination_vlan"], 100)

    def test_affirmative_confirms_server_destination_in_legacy_chat_history(self):
        original = "Block traffic from Finance"
        pending = self.interpret(original)
        history = [
            {"role": "user", "content": original},
            {"role": "assistant", "content": json.dumps(pending)},
            {"role": "user", "content": "Yes"},
        ]
        result = interpret_request(history)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 10)
        self.assertEqual(result["intent"]["destination_vlan"], 100)

    def test_two_departments_ask_for_direction_not_unsupported(self):
        result = self.interpret("Block traffic between IT and Sales")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["direction"])

    def test_two_departments_can_be_clarified_as_it_to_sales(self):
        original = "Block traffic between IT and Sales"
        pending = self.interpret(original)
        result = resolve_clarification(original, pending, "IT to Sales")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)
        self.assertEqual(result["intent"]["direction"], "one_way")

    def test_two_departments_can_be_clarified_as_sales_to_it(self):
        original = "Block traffic between IT and Sales"
        pending = self.interpret(original)
        result = resolve_clarification(original, pending, "Sales to IT")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 30)
        self.assertEqual(result["intent"]["destination_vlan"], 40)

    def test_two_departments_can_be_clarified_as_both_directions(self):
        original = "Block traffic between IT and Sales"
        pending = self.interpret(original)
        result = resolve_clarification(original, pending, "both directions")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["direction"], "both_directions")

    def test_unknown_department_answer_remains_pending(self):
        original = "Block traffic to the server subnet"
        pending = self.interpret(original)
        result = resolve_clarification(original, pending, "HR")
        self.assertEqual(result["status"], "clarification_required")

    def test_allow_request_is_supported(self):
        result = self.interpret("Allow IT to access Sales")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["action"], "allow")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)


if __name__ == "__main__":
    unittest.main()
