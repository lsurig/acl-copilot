import unittest

from llm import _regex_interpret, resolve_clarification


class ClarificationResolutionTests(unittest.TestCase):
    def setUp(self):
        self.original_request = "Block traffic to the server subnet"
        self.pending = {
            "status": "clarification_required",
            "question": "Which department should be blocked from accessing the server subnet?",
            "missing_fields": ["source_vlan"],
        }

    def test_marketing_resolves_to_vlan_20(self):
        result = resolve_clarification(self.original_request, self.pending, "Marketing")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 20)

    def test_all_departments_map_correctly(self):
        expected = {"Finance": 10, "Marketing": 20, "Sales": 30, "IT": 40}
        for name, vlan in expected.items():
            with self.subTest(name=name):
                result = resolve_clarification(self.original_request, self.pending, name)
                self.assertEqual(result["intent"]["source_vlan"], vlan)

    def test_vlan_answer_is_supported(self):
        result = resolve_clarification(self.original_request, self.pending, "VLAN 20")
        self.assertEqual(result["intent"]["source_vlan"], 20)

    def test_unknown_answer_asks_again(self):
        result = resolve_clarification(self.original_request, self.pending, "HR")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["source_vlan"])

    def test_multiple_departments_asks_again(self):
        result = resolve_clarification(self.original_request, self.pending, "Marketing and Sales")
        self.assertEqual(result["status"], "clarification_required")

    def test_it_department_answer_resolves_to_vlan_40(self):
        result = resolve_clarification(self.original_request, self.pending, "IT")
        self.assertEqual(result["intent"]["source_vlan"], 40)

    def test_keep_sales_away_from_finance_is_recognized_as_direction_ambiguous_block(self):
        original = "Keep Sales away from Finance."
        result = _regex_interpret([{"role": "user", "content": original}])

        self.assertEqual(result["status"], "clarification_required")
        self.assertIn("direction", result["missing_fields"])

    def test_both_resolves_keep_sales_away_from_finance_to_bidirectional_block(self):
        original = "Keep Sales away from Finance."
        pending = _regex_interpret([{"role": "user", "content": original}])

        result = resolve_clarification(original, pending, "both")

        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["action"], "block")
        self.assertEqual(intent["source_vlan"], 30)
        self.assertEqual(intent["destination_vlan"], 10)
        self.assertEqual(intent["direction"], "both_directions")
        self.assertEqual(intent["protocol"], "ip")

    def test_ip_answer_recovers_unambiguous_finance_to_internal_servers_request(self):
        original = "Block traffic from Finance to the internal server subnet."
        pending = {
            "status": "clarification_required",
            "question": "Should the internal server subnet be specified by its VLAN or by its IP address?",
            # Deliberately omit known_endpoint: the model's clarification is
            # unnecessary, and the original request contains both endpoints.
            "missing_fields": ["destination_endpoint"],
        }

        result = resolve_clarification(original, pending, "IP")

        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["action"], "block")
        self.assertEqual(intent["source_endpoint"]["address"], "10.10.10.0/24")
        self.assertEqual(intent["destination_endpoint"]["address"], "10.0.100.0/24")
        self.assertEqual(intent["direction"], "one_way")
        self.assertEqual(intent["protocol"], "ip")
        self.assertIsNone(intent["source_port"])
        self.assertIsNone(intent["destination_port"])

    def test_vlan_answer_also_resolves_same_configured_server_endpoint(self):
        original = "Block traffic from Finance to the internal server subnet."
        pending = {
            "status": "clarification_required",
            "question": "Should the internal server subnet be specified by its VLAN or by its IP address?",
            "missing_fields": ["destination_vlan"],
        }

        result = resolve_clarification(original, pending, "VLAN")

        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["destination_endpoint"]["address"], "10.0.100.0/24")

    def test_endpoint_format_answer_does_not_bypass_real_direction_ambiguity(self):
        original = "Block traffic between Finance and Sales."
        pending = {
            "status": "clarification_required",
            "question": "Should the endpoint be specified by VLAN or IP address?",
            "missing_fields": ["destination_endpoint"],
        }

        result = resolve_clarification(original, pending, "IP")

        self.assertEqual(result["status"], "clarification_required")
        self.assertIn("direction", result["missing_fields"])

    def test_llm_selection_then_ip_answer_recovers_original_request(self):
        original = "Block traffic from Finance to the internal server subnet."
        hybrid_pending = {
            "status": "clarification_required",
            "question": "Only the LLM interpreter produced a complete policy; enter 'LLM' to confirm.",
            "missing_fields": ["interpretation_confirmation"],
            "interpretations": {
                "llm": {
                    "status": "clarification_required",
                    "question": "Should the internal server subnet be specified by its VLAN or by its IP address?",
                    "missing_fields": ["destination_endpoint"],
                },
                "regex": {"status": "unsupported", "reason": "mock regex diagnostic"},
            },
        }

        selected = resolve_clarification(original, hybrid_pending, "LLM")
        self.assertEqual(selected["status"], "clarification_required")

        result = resolve_clarification(original, selected, "IP")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_endpoint"]["address"], "10.10.10.0/24")
        self.assertEqual(result["intent"]["destination_endpoint"]["address"], "10.0.100.0/24")


if __name__ == "__main__":
    unittest.main()
