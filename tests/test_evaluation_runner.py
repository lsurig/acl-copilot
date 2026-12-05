import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import evaluation


READY_CASE = {
    "id": "R08",
    "intent": "Block TCP traffic from IT to Sales on destination port 443.",
    "category": "tcp_destination_port_exact",
    "expected": {
        "status": "ready",
        "source": {"type": "subnet", "address": "10.40.40.0/24"},
        "destination": {"type": "subnet", "address": "10.30.30.0/24"},
        "direction": "one_way",
        "protocol": "tcp",
        "source_port": None,
        "destination_port": {"operator": "eq", "start": 443, "end": 443},
    },
}

READY_INTENT = {
    "action": "block",
    "source_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
    "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
    "direction": "one_way",
    "protocol": "tcp",
    "source_port": None,
    "destination_port": {"operator": "eq", "start": 443, "end": 443},
}


class FakeValidator:
    def __init__(self, passed=True):
        self.passed = passed
        self.calls = []

    def validate(self, candidate, *, expected_spec, original_request):
        self.calls.append({
            "candidate": candidate,
            "expected_spec": expected_spec,
            "original_request": original_request,
        })
        return {
            "passed": self.passed,
            "checks": {"target_denied": self.passed},
            "policy": {
                "rule_changes": [{
                    "acl_name": "IT_IN",
                    "status": "inserted",
                    "sequence": 5,
                    "rule": "deny tcp 10.40.40.0/24 10.30.30.0/24 eq 443",
                    "message": "Inserted",
                }]
            },
        }


class EvaluationRunnerTests(unittest.TestCase):
    def test_exact_ready_result_is_scored_and_validated_against_ground_truth(self):
        validator = FakeValidator()
        interpreter = Mock(return_value={"status": "ready", "intent": READY_INTENT})

        rows = evaluation.run_evaluation(
            [READY_CASE], mode="llm", models=["llama3.2:3b"],
            interpreter=interpreter, validator_factory=lambda: validator,
        )

        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertTrue(row["interpretation_ok"])
        self.assertTrue(row["batfish_ok"])
        self.assertTrue(row["success"])
        self.assertEqual(json.loads(row["mismatched_fields"]), [])
        self.assertEqual(len(validator.calls), 1)
        self.assertEqual(validator.calls[0]["expected_spec"], {key: value for key, value in READY_CASE["expected"].items() if key != "status"})
        self.assertIn('"acl": "IT_IN"', row["generated_acl_lines"])
        self.assertIn("deny tcp", row["generated_acl_lines"])

    def test_wrong_interpretation_is_still_checked_against_independent_expected_spec(self):
        validator = FakeValidator(passed=False)
        wrong_intent = dict(READY_INTENT)
        wrong_intent["protocol"] = "ip"
        interpreter = Mock(return_value={"status": "ready", "intent": wrong_intent})

        rows = evaluation.run_evaluation(
            [READY_CASE], mode="llm", interpreter=interpreter,
            validator_factory=lambda: validator,
        )

        row = rows[0]
        self.assertFalse(row["interpretation_ok"])
        self.assertEqual(json.loads(row["mismatched_fields"]), ["protocol"])
        self.assertFalse(row["batfish_ok"])
        self.assertFalse(row["success"])
        self.assertEqual(len(validator.calls), 1)
        self.assertEqual(validator.calls[0]["expected_spec"], {key: value for key, value in READY_CASE["expected"].items() if key != "status"})

    def test_non_ready_expected_case_does_not_invoke_batfish(self):
        case = {
            "id": "C01", "intent": "Block traffic between IT and Sales.",
            "category": "clarify_direction",
            "expected": {"status": "clarification_required"},
        }
        validator_factory = Mock(side_effect=AssertionError("Batfish must not be initialized"))
        rows = evaluation.run_evaluation(
            [case], mode="regex",
            interpreter=lambda *args, **kwargs: {
                "status": "clarification_required", "question": "Which direction?"
            },
            validator_factory=validator_factory,
        )
        self.assertTrue(rows[0]["interpretation_ok"])
        self.assertEqual(rows[0]["batfish_ok"], "N/A")
        self.assertTrue(rows[0]["success"])
        validator_factory.assert_not_called()

    def test_wrong_non_ready_status_is_a_failure_and_generates_no_rules(self):
        case = {
            "id": "U01", "intent": "Allow Finance to Servers", "category": "unsupported_allow",
            "expected": {"status": "unsupported"},
        }
        rows = evaluation.run_evaluation(
            [case], mode="llm",
            interpreter=lambda *args, **kwargs: {"status": "ready", "intent": READY_INTENT},
            validator_factory=Mock(side_effect=AssertionError("Must not validate non-ready expected case")),
        )
        self.assertFalse(rows[0]["interpretation_ok"])
        self.assertEqual(json.loads(rows[0]["mismatched_fields"]), ["status"])
        self.assertEqual(rows[0]["batfish_ok"], "N/A")
        self.assertFalse(rows[0]["success"])
        self.assertEqual(rows[0]["generated_acl_lines"], "[]")

    def test_csv_row_preserves_full_returned_structured_result(self):
        case = {
            "id": "U",
            "intent": "Allow traffic from Finance to Servers",
            "category": "unsupported_allow",
            "expected": {"status": "unsupported"},
        }
        returned = {
            "status": "unsupported",
            "reason": "Allow/permit policies are not supported.",
        }
        rows = evaluation.run_evaluation(
            [case], mode="llm",
            interpreter=lambda *args, **kwargs: returned,
            validator_factory=Mock(),
        )
        saved = json.loads(rows[0]["returned_result"])
        self.assertEqual(saved, returned)
        self.assertIn("returned_result", evaluation.CSV_FIELDS)

    def test_retry_retries_exceptions_only(self):
        interpreter = Mock(side_effect=[RuntimeError("transient"), {"status": "unsupported", "reason": "no"}])
        case = {"id": "U", "intent": "unsupported", "category": "u", "expected": {"status": "unsupported"}}
        rows = evaluation.run_evaluation(
            [case], mode="llm", retries=1, interpreter=interpreter,
            validator_factory=Mock(),
        )
        self.assertEqual(interpreter.call_count, 2)
        self.assertEqual(rows[0]["attempts"], 2)
        self.assertEqual(rows[0]["retries_used"], 1)
        self.assertTrue(rows[0]["success"])

    def test_semantic_non_ready_result_is_not_retried(self):
        interpreter = Mock(return_value={"status": "clarification_required", "question": "Which port?"})
        case = {"id": "C", "intent": "Block TCP 443", "category": "clarify", "expected": {"status": "clarification_required"}}
        rows = evaluation.run_evaluation(
            [case], mode="llm", retries=3, interpreter=interpreter,
            validator_factory=Mock(),
        )
        self.assertEqual(interpreter.call_count, 1)
        self.assertEqual(rows[0]["attempts"], 1)
        self.assertTrue(rows[0]["success"])

    def test_mode_all_runs_each_model_for_llm_and_hybrid_but_regex_once(self):
        case = {"id": "U", "intent": "bad", "category": "u", "expected": {"status": "unsupported"}}
        seen = []

        def fake_interpreter(conversation, model, mode):
            seen.append((mode, model))
            return {"status": "unsupported", "reason": "no"}

        rows = evaluation.run_evaluation(
            [case], mode="all", models=["model-a", "model-b"],
            interpreter=fake_interpreter, validator_factory=Mock(),
        )
        self.assertEqual(
            seen,
            [
                ("llm", "model-a"), ("llm", "model-b"),
                ("regex", evaluation.DEFAULT_MODEL),
                ("hybrid", "model-a"), ("hybrid", "model-b"),
            ],
        )
        self.assertEqual(len(rows), 5)
        self.assertEqual([row["model"] for row in rows if row["mode"] == "regex"], ["N/A"])

    def test_cli_builds_repeatable_model_arguments(self):
        parser = evaluation.build_argument_parser()
        args = parser.parse_args(["--mode", "all", "--model", "llama3.2:3b", "--model", "mistral:7b", "--retries", "2"])
        self.assertEqual(args.models, ["llama3.2:3b", "mistral:7b"])
        self.assertEqual(args.retries, 2)
        self.assertEqual(args.mode, "all")

    def test_csv_has_all_required_diagnostic_columns(self):
        row = {field: "" for field in evaluation.CSV_FIELDS}
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "results.csv"
            evaluation.write_results_csv([row], path)
            with path.open(encoding="utf-8-sig", newline="") as handle:
                reader = csv.DictReader(handle)
                self.assertEqual(tuple(reader.fieldnames), evaluation.CSV_FIELDS)
                self.assertEqual(len(list(reader)), 1)

    def test_field_mismatch_names_protocol_and_destination_port(self):
        wrong = dict(READY_INTENT)
        wrong["protocol"] = "udp"
        wrong["destination_port"] = {"operator": "eq", "start": 8443, "end": 8443}
        mismatches = evaluation._field_mismatches(wrong, READY_CASE["expected"])
        self.assertEqual(mismatches, ["protocol", "destination_port"])

    def test_bidirectional_policy_accepts_swapped_endpoint_order(self):
        expected = {
            "source": {"type": "subnet", "address": "10.40.40.0/24"},
            "destination": {"type": "subnet", "address": "10.20.20.0/24"},
            "direction": "both_directions",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        parsed = {
            "action": "block",
            "source_endpoint": {"type": "subnet", "address": "10.20.20.0/24"},
            "destination_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
            "direction": "both_directions",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        self.assertEqual(evaluation._field_mismatches(parsed, expected), [])

    def test_runner_scores_swapped_bidirectional_endpoints_as_correct(self):
        case = {
            "id": "R07",
            "intent": "Block traffic between IT and Sales in both directions.",
            "category": "bidirectional_subnet_policy",
            "expected": {
                "status": "ready",
                "source": {"type": "subnet", "address": "10.40.40.0/24"},
                "destination": {"type": "subnet", "address": "10.30.30.0/24"},
                "direction": "both_directions",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        }
        reversed_intent = {
            "action": "block",
            "source_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
            "destination_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
            "direction": "both_directions",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        validator = FakeValidator(passed=True)
        rows = evaluation.run_evaluation(
            [case], mode="llm",
            interpreter=lambda *args, **kwargs: {"status": "ready", "intent": reversed_intent},
            validator_factory=lambda: validator,
        )
        self.assertTrue(rows[0]["interpretation_ok"])
        self.assertTrue(rows[0]["batfish_ok"])
        self.assertTrue(rows[0]["success"])
        self.assertEqual(json.loads(rows[0]["mismatched_fields"]), [])

    def test_one_way_policy_still_rejects_swapped_endpoint_order(self):
        expected = {
            "source": {"type": "subnet", "address": "10.40.40.0/24"},
            "destination": {"type": "subnet", "address": "10.20.20.0/24"},
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        parsed = {
            "action": "block",
            "source_endpoint": {"type": "subnet", "address": "10.20.20.0/24"},
            "destination_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        self.assertEqual(
            evaluation._field_mismatches(parsed, expected),
            ["source.address", "destination.address"],
        )

    def test_bidirectional_endpoint_pair_is_not_reported_as_wrong_when_direction_is_wrong(self):
        expected = {
            "source": {"type": "subnet", "address": "10.40.40.0/24"},
            "destination": {"type": "subnet", "address": "10.20.20.0/24"},
            "direction": "both_directions",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        parsed = {
            "action": "block",
            "source_endpoint": {"type": "subnet", "address": "10.20.20.0/24"},
            "destination_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        self.assertEqual(evaluation._field_mismatches(parsed, expected), ["direction"])

    def test_legacy_regex_vlan_only_endpoints_are_normalized_for_scoring(self):
        legacy = {
            "action": "block",
            "source_vlan": 40,
            "destination_vlan": 30,
            "direction": "both_directions",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        self.assertEqual(
            evaluation._actual_endpoint(legacy, "source"),
            {"type": "subnet", "address": "10.40.40.0/24"},
        )
        self.assertEqual(
            evaluation._actual_endpoint(legacy, "destination"),
            {"type": "subnet", "address": "10.30.30.0/24"},
        )

    def test_hybrid_check_status_is_written_to_csv(self):
        row = {field: "" for field in evaluation.CSV_FIELDS}
        row["hybrid_check_status"] = "llm_only"
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "results.csv"
            evaluation.write_results_csv([row], path)
            with path.open(encoding="utf-8-sig", newline="") as handle:
                saved = next(csv.DictReader(handle))
        self.assertEqual(saved["hybrid_check_status"], "llm_only")

    def test_all_run_modes_are_expanded(self):
        self.assertEqual(
            evaluation._build_run_matrix("all", ["m1", "m2"]),
            [("llm", "m1"), ("llm", "m2"), ("regex", "N/A"), ("hybrid", "m1"), ("hybrid", "m2")],
        )


if __name__ == "__main__":
    unittest.main()
