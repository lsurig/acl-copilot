import json
import unittest
from unittest.mock import patch

import requests

import llm


def ready_payload(
    source="10.40.40.0/24",
    destination="10.30.30.0/24",
    direction="one_way",
    protocol="tcp",
    source_port=None,
    destination_port=None,
):
    return {
        "status": "ready",
        "intent": {
            "action": "block",
            "source_endpoint": {"type": "subnet", "address": source},
            "destination_endpoint": {"type": "subnet", "address": destination},
            "direction": direction,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
        },
    }


class FakeResponse:
    def __init__(self, payload, status_error=None):
        self.payload = payload
        self.status_error = status_error

    def raise_for_status(self):
        if self.status_error:
            raise self.status_error

    def json(self):
        return {"message": {"content": json.dumps(self.payload)}}


class InterpretationModeTests(unittest.TestCase):
    conversation = [{"role": "user", "content": "Block TCP traffic from IT to Sales on destination port 443"}]

    def test_llm_mode_returns_model_interpretation_without_regex_override(self):
        expected = ready_payload(
            protocol="tcp",
            destination_port={"operator": "eq", "start": 443, "end": 443},
        )
        with patch("llm.requests.post", return_value=FakeResponse(expected)) as post, \
             patch("llm._resolve_supported_request", side_effect=AssertionError("regex must not run")):
            result = llm.interpret_request(self.conversation, mode="llm")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["protocol"], "tcp")
        self.assertEqual(result["intent"]["destination_port"], expected["intent"]["destination_port"])
        self.assertEqual(post.call_count, 1)

    def test_llm_mode_rejects_model_port_that_conflicts_with_user_request(self):
        # The user's wording says 443, but the deliberately mocked model output
        # says 8443. Python must not rewrite the model value; the selector guard
        # rejects the inconsistent policy before it can reach ACL generation.
        model_payload = ready_payload(
            protocol="tcp",
            destination_port={"operator": "eq", "start": 8443, "end": 8443},
        )
        with patch("llm.requests.post", return_value=FakeResponse(model_payload)), \
             patch("llm._resolve_supported_request", side_effect=AssertionError("regex must not run")):
            result = llm.interpret_request(self.conversation, mode="llm")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("does not preserve the selector", result["reason"])

    def test_regex_mode_does_not_call_ollama(self):
        with patch("llm.requests.post", side_effect=AssertionError("Ollama must not run")):
            result = llm.interpret_request(self.conversation, mode="regex")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_hybrid_matching_interpretations_returns_llm_result(self):
        llm_payload = ready_payload(
            protocol="tcp",
            destination_port={"operator": "eq", "start": 443, "end": 443},
        )
        with patch("llm.requests.post", return_value=FakeResponse(llm_payload)):
            result = llm.interpret_request(self.conversation, mode="hybrid")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["protocol"], "tcp")
        self.assertEqual(result["intent"]["destination_port"]["start"], 443)

    def test_hybrid_disagreement_returns_both_interpretations(self):
        llm_payload = ready_payload(
            source="10.40.40.0/24",
            destination="10.30.30.0/24",
            protocol="tcp",
            destination_port={"operator": "eq", "start": 443, "end": 443},
        )
        # The regex parser reads the same endpoints but interprets protocol as IP
        # only if its parser does not see the LLM's TCP/port selector. Use a
        # controlled baseline result to test the cross-check contract directly.
        regex_result = {
            "status": "ready",
            "intent": {
                "source_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "direction": "one_way",
                "protocol": "udp",
                "source_port": None,
                "destination_port": {"operator": "eq", "start": 443, "end": 443},
            },
        }
        with patch("llm.requests.post", return_value=FakeResponse(llm_payload)), \
             patch("llm._resolve_supported_request", return_value=regex_result):
            result = llm.interpret_request(self.conversation, mode="hybrid")
        self.assertEqual(result["status"], "clarification_required")
        self.assertIn("interpretation_confirmation", result["missing_fields"])
        self.assertEqual(result["interpretations"]["llm"]["intent"]["protocol"], "tcp")
        self.assertEqual(result["interpretations"]["regex"]["intent"]["protocol"], "udp")
        self.assertIn("protocol", result["mismatched_fields"])

    def test_hybrid_disagreement_can_be_resolved_by_selecting_llm(self):
        llm_payload = ready_payload(protocol="tcp")
        regex_result = {"status": "unsupported", "reason": "Different baseline result"}
        pending = llm._hybrid_disagreement(
            llm._validate_model_result(llm_payload),
            {"status": "ready", "intent": {
                "source_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "direction": "one_way", "protocol": "udp", "source_port": None,
                "destination_port": None,
            }},
        )
        selected = llm.resolve_clarification(self.conversation[0]["content"], pending, "LLM")
        self.assertEqual(selected["status"], "ready")
        self.assertEqual(selected["intent"]["protocol"], "tcp")

    def test_hybrid_disagreement_can_be_resolved_by_selecting_regex(self):
        llm_ready = llm._validate_model_result(ready_payload(protocol="tcp"))
        regex_ready = llm._validate_model_result(ready_payload(protocol="udp"))
        pending = llm._hybrid_disagreement(llm_ready, regex_ready)
        selected = llm.resolve_clarification(self.conversation[0]["content"], pending, "regex")
        self.assertEqual(selected["status"], "ready")
        self.assertEqual(selected["intent"]["protocol"], "udp")

    def test_hybrid_llm_only_requires_explicit_confirmation(self):
        llm_payload = ready_payload(protocol="tcp")
        regex_result = {"status": "unsupported", "reason": "Regex could not resolve endpoints."}
        with patch("llm.requests.post", return_value=FakeResponse(llm_payload)), \
             patch("llm._resolve_supported_request", return_value=regex_result):
            result = llm.interpret_request(self.conversation, mode="hybrid")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["hybrid_check"]["status"], "llm_only")
        self.assertEqual(result["interpretations"]["llm"]["status"], "ready")
        selected = llm.resolve_clarification(self.conversation[0]["content"], result, "LLM")
        self.assertEqual(selected["status"], "ready")
        self.assertEqual(selected["intent"]["protocol"], "tcp")

    def test_hybrid_regex_only_requires_explicit_confirmation(self):
        llm_result = {"status": "clarification_required", "question": "LLM needs details", "missing_fields": ["x"]}
        regex_result = llm._validate_model_result(ready_payload(protocol="tcp"))
        with patch("llm._call_llm", return_value=llm_result), \
             patch("llm._regex_interpret", return_value=regex_result):
            result = llm.interpret_request(self.conversation, mode="hybrid")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["hybrid_check"]["status"], "regex_only")
        selected = llm.resolve_clarification(self.conversation[0]["content"], result, "regex")
        self.assertEqual(selected["status"], "ready")

    def test_hybrid_neither_interprets_returns_explicit_status(self):
        llm_result = {"status": "clarification_required", "question": "Need a source", "missing_fields": ["source"]}
        regex_result = {"status": "unsupported", "reason": "Cannot parse"}
        with patch("llm._call_llm", return_value=llm_result), \
             patch("llm._regex_interpret", return_value=regex_result):
            result = llm.interpret_request(self.conversation, mode="hybrid")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["hybrid_check"]["status"], "neither_interprets")
        self.assertIn("interpretations", result)

    def test_hybrid_both_agree_is_explicitly_labelled(self):
        llm_result = llm._validate_model_result(ready_payload(protocol="tcp"))
        with patch("llm._call_llm", return_value=llm_result), \
             patch("llm._regex_interpret", return_value=llm_result):
            result = llm.interpret_request(self.conversation, mode="hybrid")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["hybrid_check"]["status"], "both_agree")

    def test_between_without_direction_is_forced_to_clarification(self):
        payload = ready_payload(direction="both_directions", protocol="ip")
        conversation = [{"role": "user", "content": "Block traffic between IT and Sales."}]
        with patch("llm.requests.post", return_value=FakeResponse(payload)):
            result = llm.interpret_request(conversation, mode="llm")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["direction"])

    def test_source_only_department_is_clarified_instead_of_accepting_invented_destination(self):
        payload = {
            "status": "unsupported",
            "reason": "The LLM intent failed validation: Subnet 10.0.0.0/24 is not configured.",
        }
        conversation = [{"role": "user", "content": "Block traffic from Finance."}]
        with patch("llm.requests.post", return_value=FakeResponse(payload)):
            result = llm.interpret_request(conversation, mode="llm")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["destination_endpoint"])

    def test_source_only_department_clarification_can_be_resolved_to_destination(self):
        payload = {
            "status": "unsupported",
            "reason": "The LLM invented an invalid destination subnet.",
        }
        conversation = [{"role": "user", "content": "Block traffic from Finance."}]
        with patch("llm.requests.post", return_value=FakeResponse(payload)):
            pending = llm.interpret_request(conversation, mode="llm")
        self.assertEqual(pending["status"], "clarification_required")
        self.assertEqual(pending["missing_fields"], ["destination_endpoint"])
        resolved = llm.resolve_clarification(conversation[0]["content"], pending, "Sales")
        self.assertEqual(resolved["status"], "ready")
        self.assertEqual(resolved["intent"]["source_endpoint"]["address"], "10.10.10.0/24")
        self.assertEqual(resolved["intent"]["destination_endpoint"]["address"], "10.30.30.0/24")

    def test_between_without_direction_clarification_can_be_resolved(self):
        payload = ready_payload(direction="both_directions", protocol="ip")
        original = "Block traffic between IT and Sales."
        with patch("llm.requests.post", return_value=FakeResponse(payload)):
            pending = llm.interpret_request([{"role": "user", "content": original}], mode="llm")
        self.assertEqual(pending["status"], "clarification_required")
        resolved = llm.resolve_clarification(original, pending, "IT to Sales")
        self.assertEqual(resolved["status"], "ready")
        self.assertEqual(resolved["intent"]["source_endpoint"]["address"], "10.40.40.0/24")
        self.assertEqual(resolved["intent"]["destination_endpoint"]["address"], "10.30.30.0/24")

    def test_named_service_is_rejected_before_llm_can_ask_misleading_port_question(self):
        conversation = [{"role": "user", "content": "Block SSH access from Sales to the server subnet."}]
        with patch("llm.requests.post", side_effect=AssertionError("LLM should not reinterpret a named service")) as post:
            result = llm.interpret_request(conversation, mode="llm")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("Named service", result["reason"])
        post.assert_not_called()

    def test_ollama_unreachable_fails_loudly_in_llm_mode(self):
        with patch("llm.requests.post", side_effect=requests.ConnectionError("offline")), \
             patch("llm._resolve_supported_request", side_effect=AssertionError("no regex fallback")):
            with self.assertRaisesRegex(RuntimeError, "Ollama service/model is unavailable"):
                llm.interpret_request(self.conversation, mode="llm")

    def test_ollama_unreachable_fails_loudly_in_hybrid_mode_before_regex(self):
        with patch("llm.requests.post", side_effect=requests.ConnectionError("offline")), \
             patch("llm._resolve_supported_request", side_effect=AssertionError("no regex fallback")):
            with self.assertRaisesRegex(RuntimeError, "Ollama service/model is unavailable"):
                llm.interpret_request(self.conversation, mode="hybrid")

    def test_invalid_mode_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "mode must be"):
            llm.interpret_request(self.conversation, mode="automatic")

    def test_validation_failure_does_not_fall_back_to_regex(self):
        bad_payload = ready_payload()
        bad_payload["intent"]["source_endpoint"] = {"type": "subnet", "address": "192.0.2.0/24"}
        with patch("llm.requests.post", return_value=FakeResponse(bad_payload)), \
             patch("llm._resolve_supported_request", side_effect=AssertionError("no regex fallback")):
            result = llm.interpret_request(self.conversation, mode="llm")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("failed validation", result["reason"])

    def test_ready_model_response_requires_explicit_ports_and_direction(self):
        payload = ready_payload()
        del payload["intent"]["source_port"]
        with self.assertRaises(llm.IntentInterpretationError):
            llm._validate_model_result(payload)

        payload = ready_payload()
        del payload["intent"]["direction"]
        with self.assertRaises(llm.IntentInterpretationError):
            llm._validate_model_result(payload)

    def test_missing_endpoint_from_model_becomes_clarification_not_regex_fallback(self):
        payload = ready_payload()
        del payload["intent"]["destination_endpoint"]
        with patch("llm.requests.post", return_value=FakeResponse(payload)), \
             patch("llm._resolve_supported_request", side_effect=AssertionError("no regex fallback")):
            result = llm.interpret_request(self.conversation, mode="llm")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["intent_completion"])

    def test_malformed_model_json_returns_unsupported_without_regex_fallback(self):
        class MalformedResponse(FakeResponse):
            def json(self):
                return {"message": {"content": "not valid JSON"}}

        with patch("llm.requests.post", return_value=MalformedResponse({})), \
             patch("llm._resolve_supported_request", side_effect=AssertionError("no regex fallback")):
            result = llm.interpret_request(self.conversation, mode="llm")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("malformed", result["reason"].lower())

    def test_prompt_separates_chat_examples_from_system_rules(self):
        self.assertNotIn("FEW-SHOT EXAMPLES", llm.SYSTEM_PROMPT)
        self.assertIn("Do not generate device configuration", llm.SYSTEM_PROMPT)
        users = [item["content"] for item in llm.FEW_SHOT_MESSAGES if item["role"] == "user"]
        self.assertTrue(any("source port 5300" in item for item in users))
        self.assertTrue(any("SSH" in item for item in users))
        self.assertEqual(len(llm.FEW_SHOT_MESSAGES) % 2, 0)
        self.assertEqual([item["role"] for item in llm.FEW_SHOT_MESSAGES],
                         [role for _ in range(len(llm.FEW_SHOT_MESSAGES) // 2) for role in ("user", "assistant")])
        self.assertEqual(json.loads(llm.FEW_SHOT_MESSAGES[-1]["content"])["status"], "ready")

    def test_parse_intent_accepts_an_explicit_mode(self):
        with patch("llm.interpret_request", return_value={"status": "ready", "intent": {"action": "block"}}) as interpreter:
            parsed = llm.parse_intent("request", model="test-model", mode="regex")
        interpreter.assert_called_once()
        self.assertEqual(interpreter.call_args.kwargs["mode"], "regex")
        self.assertEqual(parsed["action"], "block")


if __name__ == "__main__":
    unittest.main()
