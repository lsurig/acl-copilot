import json
import unittest
from unittest.mock import patch

import llm


class FakeResponse:
    def __init__(self, content):
        self.content = content

    def raise_for_status(self):
        return None

    def json(self):
        return {"message": {"content": json.dumps(self.content)}}


def ready_host_to_host_ip():
    return {
        "status": "ready",
        "intent": {
            "action": "block",
            "source_endpoint": {"type": "host", "address": "10.20.20.40"},
            "destination_endpoint": {"type": "host", "address": "10.30.30.90"},
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        },
    }


class LLMFailureRegressionTests(unittest.TestCase):
    def test_explicit_allow_is_supported_in_llm_mode(self):
        conversation = [{"role": "user", "content": "Allow traffic from Finance to the server subnet."}]
        payload = {
            "status": "ready",
            "intent": {
                "action": "allow",
                "source_endpoint": {"type": "subnet", "address": "10.10.10.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.0.100.0/24"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        }
        with patch("llm.requests.post", return_value=FakeResponse(payload)) as post:
            result = llm.interpret_request(conversation, mode="llm")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["action"], "allow")
        post.assert_called_once()

    def test_explicit_allow_is_supported_in_hybrid_mode(self):
        conversation = [{"role": "user", "content": "Permit traffic from Sales to Finance."}]
        payload = {
            "status": "ready",
            "intent": {
                "action": "allow",
                "source_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.10.10.0/24"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        }
        with patch("llm.requests.post", return_value=FakeResponse(payload)) as post:
            result = llm.interpret_request(conversation, mode="hybrid")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["action"], "allow")
        self.assertEqual(result["hybrid_check"]["status"], "both_agree")
        post.assert_called_once()

    def test_negated_allow_is_not_misclassified_as_an_allow_policy(self):
        self.assertFalse(llm._is_explicit_allow("Do not allow traffic from Finance to Servers"))
        self.assertFalse(llm._is_explicit_allow("Don't allow traffic from Finance to Servers"))

    def test_explicit_allow_guard_applies_to_original_request_not_clarification_answer(self):
        conversation = [
            {"role": "user", "content": "Block traffic from Finance to Sales"},
            {"role": "assistant", "content": "Which direction?"},
            {"role": "user", "content": "Finance to Sales"},
        ]
        payload = {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "subnet", "address": "10.10.10.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        }
        with patch("llm.requests.post", return_value=FakeResponse(payload)):
            result = llm.interpret_request(conversation, mode="llm")
        self.assertEqual(result["status"], "ready")

    def test_prompt_explicitly_defaults_unspecified_protocol_to_ip(self):
        self.assertIn('default to protocol="ip"', llm.SYSTEM_PROMPT)
        self.assertIn("Never infer TCP or UDP", llm.SYSTEM_PROMPT)

    def test_few_shot_host_to_host_default_ip_example_is_a_chat_exchange(self):
        messages = llm.FEW_SHOT_MESSAGES
        self.assertIn(
            "Block traffic from host 10.20.20.40 to host 10.30.30.90.",
            [item["content"] for item in messages if item["role"] == "user"],
        )
        self.assertTrue(any(
            item["role"] == "assistant"
            and '"protocol":"ip","source_port":null,"destination_port":null' in item["content"]
            for item in messages
        ))

    def test_few_shot_clarifications_cover_missing_direction_and_destination(self):
        user_text = [item["content"] for item in llm.FEW_SHOT_MESSAGES if item["role"] == "user"]
        assistant_text = [item["content"] for item in llm.FEW_SHOT_MESSAGES if item["role"] == "assistant"]
        self.assertIn("Block traffic between Finance and Marketing.", user_text)
        self.assertIn("Block traffic originating from VLAN 20.", user_text)
        self.assertTrue(any('"missing_fields":["direction"]' in item for item in assistant_text))
        self.assertTrue(any('"missing_fields":["destination"]' in item for item in assistant_text))

    def test_few_shot_allow_example_and_negation_rule_are_preserved(self):
        user_text = [item["content"] for item in llm.FEW_SHOT_MESSAGES if item["role"] == "user"]
        assistant_text = [item["content"] for item in llm.FEW_SHOT_MESSAGES if item["role"] == "assistant"]
        self.assertIn("Permit traffic from Sales VLAN to host 10.10.10.25.", user_text)
        self.assertTrue(any('"action":"allow"' in item for item in assistant_text))
        self.assertIn('"do not allow" with a positive allow request', llm.SYSTEM_PROMPT)
        self.assertTrue(any('"action":"block"' in item for item in assistant_text))

    def test_prompt_examples_do_not_leak_frozen_r06_or_hardcoded_443_question(self):
        all_prompt_text = llm.SYSTEM_PROMPT + "\n" + "\n".join(
            item["content"] for item in llm.FEW_SHOT_MESSAGES
        )
        self.assertNotIn("Block traffic from the server subnet to Sales.", all_prompt_text)
        self.assertNotIn("Should port 443 be the source port or destination port?", all_prompt_text)

    def test_host_to_host_without_protocol_is_a_valid_ip_intent(self):
        payload = ready_host_to_host_ip()
        validated = llm._validate_model_result(payload)
        self.assertEqual(validated["status"], "ready")
        self.assertEqual(validated["intent"]["protocol"], "ip")
        self.assertIsNone(validated["intent"]["source_port"])
        self.assertIsNone(validated["intent"]["destination_port"])


if __name__ == "__main__":
    unittest.main()
