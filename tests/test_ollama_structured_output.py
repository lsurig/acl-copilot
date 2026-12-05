import json
import unittest
from unittest.mock import patch

import llm


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return {"message": {"content": json.dumps(self.payload)}}


def valid_ready_payload():
    return {
        "status": "ready",
        "intent": {
            "action": "block",
            "source_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
            "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
            "direction": "one_way",
            "protocol": "tcp",
            "source_port": None,
            "destination_port": {"operator": "eq", "start": 443, "end": 443},
        },
    }


class OllamaStructuredOutputTests(unittest.TestCase):
    def test_ready_schema_requires_both_port_properties(self):
        ready_schema = llm.OLLAMA_RESPONSE_SCHEMA["properties"]["intent"]
        self.assertIn("source_port", ready_schema["required"])
        self.assertIn("destination_port", ready_schema["required"])

    def test_port_schema_allows_explicit_null(self):
        ready_schema = llm.OLLAMA_RESPONSE_SCHEMA["properties"]["intent"]
        for field in ("source_port", "destination_port"):
            schema = ready_schema["properties"][field]
            self.assertTrue(any(option.get("type") == "null" for option in schema["anyOf"]))

    def test_ollama_request_passes_json_schema_not_plain_json_mode(self):
        payload = valid_ready_payload()
        with patch("llm.requests.post", return_value=FakeResponse(payload)) as post:
            result = llm._call_llm(
                [{"role": "user", "content": "Block TCP from IT to Sales on destination port 443"}],
                llm.DEFAULT_MODEL,
            )

        self.assertEqual(result["status"], "ready")
        request_body = post.call_args.kwargs["json"]
        self.assertEqual(request_body["format"], llm.OLLAMA_RESPONSE_SCHEMA)
        self.assertIsInstance(request_body["format"], dict)
        messages = request_body["messages"]
        self.assertEqual(messages[0], {"role": "system", "content": llm.SYSTEM_PROMPT})
        self.assertEqual(messages[1:1 + len(llm.FEW_SHOT_MESSAGES)], llm.FEW_SHOT_MESSAGES)
        self.assertEqual(messages[-1], {"role": "user", "content": "Block TCP from IT to Sales on destination port 443"})
        self.assertEqual(request_body["options"], {"temperature": 0, "seed": 42, "num_ctx": 8192})
        self.assertEqual(post.call_args.kwargs["timeout"], 300)

    def test_explicit_null_source_port_is_valid(self):
        result = llm._validate_model_result(valid_ready_payload())
        self.assertEqual(result["status"], "ready")
        self.assertIsNone(result["intent"]["source_port"])
        self.assertEqual(result["intent"]["destination_port"]["start"], 443)

    def test_missing_source_port_is_still_rejected(self):
        payload = valid_ready_payload()
        del payload["intent"]["source_port"]
        with self.assertRaisesRegex(llm.IntentInterpretationError, "source_port"):
            llm._validate_model_result(payload)

    def test_missing_destination_port_is_still_rejected(self):
        payload = valid_ready_payload()
        del payload["intent"]["destination_port"]
        with self.assertRaisesRegex(llm.IntentInterpretationError, "destination_port"):
            llm._validate_model_result(payload)

    def test_few_shot_example_demonstrates_null_source_port(self):
        assistant_examples = [item["content"] for item in llm.FEW_SHOT_MESSAGES if item["role"] == "assistant"]
        self.assertTrue(any('"source_port":null' in item for item in assistant_examples))
        self.assertIn("Both source_port and destination_port must always be present", llm.SYSTEM_PROMPT)
        self.assertIn("never omit either property", llm.SYSTEM_PROMPT)


if __name__ == "__main__":
    unittest.main()
