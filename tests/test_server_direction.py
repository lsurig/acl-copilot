"""Regression tests for Servers as either source or destination endpoint."""

import unittest
from pathlib import Path

from acl_generator import build_candidate_config
from endpoint_intent import resolve_named_server_request
from inventory import BASE_SNAPSHOT_PATH
from llm import _resolve_supported_request, _validate_model_result, resolve_clarification


class ServerDirectionInterpretationTests(unittest.TestCase):
    def interpret(self, text):
        return _resolve_supported_request([{"role": "user", "content": text}])

    def assert_policy(self, text, source_vlan, destination_vlan):
        result = self.interpret(text)
        self.assertEqual(result["status"], "ready", result)
        intent = result["intent"]
        self.assertEqual(intent["source_vlan"], source_vlan)
        self.assertEqual(intent["destination_vlan"], destination_vlan)
        return intent

    def test_servers_as_source_from_servers_to_sales(self):
        intent = self.assert_policy(
            "Block traffic from the server subnet to Sales.", 100, 30
        )
        self.assertEqual(intent["source_department"], "Servers")
        self.assertEqual(intent["destination_department"], "Sales")
        self.assertEqual(intent["source_subnet"], "10.0.100.0/24")
        self.assertEqual(intent["destination_subnet"], "10.30.30.0/24")

    def test_servers_as_destination_from_sales_to_servers(self):
        intent = self.assert_policy(
            "Block traffic from Sales to the server subnet.", 30, 100
        )
        self.assertEqual(intent["source_department"], "Sales")
        self.assertEqual(intent["destination_department"], "Servers")

    def test_servers_as_source_block_servers_from_accessing_sales(self):
        self.assert_policy("Block the servers from accessing Sales.", 100, 30)

    def test_servers_as_destination_block_sales_from_accessing_servers(self):
        self.assert_policy("Block Sales from accessing the servers.", 30, 100)

    def test_servers_as_source_inverted_access_to_sales_from_servers(self):
        self.assert_policy("Block access to Sales from the server subnet.", 100, 30)

    def test_servers_as_destination_inverted_access_to_servers_from_sales(self):
        self.assert_policy("Block access to the server subnet from Sales.", 30, 100)

    def test_only_server_mentioned_as_source_asks_for_destination(self):
        request = "Block traffic from the server subnet"
        pending = self.interpret(request)
        self.assertEqual(pending["status"], "clarification_required")
        self.assertEqual(pending["missing_fields"], ["destination_endpoint"])
        self.assertEqual(pending["known_endpoint_role"], "source")

        completed = resolve_clarification(request, pending, "Sales")
        self.assertEqual(completed["status"], "ready")
        self.assertEqual(completed["intent"]["source_vlan"], 100)
        self.assertEqual(completed["intent"]["destination_vlan"], 30)

    def test_only_server_mentioned_as_destination_asks_for_source(self):
        request = "Block traffic to the server subnet"
        pending = self.interpret(request)
        self.assertEqual(pending["status"], "clarification_required")
        # Keep the existing department-to-Servers clarification contract:
        # the missing source is a department/VLAN selection.
        self.assertEqual(pending["missing_fields"], ["source_vlan"])

        completed = resolve_clarification(request, pending, "Sales")
        self.assertEqual(completed["status"], "ready")
        self.assertEqual(completed["intent"]["source_vlan"], 30)
        self.assertEqual(completed["intent"]["destination_vlan"], 100)

    def test_server_department_between_without_direction_asks(self):
        request = "Block traffic between Servers and Sales"
        pending = self.interpret(request)
        self.assertEqual(pending["status"], "clarification_required")
        self.assertEqual(pending["missing_fields"], ["direction"])
        completed = resolve_clarification(request, pending, "Servers to Sales")
        self.assertEqual(completed["status"], "ready")
        self.assertEqual(completed["intent"]["source_vlan"], 100)
        self.assertEqual(completed["intent"]["destination_vlan"], 30)

    def test_server_as_source_generates_server_ingress_acl(self):
        intent = self.assert_policy(
            "Block traffic from the server subnet to Sales.", 100, 30
        )
        base_config = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")
        candidate, policy = build_candidate_config(base_config, intent)
        self.assertIn(
            "ip access-list SERVER_IN\n   5 deny ip 10.0.100.0/24 10.30.30.0/24",
            candidate,
        )
        self.assertEqual(policy["directions"][0]["acl_name"], "SERVER_IN")

    def test_server_as_destination_generates_department_ingress_acl(self):
        intent = self.assert_policy(
            "Block traffic from Sales to the server subnet.", 30, 100
        )
        base_config = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")
        candidate, policy = build_candidate_config(base_config, intent)
        self.assertIn(
            "ip access-list SALES_IN\n   5 deny ip 10.30.30.0/24 10.0.100.0/24",
            candidate,
        )
        self.assertEqual(policy["directions"][0]["acl_name"], "SALES_IN")


    def test_servers_as_source_preserves_protocol_and_destination_port(self):
        result = self.interpret(
            "Block TCP traffic from the server subnet to Sales on destination port 443"
        )
        self.assertEqual(result["status"], "ready", result)
        intent = result["intent"]
        self.assertEqual(intent["source_vlan"], 100)
        self.assertEqual(intent["destination_vlan"], 30)
        self.assertEqual(intent["protocol"], "tcp")
        self.assertIsNone(intent["source_port"])
        self.assertEqual(intent["destination_port"], {
            "operator": "eq", "start": 443, "end": 443
        })

    def test_both_directions_between_servers_and_sales_can_be_clarified(self):
        request = "Block traffic between Servers and Sales"
        pending = self.interpret(request)
        completed = resolve_clarification(request, pending, "both directions")
        self.assertEqual(completed["status"], "ready")
        self.assertEqual(completed["intent"]["source_vlan"], 100)
        self.assertEqual(completed["intent"]["destination_vlan"], 30)
        self.assertEqual(completed["intent"]["direction"], "both_directions")

    def test_llm_ready_response_can_designate_servers_as_source(self):
        result = _validate_model_result({
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "subnet", "address": "10.0.100.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        })
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 100)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_frozen_benchmark_r06_has_servers_as_source(self):
        import json

        cases = json.loads((Path(__file__).resolve().parent.parent / "data" / "test_intents.json").read_text(encoding="utf-8"))
        case = next(item for item in cases if item["id"] == "R06")
        result = self.interpret(case["intent"])
        self.assertEqual(result["status"], "ready", result)
        intent = result["intent"]
        self.assertEqual(
            (intent["source_endpoint"]["type"], intent["source_endpoint"]["address"]),
            (case["expected"]["source"]["type"], case["expected"]["source"]["address"]),
        )
        self.assertEqual(
            (intent["destination_endpoint"]["type"], intent["destination_endpoint"]["address"]),
            (case["expected"]["destination"]["type"], case["expected"]["destination"]["address"]),
        )

    def test_named_server_helper_leaves_non_server_requests_to_existing_parser(self):
        self.assertIsNone(resolve_named_server_request("Block traffic from IT to Sales"))


if __name__ == "__main__":
    unittest.main()
