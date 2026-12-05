import importlib
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from acl_generator import build_candidate_config, validate_structured_intent
from endpoint_intent import resolve_endpoint_request
from endpoint_utils import EndpointError, endpoint_for_ip, endpoint_for_segment
from inventory import BASE_SNAPSHOT_PATH, SEGMENTS
from llm import (
    _resolve_supported_request,
    _validate_model_result,
    resolve_clarification,
)


class EndpointUtilityTests(unittest.TestCase):
    def test_ip_in_each_department_resolves_to_host(self):
        expected = {10: "Finance", 20: "Marketing", 30: "Sales", 40: "IT", 100: "Servers"}
        examples = {
            10: "10.10.10.25",
            20: "10.20.20.25",
            30: "10.30.30.25",
            40: "10.40.40.25",
            100: "10.0.100.25",
        }
        for vlan_id, address in examples.items():
            with self.subTest(vlan_id=vlan_id):
                endpoint = endpoint_for_ip(address)
                self.assertEqual(endpoint["type"], "host")
                self.assertEqual(endpoint["segment_vlan"], vlan_id)
                self.assertEqual(endpoint["segment_name"], expected[vlan_id])
                self.assertEqual(endpoint["match_cidr"], address + "/32")

    def test_exact_configured_subnet_resolves_as_subnet(self):
        endpoint = endpoint_for_ip("10.40.40.0/24")
        self.assertEqual(endpoint["type"], "subnet")
        self.assertEqual(endpoint["segment_vlan"], 40)
        self.assertEqual(endpoint["match_cidr"], "10.40.40.0/24")

    def test_non_configured_subnet_is_rejected(self):
        with self.assertRaises(EndpointError):
            endpoint_for_ip("10.40.40.0/25")

    def test_subnet_with_host_bits_is_rejected(self):
        with self.assertRaises(EndpointError):
            endpoint_for_ip("10.40.40.25/24")

    def test_ip_outside_inventory_is_rejected(self):
        with self.assertRaises(EndpointError):
            endpoint_for_ip("192.0.2.10")

    def test_network_and_broadcast_addresses_are_rejected_as_hosts(self):
        for address in ("10.40.40.0", "10.40.40.255"):
            with self.subTest(address=address), self.assertRaises(EndpointError):
                endpoint_for_ip(address)

    def test_server_segment_has_ingress_acl(self):
        self.assertEqual(SEGMENTS[100].acl_name, "SERVER_IN")


class HostIntentInterpretationTests(unittest.TestCase):
    def interpret(self, text):
        return _resolve_supported_request([{"role": "user", "content": text}])

    def test_host_source_to_server_subnet(self):
        result = self.interpret("Block host 10.40.40.25 from accessing the server subnet")
        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["source_endpoint"]["type"], "host")
        self.assertEqual(intent["source_endpoint"]["address"], "10.40.40.25")
        self.assertEqual(intent["source_vlan"], 40)
        self.assertEqual(intent["destination_endpoint"]["type"], "subnet")
        self.assertEqual(intent["destination_endpoint"]["address"], "10.0.100.0/24")

    def test_source_subnet_to_destination_host(self):
        result = self.interpret("Block traffic from Finance subnet to host 10.0.100.15")
        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["source_endpoint"]["type"], "subnet")
        self.assertEqual(intent["source_endpoint"]["segment_vlan"], 10)
        self.assertEqual(intent["destination_endpoint"]["type"], "host")
        self.assertEqual(intent["destination_endpoint"]["address"], "10.0.100.15")

    def test_host_from_host_wording_keeps_first_endpoint_as_source(self):
        result = self.interpret("Block host 10.40.40.25 from host 10.30.30.25")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_address"], "10.40.40.25")
        self.assertEqual(result["intent"]["destination_address"], "10.30.30.25")

    def test_host_to_host_one_way(self):
        result = self.interpret("Block traffic from 10.40.40.25 to 10.30.30.25")
        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["source_endpoint"]["address"], "10.40.40.25")
        self.assertEqual(intent["destination_endpoint"]["address"], "10.30.30.25")
        self.assertEqual(intent["direction"], "one_way")

    def test_source_server_host_to_department_subnet(self):
        result = self.interpret("Block traffic from host 10.0.100.15 to IT subnet")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 100)
        self.assertEqual(result["intent"]["destination_vlan"], 40)

    def test_host_pair_without_direction_asks(self):
        request = "Block traffic between host 10.40.40.25 and host 10.30.30.25"
        result = self.interpret(request)
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["direction"])
        both = resolve_clarification(request, result, "both directions")
        self.assertEqual(both["status"], "ready")
        self.assertEqual(both["intent"]["direction"], "both_directions")

    def test_host_source_missing_destination_can_be_clarified(self):
        request = "Block traffic from 10.40.40.25"
        pending = self.interpret(request)
        self.assertEqual(pending["missing_fields"], ["destination_endpoint"])
        result = resolve_clarification(request, pending, "10.0.100.15")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_address"], "10.40.40.25")
        self.assertEqual(result["intent"]["destination_address"], "10.0.100.15")

    def test_host_destination_missing_source_can_be_clarified(self):
        request = "Block traffic to 10.0.100.15"
        pending = self.interpret(request)
        self.assertEqual(pending["missing_fields"], ["source_endpoint"])
        result = resolve_clarification(request, pending, "10.40.40.25")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_address"], "10.40.40.25")
        self.assertEqual(result["intent"]["destination_address"], "10.0.100.15")

    def test_host_word_without_ip_does_not_fall_back_to_a_whole_subnet(self):
        result = self.interpret("Block a single host in IT from accessing the server subnet")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("explicit host IPv4 address", result["reason"])

    def test_host_without_role_asks_and_then_resolves(self):
        request = "Block host 10.40.40.25"
        pending = self.interpret(request)
        self.assertEqual(pending["missing_fields"], ["endpoint_role"])
        pending2 = resolve_clarification(request, pending, "source")
        self.assertEqual(pending2["missing_fields"], ["destination_endpoint"])
        ready = resolve_clarification(request, pending2, "Servers")
        self.assertEqual(ready["status"], "ready")
        self.assertEqual(ready["intent"]["source_address"], "10.40.40.25")
        self.assertEqual(ready["intent"]["destination_address"], "10.0.100.0/24")

    def test_off_network_ip_is_unsupported(self):
        result = self.interpret("Block traffic from 192.0.2.10 to 10.0.100.15")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("outside", result["reason"].lower())

    def test_same_vlan_host_to_host_is_unsupported(self):
        result = self.interpret("Block traffic from 10.40.40.25 to 10.40.40.26")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("same VLAN", result["reason"])

    def test_invalid_or_non_configured_cidr_is_unsupported(self):
        result = self.interpret("Block traffic from 10.40.40.0/25 to 10.0.100.15")
        self.assertEqual(result["status"], "unsupported")

    def test_model_host_endpoint_metadata_is_rebuilt_from_inventory(self):
        result = _validate_model_result({
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "host", "address": "10.40.40.25", "segment_vlan": 10},
                "destination_endpoint": {"type": "host", "address": "10.0.100.15", "segment_vlan": 20},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        })
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["source_department"], "IT")
        self.assertEqual(result["intent"]["destination_vlan"], 100)
        self.assertEqual(result["intent"]["destination_department"], "Servers")


class HostAclGenerationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base_config = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")

    def test_host_source_to_server_subnet_generates_host_acl_operand(self):
        intent = _resolve_supported_request([{"role": "user", "content": "Block host 10.40.40.25 from accessing the server subnet"}])["intent"]
        candidate, policy = build_candidate_config(self.base_config, intent)
        self.assertIn("ip access-list IT_IN\n   5 deny ip host 10.40.40.25 10.0.100.0/24", candidate)
        self.assertEqual(policy["directions"][0]["source_cidr"], "10.40.40.25/32")
        self.assertEqual(policy["directions"][0]["acl_name"], "IT_IN")

    def test_source_subnet_to_inventory_hostname(self):
        result = _resolve_supported_request([{"role": "user", "content": "Block traffic from Marketing to srv-app02"}])
        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["source_endpoint"]["address"], "10.20.20.0/24")
        self.assertEqual(intent["destination_endpoint"]["type"], "host")
        self.assertEqual(intent["destination_endpoint"]["address"], "10.0.100.20")
        candidate, _ = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny ip 10.20.20.0/24 host 10.0.100.20", candidate)

    def test_source_subnet_to_destination_host(self):
        intent = _resolve_supported_request([{"role": "user", "content": "Block traffic from Finance subnet to host 10.0.100.15"}])["intent"]
        candidate, policy = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny ip 10.10.10.0/24 host 10.0.100.15", candidate)
        self.assertEqual(policy["directions"][0]["destination_cidr"], "10.0.100.15/32")

    def test_host_to_host_acl(self):
        intent = _resolve_supported_request([{"role": "user", "content": "Block traffic from 10.40.40.25 to 10.30.30.25"}])["intent"]
        candidate, policy = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny ip host 10.40.40.25 host 10.30.30.25", candidate)
        self.assertEqual(policy["directions"][0]["acl_name"], "IT_IN")

    def test_server_host_as_source_uses_server_ingress_acl(self):
        intent = _resolve_supported_request([{"role": "user", "content": "Block traffic from host 10.0.100.15 to IT subnet"}])["intent"]
        candidate, policy = build_candidate_config(self.base_config, intent)
        self.assertIn(
            "interface Vlan100\n   description Servers segment; default gateway on dist-sw01\n"
            "   ip address 10.0.100.1/24\n"
            "   ip access-group SERVER_IN in",
            self.base_config,
        )
        self.assertIn("ip access-list SERVER_IN\n   5 deny ip host 10.0.100.15 10.40.40.0/24", candidate)
        self.assertEqual(policy["directions"][0]["acl_name"], "SERVER_IN")

    def test_bidirectional_host_policy_generates_two_acl_entries(self):
        request = "Block traffic between host 10.40.40.25 and host 10.30.30.25"
        pending = _resolve_supported_request([{"role": "user", "content": request}])
        intent = resolve_clarification(request, pending, "both directions")["intent"]
        candidate, policy = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny ip host 10.40.40.25 host 10.30.30.25", candidate)
        self.assertIn("5 deny ip host 10.30.30.25 host 10.40.40.25", candidate)
        self.assertEqual({leg["acl_name"] for leg in policy["directions"]}, {"IT_IN", "SALES_IN"})

    def test_host_validator_tuple_is_compatible(self):
        intent = _resolve_supported_request([{"role": "user", "content": "Block traffic from 10.40.40.25 to 10.0.100.15"}])["intent"]
        self.assertEqual(validate_structured_intent(intent), (40, "10.0.100.15/32", "IT_IN"))


class _FakeHeaderConstraints:
    def __init__(self, **kwargs):
        self.values = kwargs


class _FakeQuery:
    def __init__(self):
        self.calls = []
        self.current = None

    def searchFilters(self, **kwargs):
        self.current = kwargs
        self.calls.append({"search": kwargs})
        return self

    def answer(self, **kwargs):
        self.calls[-1]["answer"] = kwargs
        return self

    def frame(self):
        if self.current.get("action") == "deny":
            return pd.DataFrame({"Flow": ["representative denied flow"]})
        return pd.DataFrame()


class _FakeSession:
    last_instance = None

    def __init__(self, host="localhost"):
        self.host = host
        self.q = _FakeQuery()
        self.snapshots = []
        _FakeSession.last_instance = self

    def set_network(self, network):
        self.network = network

    def init_snapshot(self, path, name, overwrite=False):
        self.snapshots.append({"path": path, "name": name, "overwrite": overwrite})


class HostBatfishValidationTests(unittest.TestCase):
    def test_validator_queries_exact_host_constraints(self):
        pybatfish = types.ModuleType("pybatfish")
        pybatfish.__path__ = []
        client = types.ModuleType("pybatfish.client")
        client.__path__ = []
        session_module = types.ModuleType("pybatfish.client.session")
        session_module.Session = _FakeSession
        datamodel_module = types.ModuleType("pybatfish.datamodel")
        datamodel_module.HeaderConstraints = _FakeHeaderConstraints

        fake_modules = {
            "pybatfish": pybatfish,
            "pybatfish.client": client,
            "pybatfish.client.session": session_module,
            "pybatfish.datamodel": datamodel_module,
        }
        with patch.dict(sys.modules, fake_modules):
            sys.modules.pop("batfish_validator", None)
            module = importlib.import_module("batfish_validator")
            validator = module.BatfishValidator(host="mock-batfish")
            intent = _resolve_supported_request([{
                "role": "user",
                "content": "Block traffic from 10.40.40.25 to 10.0.100.15",
            }])["intent"]
            result = validator.validate(intent)

        self.assertTrue(result["passed"])
        self.assertEqual(result["checks"], {
            "target_traffic_not_permitted": True,
            "target_traffic_denied": True,
            "no_collateral_change": True,
        })
        searches = [call["search"] for call in _FakeSession.last_instance.q.calls]
        self.assertEqual(len(searches), 4)
        self.assertEqual(searches[0]["headers"].values["srcIps"], "10.40.40.25/32")
        self.assertEqual(searches[0]["headers"].values["dstIps"], "10.0.100.15/32")
        self.assertEqual(searches[0]["filters"], "IT_IN")

    def test_bidirectional_host_validator_uses_same_candidate_for_both_legs(self):
        pybatfish = types.ModuleType("pybatfish")
        pybatfish.__path__ = []
        client = types.ModuleType("pybatfish.client")
        client.__path__ = []
        session_module = types.ModuleType("pybatfish.client.session")
        session_module.Session = _FakeSession
        datamodel_module = types.ModuleType("pybatfish.datamodel")
        datamodel_module.HeaderConstraints = _FakeHeaderConstraints

        fake_modules = {
            "pybatfish": pybatfish,
            "pybatfish.client": client,
            "pybatfish.client.session": session_module,
            "pybatfish.datamodel": datamodel_module,
        }
        with patch.dict(sys.modules, fake_modules):
            sys.modules.pop("batfish_validator", None)
            module = importlib.import_module("batfish_validator")
            validator = module.BatfishValidator(host="mock-batfish")
            request = "Block traffic between host 10.40.40.25 and host 10.30.30.25"
            pending = _resolve_supported_request([{"role": "user", "content": request}])
            intent = resolve_clarification(request, pending, "both directions")["intent"]
            result = validator.validate(intent)

        self.assertTrue(result["passed"])
        searches = [call["search"] for call in _FakeSession.last_instance.q.calls]
        self.assertEqual(len(searches), 7)
        self.assertEqual([item["filters"] for item in searches].count("IT_IN"), 3)
        self.assertEqual([item["filters"] for item in searches].count("SALES_IN"), 3)
        snapshots = {call.get("answer", {}).get("snapshot") for call in _FakeSession.last_instance.q.calls}
        self.assertEqual(len(snapshots), 1)


if __name__ == "__main__":
    unittest.main()
