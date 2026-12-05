import importlib
import sys
import types
import unittest
from unittest.mock import patch

import pandas as pd

from acl_generator import build_candidate_config, validate_structured_intent
from evaluation import _interpretation_matches
from inventory import BASE_SNAPSHOT_PATH, VLANS
from llm import (
    _build_department_intent,
    _resolve_supported_request,
    _validate_model_result,
    resolve_clarification,
)
from pathlib import Path


class BidirectionalIntentTests(unittest.TestCase):
    def interpret(self, text: str) -> dict:
        return _resolve_supported_request([{"role": "user", "content": text}])

    def test_explicit_bidirectional_request(self):
        result = self.interpret("Block traffic between IT and Sales in both directions")
        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["direction"], "both_directions")
        self.assertEqual(intent["source_vlan"], 40)
        self.assertEqual(intent["destination_vlan"], 30)
        self.assertEqual(intent["source_subnet"], VLANS[40].subnet)
        self.assertEqual(intent["destination_subnet"], VLANS[30].subnet)

    def test_reciprocal_clauses_are_recognized_as_bidirectional(self):
        result = self.interpret("Block traffic from IT to Sales and Sales to IT")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["direction"], "both_directions")

    def test_between_without_direction_asks_three_way_clarification(self):
        result = self.interpret("Block traffic between IT and Sales")
        self.assertEqual(result["status"], "clarification_required")
        self.assertIn("both directions", result["question"])
        self.assertEqual(result["missing_fields"], ["direction"])

    def test_clarification_can_select_both_directions(self):
        original = "Block traffic between IT and Sales"
        pending = self.interpret(original)
        result = resolve_clarification(original, pending, "both directions")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["direction"], "both_directions")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_clarification_still_allows_one_way_selection(self):
        original = "Block traffic between IT and Sales"
        pending = self.interpret(original)
        result = resolve_clarification(original, pending, "Sales to IT")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["direction"], "one_way")
        self.assertEqual(result["intent"]["source_vlan"], 30)
        self.assertEqual(result["intent"]["destination_vlan"], 40)

    def test_model_result_normalizes_bidirectional_metadata(self):
        result = _validate_model_result({
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "direction": "both_directions",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        })
        intent = result["intent"]
        self.assertEqual(intent["direction"], "both_directions")
        self.assertEqual(intent["source_department"], "IT")
        self.assertEqual(intent["source_subnet"], VLANS[40].subnet)
        self.assertEqual(intent["destination_department"], "Sales")
        self.assertEqual(intent["destination_subnet"], VLANS[30].subnet)

    def test_same_department_bidirectional_policy_is_rejected(self):
        with self.assertRaises(ValueError):
            _build_department_intent(40, 40, direction="both_directions")

    def test_server_subnet_bidirectional_policy_is_rejected(self):
        intent = {
            "action": "block", "source_vlan": 40,
            "destination": "server subnet", "direction": "both_directions",
            "protocol": "ip",
        }
        with self.assertRaises(ValueError):
            validate_structured_intent(intent)

    def test_evaluation_comparison_accepts_bidirectional_direction(self):
        parsed = _build_department_intent(40, 30, direction="both_directions")
        case = {
            "expected_source_vlan": 40,
            "expected_destination_vlan": 30,
            "expected_direction": "both_directions",
        }
        self.assertTrue(_interpretation_matches(parsed, case))


class BidirectionalAclTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        config_path = Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg"
        cls.base_config = config_path.read_text(encoding="utf-8")

    def test_both_complementary_rules_are_inserted_into_same_candidate(self):
        intent = _build_department_intent(40, 30, direction="both_directions")
        candidate, policy = build_candidate_config(self.base_config, intent)

        self.assertIn(
            "ip access-list IT_IN\n"
            "   5 deny ip 10.40.40.0/24 10.30.30.0/24\n"
            "   10 permit tcp 10.40.40.0/24 10.0.100.0/24 eq 22\n"
            "   20 permit ip any any",
            candidate,
        )
        self.assertIn(
            "ip access-list SALES_IN\n   5 deny ip 10.30.30.0/24 10.40.40.0/24\n   10 permit ip any any",
            candidate,
        )
        self.assertEqual(policy["direction"], "both_directions")
        self.assertTrue(policy["is_bidirectional"])
        self.assertEqual(len(policy["directions"]), 2)
        self.assertEqual(policy["directions"][0]["acl_name"], "IT_IN")
        self.assertEqual(policy["directions"][1]["acl_name"], "SALES_IN")

    def test_one_way_still_generates_only_one_acl_entry(self):
        candidate, policy = build_candidate_config(
            self.base_config, _build_department_intent(40, 30)
        )
        self.assertIn("5 deny ip 10.40.40.0/24 10.30.30.0/24", candidate)
        self.assertNotIn("5 deny ip 10.30.30.0/24 10.40.40.0/24", candidate)
        self.assertEqual(len(policy["directions"]), 1)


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


class BidirectionalBatfishLoopTests(unittest.TestCase):
    def test_validator_queries_both_directions_in_one_candidate_snapshot(self):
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
            result = validator.validate(
                _build_department_intent(40, 30, direction="both_directions")
            )

        self.assertTrue(result["passed"])
        self.assertEqual(result["checks"], {
            "all_directions_not_permitted": True,
            "all_directions_denied": True,
            "no_collateral_change": True,
        })
        self.assertEqual(len(result["direction_results"]), 2)
        self.assertEqual(len(_FakeSession.last_instance.q.calls), 7)
        candidate_names = {
            call.get("answer", {}).get("snapshot")
            for call in _FakeSession.last_instance.q.calls
        }
        self.assertEqual(len(candidate_names), 1)
        self.assertNotIn(None, candidate_names)
        filters = [call["search"]["filters"] for call in _FakeSession.last_instance.q.calls]
        self.assertEqual(filters.count("IT_IN"), 3)
        self.assertEqual(filters.count("SALES_IN"), 3)
        self.assertIn("Block both directions", result["policy_summary"])


if __name__ == "__main__":
    unittest.main()
