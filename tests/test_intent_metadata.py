import unittest

from llm import (
    _build_ready_intent,
    _resolve_supported_request,
    _validate_model_result,
    resolve_clarification,
)
from inventory import SERVER_VLAN, VLANS
from acl_generator import build_candidate_config
from pathlib import Path


class IntentMetadataTests(unittest.TestCase):
    def test_all_departments_include_authoritative_names_and_subnets(self):
        for vlan_id, vlan in VLANS.items():
            with self.subTest(department=vlan.label):
                intent = _build_ready_intent(vlan_id)
                self.assertEqual(intent["source_department"], vlan.label)
                self.assertEqual(intent["source_vlan"], vlan_id)
                self.assertEqual(intent["source_subnet"], vlan.subnet)
                self.assertEqual(intent["destination_name"], SERVER_VLAN.label)
                self.assertEqual(intent["destination_vlan"], SERVER_VLAN.vlan_id)
                self.assertEqual(intent["destination_subnet"], SERVER_VLAN.subnet)

    def test_model_result_metadata_is_derived_not_trusted(self):
        result = _validate_model_result({
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "subnet", "address": "10.20.20.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.0.100.0/24"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        })
        intent = result["intent"]
        self.assertEqual(intent["source_department"], "Marketing")
        self.assertEqual(intent["source_subnet"], "10.20.20.0/24")
        self.assertEqual(intent["destination_name"], "Servers subnet (10.0.100.0/24)")
        self.assertEqual(intent["destination_subnet"], "10.0.100.0/24")

    def test_original_acl_generator_keys_are_preserved(self):
        intent = _build_ready_intent(10)
        self.assertEqual(intent["action"], "block")
        self.assertEqual(intent["source_vlan"], 10)
        self.assertEqual(intent["destination"], "server subnet")
        self.assertEqual(intent["protocol"], "ip")

    def test_direct_request_contains_display_metadata(self):
        result = _resolve_supported_request([
            {"role": "user", "content": "Block traffic from Marketing to the server subnet"}
        ])
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_department"], "Marketing")
        self.assertEqual(result["intent"]["source_subnet"], "10.20.20.0/24")

    def test_clarification_result_contains_display_metadata(self):
        result = resolve_clarification(
            "Block traffic to the server subnet",
            {
                "status": "clarification_required",
                "question": "Which department should be blocked from accessing the server subnet?",
                "missing_fields": ["source_vlan"],
            },
            "Finance",
        )
        self.assertEqual(result["intent"]["source_department"], "Finance")
        self.assertEqual(result["intent"]["source_subnet"], "10.10.10.0/24")

    def test_enriched_intent_remains_compatible_with_acl_generator(self):
        intent = _build_ready_intent(20)
        config_path = Path(__file__).resolve().parent.parent / "network" / "snapshot" / "configs" / "dist-sw01.cfg"
        base_config = config_path.read_text(encoding="utf-8")
        candidate_config, policy = build_candidate_config(base_config, intent)
        # The current baseline permits all traffic, so enriched intent
        # metadata must still result in the requested targeted deny.
        self.assertIn(
            "5 deny ip 10.20.20.0/24 10.0.100.0/24",
            candidate_config,
        )
        self.assertEqual(policy["source_cidr"], "10.20.20.0/24")
        self.assertEqual(policy["destination_cidr"], "10.0.100.0/24")


if __name__ == "__main__":
    unittest.main()
