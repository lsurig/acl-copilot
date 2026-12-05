import json
import re
import unittest
from pathlib import Path

from acl_generator import build_candidate_config, validate_structured_intent
from inventory import BASE_SNAPSHOT_PATH, VLANS
from traffic_selector import port_match_to_acl
from llm import (
    _build_department_intent,
    _resolve_supported_request,
    _validate_model_result,
    resolve_clarification,
)
from evaluation import _interpretation_matches


class DepartmentPolicyInterpretationTests(unittest.TestCase):
    def interpret(self, text: str) -> dict:
        return _resolve_supported_request([{"role": "user", "content": text}])

    def test_explicit_it_to_sales_is_one_way(self):
        result = self.interpret("Block traffic from IT to Sales")
        self.assertEqual(result["status"], "ready")
        intent = result["intent"]
        self.assertEqual(intent["source_department"], "IT")
        self.assertEqual(intent["source_vlan"], 40)
        self.assertEqual(intent["source_subnet"], "10.40.40.0/24")
        self.assertEqual(intent["destination_department"], "Sales")
        self.assertEqual(intent["destination_vlan"], 30)
        self.assertEqual(intent["destination_subnet"], "10.30.30.0/24")
        self.assertEqual(intent["direction"], "one_way")

    def test_reverse_direction_is_not_inferred(self):
        result = self.interpret("Deny Sales access to IT")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 30)
        self.assertEqual(result["intent"]["destination_vlan"], 40)

    def test_vlan_ids_resolve_to_departments(self):
        result = self.interpret("Block traffic from VLAN 40 to VLAN 30")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_between_two_departments_asks_for_direction(self):
        result = self.interpret("Block traffic between IT and Sales")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["direction"])
        self.assertIn("IT to Sales", result["question"])
        self.assertIn("Sales to IT", result["question"])

    def test_direction_clarification_resolves_it_to_sales(self):
        previous = self.interpret("Block traffic between IT and Sales")
        result = resolve_clarification("Block traffic between IT and Sales", previous, "IT to Sales")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_direction_clarification_can_choose_reverse(self):
        previous = self.interpret("Block traffic between IT and Sales")
        result = resolve_clarification("Block traffic between IT and Sales", previous, "Sales to IT")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["source_vlan"], 30)
        self.assertEqual(result["intent"]["destination_vlan"], 40)

    def test_explicit_both_directions_are_supported(self):
        result = self.interpret("Block traffic between IT and Sales in both directions")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["direction"], "both_directions")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_two_reciprocal_one_way_clauses_resolve_as_bidirectional(self):
        result = self.interpret("Block traffic from IT to Sales and Sales to IT")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["direction"], "both_directions")

    def test_clarification_can_select_both_directions(self):
        previous = self.interpret("Block traffic between IT and Sales")
        result = resolve_clarification("Block traffic between IT and Sales", previous, "both directions")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["direction"], "both_directions")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_more_than_two_departments_are_rejected(self):
        result = self.interpret("Block traffic between Finance, Marketing and IT")
        self.assertEqual(result["status"], "unsupported")

    def test_allow_policy_is_supported(self):
        result = self.interpret("Allow IT to access Sales")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["action"], "allow")
        self.assertEqual(result["intent"]["source_vlan"], 40)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_model_department_intent_is_normalized_from_inventory(self):
        result = _validate_model_result({
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        })
        intent = result["intent"]
        self.assertEqual(intent["source_department"], "IT")
        self.assertEqual(intent["source_subnet"], "10.40.40.0/24")
        self.assertEqual(intent["destination_department"], "Sales")
        self.assertEqual(intent["destination_subnet"], "10.30.30.0/24")


class DepartmentPolicyAclTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        config_path = Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg"
        cls.base_config = config_path.read_text(encoding="utf-8")

    def test_it_to_sales_deny_is_inserted_in_it_ingress_acl(self):
        intent = _build_department_intent(40, 30)
        candidate, policy = build_candidate_config(self.base_config, intent)

        it_acl = re.search(r"(?ms)^ip access-list IT_IN\n.*?(?=^!\s*$|\Z)", candidate).group(0)
        sales_acl = re.search(r"(?ms)^ip access-list SALES_IN\n.*?(?=^!\s*$|\Z)", candidate).group(0)

        self.assertIn("5 deny ip 10.40.40.0/24 10.30.30.0/24", it_acl)
        self.assertNotIn("10.40.40.0/24 10.30.30.0/24", sales_acl)
        self.assertEqual(policy["acl_name"], "IT_IN")
        self.assertEqual(policy["source_cidr"], "10.40.40.0/24")
        self.assertEqual(policy["destination_cidr"], "10.30.30.0/24")
        self.assertEqual(policy["destination_label"], "Sales")

    def test_department_acl_rule_precedes_baseline_permit(self):
        candidate, _ = build_candidate_config(self.base_config, _build_department_intent(40, 30))
        acl = re.search(r"(?ms)^ip access-list IT_IN\n.*?(?=^!\s*$|\Z)", candidate).group(0)
        self.assertLess(acl.index("5 deny"), acl.index("10 permit"))

    def test_existing_server_subnet_policy_remains_compatible(self):
        intent = {
            "action": "block",
            "source_vlan": 20,
            "source_department": "Marketing",
            "source_subnet": "10.20.20.0/24",
            "destination": "server subnet",
            "destination_name": "Servers",
            "destination_vlan": 100,
            "destination_subnet": "10.0.100.0/24",
            "protocol": "ip",
        }
        # Recreate the prior targeted deny explicitly. The current baseline
        # permits all traffic, so use a fixture that genuinely has this policy
        # to verify that the generator does not insert it a second time.
        config_with_existing_policy = self.base_config.replace(
            "ip access-list MARKETING_IN\n   10 permit ip any any",
            "ip access-list MARKETING_IN\n"
            "   5 deny ip 10.20.20.0/24 10.0.100.0/24\n"
            "   10 permit ip any any",
            1,
        )
        self.assertNotEqual(config_with_existing_policy, self.base_config)
        candidate, policy = build_candidate_config(config_with_existing_policy, intent)
        self.assertEqual(candidate, config_with_existing_policy)
        self.assertEqual(policy["acl_name"], "MARKETING_IN")
        self.assertEqual(
            policy["rule_changes"][0]["status"],
            "duplicate",
        )

    def test_invalid_same_vlan_policy_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_structured_intent(_build_department_intent(30, 30))

    def test_bidirectional_department_policy_is_validated(self):
        intent = _build_department_intent(40, 30, direction="both_directions")
        self.assertEqual(validate_structured_intent(intent), (40, "10.30.30.0/24", "IT_IN"))


    def test_legacy_intents_resolve_or_clarify_ambiguous_direction(self):
        cases = json.loads((Path(__file__).resolve().parent.parent / "data" / "legacy_intents.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cases), 38)
        # Legacy examples that say only "between VLAN 20 and VLAN 100" do
        # not establish a direction. The safer current behaviour is to ask,
        # rather than preserve the old assumption that VLAN 20 is always source.
        ambiguous_direction_cases = {"16", "20"}
        for case in cases:
            with self.subTest(case_id=case["id"]):
                result = _resolve_supported_request([{"role": "user", "content": case["intent"]}])
                if str(case["id"]) in ambiguous_direction_cases:
                    self.assertEqual(result["status"], "clarification_required")
                    self.assertEqual(result["missing_fields"], ["direction"])
                    continue
                self.assertEqual(result["status"], "ready")
                self.assertTrue(_interpretation_matches(result["intent"], case))
                candidate, policy = build_candidate_config(self.base_config, result["intent"])
                for leg in policy["directions"]:
                    source_operand = (
                        f"host {leg['source_address']}"
                        if leg["source_type"] == "host" else leg["source_address"]
                    )
                    destination_operand = (
                        f"host {leg['destination_address']}"
                        if leg["destination_type"] == "host" else leg["destination_address"]
                    )
                    protocol = leg.get("protocol", "ip")
                    source_port = port_match_to_acl(leg.get("source_port"))
                    destination_port = port_match_to_acl(leg.get("destination_port"))
                    source_port_text = f" {source_port}" if source_port else ""
                    destination_port_text = f" {destination_port}" if destination_port else ""
                    expected_line = (
                        f"5 deny {protocol} {source_operand}{source_port_text} "
                        f"{destination_operand}{destination_port_text}"
                    )
                    change = policy["rule_changes"][policy["directions"].index(leg)]
                    if change["status"].startswith("already_enforced_by_") or change["status"] == "duplicate":
                        self.assertNotIn(expected_line, candidate)
                        self.assertTrue(change["message"])
                    else:
                        self.assertIn(expected_line, candidate)


if __name__ == "__main__":
    unittest.main()
