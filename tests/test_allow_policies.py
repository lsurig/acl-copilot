"""Regression tests for the first allow-policy milestone."""

from pathlib import Path
import unittest

from acl_generator import build_candidate_config, build_candidate_config_many
from endpoint_utils import endpoint_for_ip, endpoint_for_segment
from inventory import BASE_SNAPSHOT_PATH
from llm import _resolve_supported_request, _validate_model_result
from policy_session import make_policy_record, policy_signature, build_session_candidate


BASE_CONFIG = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")


def policy(action, source, destination, *, direction="one_way", protocol="ip",
           source_port=None, destination_port=None):
    return {
        "action": action,
        "source_endpoint": source,
        "destination_endpoint": destination,
        "direction": direction,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
    }


class AllowIntentTests(unittest.TestCase):
    def test_regex_resolver_supports_allow_department_to_department(self):
        result = _resolve_supported_request([{
            "role": "user", "content": "Allow Finance to access Marketing"
        }])
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["action"], "allow")
        self.assertEqual(result["intent"]["source_vlan"], 10)
        self.assertEqual(result["intent"]["destination_vlan"], 20)

    def test_regex_resolver_supports_allow_department_to_servers(self):
        result = _resolve_supported_request([{
            "role": "user", "content": "Permit Sales to access the server subnet"
        }])
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["action"], "allow")
        self.assertEqual(result["intent"]["source_vlan"], 30)
        self.assertEqual(result["intent"]["destination_vlan"], 100)

    def test_negated_allow_remains_a_block_policy(self):
        result = _resolve_supported_request([{
            "role": "user", "content": "Do not allow Marketing to access Sales"
        }])
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["action"], "block")
        self.assertEqual(result["intent"]["source_vlan"], 20)
        self.assertEqual(result["intent"]["destination_vlan"], 30)

    def test_allow_request_missing_destination_can_be_clarified_with_department(self):
        from llm import resolve_clarification

        request = "Allow traffic from Finance"
        pending = _resolve_supported_request([{"role": "user", "content": request}])
        self.assertEqual(pending["status"], "clarification_required")
        self.assertIn("destination_endpoint", pending["missing_fields"])
        resolved = resolve_clarification(request, pending, "Marketing")
        self.assertEqual(resolved["status"], "ready")
        self.assertEqual(resolved["intent"]["action"], "allow")
        self.assertEqual(resolved["intent"]["source_vlan"], 10)
        self.assertEqual(resolved["intent"]["destination_vlan"], 20)

    def test_allow_request_missing_destination_can_be_clarified_with_host(self):
        from llm import resolve_clarification

        request = "Allow traffic from Finance"
        pending = _resolve_supported_request([{"role": "user", "content": request}])
        resolved = resolve_clarification(request, pending, "10.20.20.25")
        self.assertEqual(resolved["status"], "ready")
        self.assertEqual(resolved["intent"]["action"], "allow")
        self.assertEqual(resolved["intent"]["destination_type"], "host")
        self.assertEqual(resolved["intent"]["destination_address"], "10.20.20.25")

    def test_affirmative_answer_still_selects_default_server_destination(self):
        from llm import resolve_clarification

        request = "Allow traffic from Finance"
        pending = _resolve_supported_request([{"role": "user", "content": request}])
        resolved = resolve_clarification(request, pending, "Yes")
        self.assertEqual(resolved["status"], "ready")
        self.assertEqual(resolved["intent"]["action"], "allow")
        self.assertEqual(resolved["intent"]["destination_vlan"], 100)

    def test_model_schema_accepts_allow_action(self):
        result = _validate_model_result({
            "status": "ready",
            "intent": {
                "action": "allow",
                "source_endpoint": {"type": "subnet", "address": "10.10.10.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.20.20.0/24"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        })
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["action"], "allow")


class AllowAclGenerationTests(unittest.TestCase):
    def test_allow_finance_to_marketing_inserts_permit_before_existing_deny(self):
        intent = policy("allow", endpoint_for_segment(10), endpoint_for_segment(20))
        candidate, metadata = build_candidate_config(BASE_CONFIG, intent)
        acl = candidate.split("ip access-list FINANCE_IN", 1)[1].split("!", 1)[0]
        permit = "permit ip 10.10.10.0/24 10.20.20.0/24"
        deny = "deny ip 10.10.10.0/24 10.20.20.0/24"
        self.assertIn(permit, acl)
        self.assertIn(deny, acl)
        self.assertLess(acl.index(permit), acl.index(deny))
        self.assertIn("permit ip any any", acl)
        self.assertEqual(metadata["rule_changes"][0]["status"], "inserted")

    def test_allow_marketing_to_servers_is_noop_when_already_permitted(self):
        intent = policy("allow", endpoint_for_segment(20), endpoint_for_segment(100))
        candidate, metadata = build_candidate_config(BASE_CONFIG, intent)
        acl = candidate.split("ip access-list MARKETING_IN", 1)[1].split("!", 1)[0]
        self.assertEqual(candidate, BASE_CONFIG)
        self.assertIn("permit ip any any", acl)
        self.assertEqual(
            metadata["rule_changes"][0]["status"],
            "already_allowed_by_existing_permit",
        )

    def test_allow_already_covered_by_existing_permit_is_noop(self):
        intent = policy("allow", endpoint_for_segment(40), endpoint_for_segment(100))
        candidate, metadata = build_candidate_config(BASE_CONFIG, intent)
        self.assertEqual(candidate, BASE_CONFIG)
        self.assertEqual(
            metadata["rule_changes"][0]["status"],
            "already_allowed_by_existing_permit",
        )

    def test_allow_bidirectional_generates_both_ingress_permits(self):
        intent = policy(
            "allow", endpoint_for_segment(10), endpoint_for_segment(20),
            direction="both_directions",
        )
        candidate, metadata = build_candidate_config(BASE_CONFIG, intent)
        finance_acl = candidate.split("ip access-list FINANCE_IN", 1)[1].split("!", 1)[0]
        marketing_acl = candidate.split("ip access-list MARKETING_IN", 1)[1].split("!", 1)[0]
        self.assertIn("permit ip 10.10.10.0/24 10.20.20.0/24", finance_acl)
        self.assertLess(
            finance_acl.index("permit ip 10.10.10.0/24 10.20.20.0/24"),
            finance_acl.index("deny ip 10.10.10.0/24 10.20.20.0/24"),
        )
        # Marketing already permits all traffic in the baseline ACL, so an
        # additional scoped permit would be redundant.
        self.assertIn("permit ip any any", marketing_acl)
        self.assertEqual(len(metadata["rule_changes"]), 2)
        self.assertEqual(
            metadata["rule_changes"][1]["status"],
            "already_allowed_by_existing_permit",
        )

    def test_narrower_allow_host_is_an_exception_to_broader_block_subnet(self):
        broad_block = policy("block", endpoint_for_segment(40), endpoint_for_segment(100))
        narrow_allow = policy("allow", endpoint_for_ip("10.40.40.25"), endpoint_for_segment(100))
        candidate, metadata = build_candidate_config_many(BASE_CONFIG, [broad_block, narrow_allow])
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        allow_rule = "permit ip host 10.40.40.25 10.0.100.0/24"
        block_rule = "deny ip 10.40.40.0/24 10.0.100.0/24"
        self.assertIn(allow_rule, acl)
        self.assertIn(block_rule, acl)
        self.assertLess(acl.index(allow_rule), acl.index(block_rule))
        self.assertEqual(metadata["policy_count"], 2)

    def test_narrower_block_host_is_an_exception_to_broader_allow_subnet(self):
        broad_allow = policy("allow", endpoint_for_segment(40), endpoint_for_segment(100))
        narrow_block = policy("block", endpoint_for_ip("10.40.40.25"), endpoint_for_segment(100))
        candidate, _ = build_candidate_config_many(BASE_CONFIG, [broad_allow, narrow_block])
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        # The baseline permit ip any any already implements the broad allow.
        # The narrower block must be inserted before that permit as an exception.
        block_rule = "deny ip host 10.40.40.25 10.0.100.0/24"
        broad_permit = "permit ip any any"
        self.assertIn(block_rule, acl)
        self.assertIn(broad_permit, acl)
        self.assertLess(acl.index(block_rule), acl.index(broad_permit))

    def test_non_nested_overlapping_opposite_action_scopes_are_rejected(self):
        broad = policy(
            "block", endpoint_for_segment(40), endpoint_for_segment(100),
            protocol="tcp", source_port={"operator": "range", "start": 1000, "end": 2000},
        )
        crossing = policy(
            "allow", endpoint_for_segment(40), endpoint_for_segment(100),
            protocol="tcp", destination_port={"operator": "range", "start": 1500, "end": 2500},
        )
        with self.assertRaisesRegex(ValueError, "overlap without a clear specificity hierarchy"):
            build_candidate_config_many(BASE_CONFIG, [broad, crossing])

    def test_policy_identity_includes_action(self):
        blocked = policy("block", endpoint_for_segment(40), endpoint_for_segment(30))
        allowed = policy("allow", endpoint_for_segment(40), endpoint_for_segment(30))
        self.assertNotEqual(policy_signature(blocked), policy_signature(allowed))

    def test_session_policy_label_shows_action(self):
        record = make_policy_record(
            1,
            policy("allow", endpoint_for_segment(10), endpoint_for_segment(20)),
            "Allow Finance to Marketing",
        )
        from policy_session import policy_record_label
        self.assertIn("ALLOW:", policy_record_label(record))


if __name__ == "__main__":
    unittest.main()
