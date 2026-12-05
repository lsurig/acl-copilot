"""Tests for session-scoped policy accumulation and non-destructive ACL editing."""

import importlib
import sys
import types
import unittest
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from acl_generator import build_candidate_config, build_candidate_config_many
from inventory import BASE_SNAPSHOT_PATH
from policy_session import (
    build_session_candidate,
    find_duplicate_policy,
    make_policy_record,
    policy_record_label,
    remove_policy_record,
)


BASE_CONFIG = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")


def _intent(source_vlan, destination_vlan, *, protocol="ip", destination_port=None, direction="one_way"):
    from endpoint_utils import endpoint_for_segment

    return {
        "action": "block",
        "source_endpoint": endpoint_for_segment(source_vlan),
        "destination_endpoint": endpoint_for_segment(destination_vlan),
        "direction": direction,
        "protocol": protocol,
        "source_port": None,
        "destination_port": destination_port,
    }


def _replace_acl_body(config, acl_name, body_lines):
    import re

    pattern = rf"(?ms)^(?P<header>ip access-list {re.escape(acl_name)}\s*\n)(?P<body>.*?)(?=^!\s*$|\Z)"
    match = re.search(pattern, config)
    if not match:
        raise AssertionError(f"ACL {acl_name} not found in test config")
    body = "".join(f"   {line}\n" for line in body_lines)
    return config[:match.start()] + match.group("header") + body + config[match.end():]


class NonDestructiveAclInsertionTests(unittest.TestCase):
    def test_existing_catch_all_permit_is_preserved(self):
        candidate, _ = build_candidate_config(BASE_CONFIG, _intent(40, 30))
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        self.assertIn("5 deny ip 10.40.40.0/24 10.30.30.0/24", acl)
        self.assertIn("20 permit ip any any", acl)

    def test_existing_specific_permit_is_preserved_but_deny_is_inserted_before_it(self):
        config = _replace_acl_body(
            BASE_CONFIG,
            "IT_IN",
            [
                "5 permit tcp 10.40.40.0/24 10.30.30.0/24 eq 22",
                "10 permit ip any any",
            ],
        )
        candidate, policy = build_candidate_config(
            config,
            _intent(40, 30, protocol="tcp", destination_port={"operator": "eq", "start": 22, "end": 22}),
        )
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        self.assertLess(
            acl.index("deny tcp 10.40.40.0/24 10.30.30.0/24 eq 22"),
            acl.index("permit tcp 10.40.40.0/24 10.30.30.0/24 eq 22"),
        )
        self.assertIn("permit ip any any", acl)
        self.assertTrue(policy["rule_changes"][0]["inserted_before"].startswith("permit tcp"))

    def test_second_policy_in_same_acl_is_stacked_not_overwritten(self):
        candidate, metadata = build_candidate_config_many(
            BASE_CONFIG, [_intent(40, 30), _intent(40, 100)]
        )
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        self.assertIn("deny ip 10.40.40.0/24 10.30.30.0/24", acl)
        self.assertIn("deny ip 10.40.40.0/24 10.0.100.0/24", acl)
        self.assertIn("permit ip any any", acl)
        self.assertEqual([x["sequence"] for x in metadata["rule_changes"]], [5, 7])

    def test_identical_rule_is_detected_and_not_inserted_twice(self):
        candidate, metadata = build_candidate_config_many(
            BASE_CONFIG, [_intent(40, 30), _intent(40, 30)]
        )
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        self.assertEqual(acl.count("deny ip 10.40.40.0/24 10.30.30.0/24"), 1)
        self.assertEqual(metadata["rule_changes"][1]["status"], "duplicate")

    def test_acl_is_resequenced_when_no_free_sequence_number_exists(self):
        config = _replace_acl_body(
            BASE_CONFIG,
            "IT_IN",
            [
                "5 deny ip 10.40.40.0/24 10.20.20.0/24",
                "6 permit ip any any",
            ],
        )
        candidate, metadata = build_candidate_config(config, _intent(40, 30))
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        self.assertIn("10 deny ip 10.40.40.0/24 10.20.20.0/24", acl)
        self.assertIn("20 deny ip 10.40.40.0/24 10.30.30.0/24", acl)
        self.assertIn("30 permit ip any any", acl)
        self.assertTrue(metadata["rule_changes"][0]["resequenced"])

    def test_acl_with_explicit_catch_all_deny_is_reported_as_already_enforced(self):
        config = _replace_acl_body(BASE_CONFIG, "IT_IN", ["10 deny ip any any"])
        candidate, policy = build_candidate_config(config, _intent(40, 30))
        self.assertEqual(candidate, config)
        self.assertEqual(policy["rule_changes"][0]["status"], "already_enforced_by_explicit_deny")

    def test_existing_broader_deny_covers_narrower_requested_selector(self):
        # The baseline Finance deny is broader than a TCP/443 request to Marketing.
        intent = _intent(
            10,
            20,
            protocol="tcp",
            destination_port={"operator": "eq", "start": 443, "end": 443},
        )
        candidate, policy = build_candidate_config(BASE_CONFIG, intent)
        self.assertEqual(candidate, BASE_CONFIG)
        change = policy["rule_changes"][0]
        self.assertEqual(change["status"], "already_enforced_by_existing_deny")
        self.assertIn("deny ip 10.10.10.0/24 10.20.20.0/24", change["covered_by"])

    def test_marketing_catch_all_explicit_deny_is_detected(self):
        config = _replace_acl_body(BASE_CONFIG, "MARKETING_IN", ["10 deny ip any any"])
        candidate, policy = build_candidate_config(config, _intent(20, 100))
        self.assertEqual(candidate, config)
        change = policy["rule_changes"][0]
        self.assertEqual(change["status"], "already_enforced_by_explicit_deny")
        self.assertEqual(change["acl_name"], "MARKETING_IN")

    def test_realistic_baseline_policies_are_present(self):
        finance_acl = BASE_CONFIG.split("ip access-list FINANCE_IN", 1)[1].split("!", 1)[0]
        it_acl = BASE_CONFIG.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        marketing_acl = BASE_CONFIG.split("ip access-list MARKETING_IN", 1)[1].split("!", 1)[0]
        self.assertIn("deny ip 10.10.10.0/24 10.20.20.0/24", finance_acl)
        self.assertIn("permit ip any any", finance_acl)
        self.assertIn("permit tcp 10.40.40.0/24 10.0.100.0/24 eq 22", it_acl)
        self.assertIn("permit ip any any", it_acl)
        self.assertIn("10 permit ip any any", marketing_acl)
        self.assertNotIn("deny", marketing_acl)

    def test_baseline_string_is_not_mutated_by_build(self):
        original = BASE_CONFIG[:]
        build_candidate_config_many(BASE_CONFIG, [_intent(40, 30), _intent(40, 100)])
        self.assertEqual(BASE_CONFIG, original)


class SessionPolicyCollectionTests(unittest.TestCase):
    def test_session_candidate_is_rebuilt_from_baseline_plus_all_records(self):
        first = make_policy_record(1, _intent(40, 30), "Block IT to Sales")
        second = make_policy_record(2, _intent(40, 100), "Block IT to Servers")
        candidate, metadata = build_session_candidate(BASE_CONFIG, [first, second])
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        self.assertIn("deny ip 10.40.40.0/24 10.30.30.0/24", acl)
        self.assertIn("deny ip 10.40.40.0/24 10.0.100.0/24", acl)
        self.assertEqual(metadata["policy_count"], 2)

    def test_duplicate_semantic_policy_is_found(self):
        first = make_policy_record(1, _intent(40, 30), "Block IT to Sales")
        duplicate = find_duplicate_policy([first], _intent(40, 30))
        self.assertEqual(duplicate["policy_id"], 1)

    def test_reverse_one_way_policy_is_not_duplicate(self):
        first = make_policy_record(1, _intent(40, 30), "Block IT to Sales")
        self.assertIsNone(find_duplicate_policy([first], _intent(30, 40)))

    def test_bidirectional_policy_signature_is_order_independent(self):
        first = make_policy_record(1, _intent(40, 30, direction="both_directions"), "Block IT and Sales both ways")
        duplicate_reversed = _intent(30, 40, direction="both_directions")
        self.assertEqual(find_duplicate_policy([first], duplicate_reversed)["policy_id"], 1)

    def test_policy_label_includes_endpoints_and_selector(self):
        record = make_policy_record(
            4,
            _intent(40, 30, protocol="tcp", destination_port={"operator": "eq", "start": 443, "end": 443}),
            "Block IT HTTPS TCP port 443 to Sales",
        )
        label = policy_record_label(record)
        self.assertIn("IT subnet", label)
        self.assertIn("Sales subnet", label)
        self.assertIn("TCP", label)
        self.assertIn("dst:443", label)

    def test_remove_returns_new_collection(self):
        records = [
            make_policy_record(1, _intent(40, 30), "one"),
            make_policy_record(2, _intent(40, 100), "two"),
        ]
        remaining = remove_policy_record(records, 1)
        self.assertEqual([item["policy_id"] for item in remaining], [2])
        self.assertEqual(len(records), 2)

    def test_rebuilding_after_removal_drops_only_the_removed_rule(self):
        records = [
            make_policy_record(1, _intent(40, 30), "one"),
            make_policy_record(2, _intent(40, 100), "two"),
        ]
        remaining = remove_policy_record(records, 1)
        candidate, _ = build_session_candidate(BASE_CONFIG, remaining)
        acl = candidate.split("ip access-list IT_IN", 1)[1].split("!", 1)[0]
        self.assertNotIn("deny ip 10.40.40.0/24 10.30.30.0/24", acl)
        self.assertIn("deny ip 10.40.40.0/24 10.0.100.0/24", acl)


@dataclass
class _Flow:
    srcIp: str
    dstIp: str
    ipProtocol: str
    srcPort: int | None = None
    dstPort: int | None = None


class _FakeHeaderConstraints:
    def __init__(self, **kwargs):
        self.values = kwargs


class _BatchFakeQuery:
    frames_by_filter = {}
    permitted_frame = pd.DataFrame()
    denied_frame = pd.DataFrame({"Flow": ["representative denied flow"]})

    def __init__(self):
        self.calls = []
        self.current = None

    def searchFilters(self, **kwargs):
        self.current = kwargs
        self.calls.append({"query": kwargs})
        return self

    def answer(self, **kwargs):
        self.calls[-1]["answer"] = kwargs
        return self

    def frame(self):
        query = self.current
        if query.get("action") == "permit":
            return self.permitted_frame.copy()
        if query.get("action") == "deny":
            return self.denied_frame.copy()
        return self.frames_by_filter.get(query.get("filters"), pd.DataFrame()).copy()


class _BatchFakeSession:
    last_instance = None

    def __init__(self, host="localhost"):
        self.host = host
        self.q = _BatchFakeQuery()
        self.snapshots = []
        self.deleted_snapshots = []
        _BatchFakeSession.last_instance = self

    def set_network(self, network):
        self.network = network

    def init_snapshot(self, path, name, overwrite=False):
        self.snapshots.append({"path": path, "name": name, "overwrite": overwrite})

    def delete_snapshot(self, name):
        self.deleted_snapshots.append(name)


class CumulativeBatfishValidationTests(unittest.TestCase):
    @contextmanager
    def _patched_validator(self):
        pybatfish = types.ModuleType("pybatfish")
        pybatfish.__path__ = []
        client = types.ModuleType("pybatfish.client")
        client.__path__ = []
        session_module = types.ModuleType("pybatfish.client.session")
        session_module.Session = _BatchFakeSession
        datamodel_module = types.ModuleType("pybatfish.datamodel")
        datamodel_module.HeaderConstraints = _FakeHeaderConstraints
        with patch.dict(sys.modules, {
            "pybatfish": pybatfish,
            "pybatfish.client": client,
            "pybatfish.client.session": session_module,
            "pybatfish.datamodel": datamodel_module,
        }):
            sys.modules.pop("batfish_validator", None)
            module = importlib.import_module("batfish_validator")
            yield module.BatfishValidator(host="mock")

    def setUp(self):
        _BatchFakeQuery.frames_by_filter = {
            acl: pd.DataFrame() for acl in ("FINANCE_IN", "MARKETING_IN", "SALES_IN", "IT_IN", "SERVER_IN")
        }
        _BatchFakeQuery.permitted_frame = pd.DataFrame()
        _BatchFakeQuery.denied_frame = pd.DataFrame({"Flow": ["representative denied flow"]})

    def test_two_policies_sharing_acl_validate_in_one_candidate_snapshot(self):
        it_sales = _intent(40, 30)
        it_servers = _intent(40, 100)
        expected_flow_sales = _Flow("10.40.40.10", "10.30.30.10", "IP")
        expected_flow_servers = _Flow("10.40.40.11", "10.0.100.10", "IP")
        # The complement query for IT -> Sales also returns IT -> Servers; the
        # batch validator must recognise it as another expected session policy.
        _BatchFakeQuery.frames_by_filter["IT_IN"] = pd.DataFrame({"Flow": [expected_flow_servers]})

        with self._patched_validator() as validator:
            result = validator.validate_policies(
                [it_sales, it_servers],
                expected_specs=[it_sales, it_servers],
            )

        self.assertTrue(result["passed"])
        self.assertEqual(result["policy_count"], 2)
        self.assertEqual(len(result["direction_results"]), 2)
        candidate_names = {
            call["answer"]["snapshot"]
            for call in _BatchFakeSession.last_instance.q.calls
            if "answer" in call and call["answer"].get("snapshot", "").startswith("candidate_session_")
        }
        self.assertEqual(len(candidate_names), 1)
        self.assertEqual(_BatchFakeSession.last_instance.deleted_snapshots, list(candidate_names))
        self.assertIn("deny ip 10.40.40.0/24 10.30.30.0/24", result["candidate_config"])
        self.assertIn("deny ip 10.40.40.0/24 10.0.100.0/24", result["candidate_config"])

    def test_unexpected_changed_flow_is_collateral_in_batch(self):
        it_sales = _intent(40, 30)
        it_servers = _intent(40, 100)
        _BatchFakeQuery.frames_by_filter["IT_IN"] = pd.DataFrame({
            "Flow": [
                _Flow("10.40.40.11", "10.0.100.10", "IP"),
                _Flow("10.40.40.12", "10.10.10.10", "IP"),
            ]
        })
        with self._patched_validator() as validator:
            result = validator.validate_policies(
                [it_sales, it_servers], expected_specs=[it_sales, it_servers]
            )
        self.assertFalse(result["checks"]["no_collateral_change"])
        self.assertFalse(result["passed"])
        self.assertEqual(len(result["collateral_examples"]), 1)

    def test_unparseable_collateral_flow_fails_closed(self):
        it_sales = _intent(40, 30)
        it_servers = _intent(40, 100)
        _BatchFakeQuery.frames_by_filter["IT_IN"] = pd.DataFrame({"Flow": ["not a parseable flow"]})
        with self._patched_validator() as validator:
            result = validator.validate_policies(
                [it_sales, it_servers], expected_specs=[it_sales, it_servers]
            )
        self.assertFalse(result["checks"]["no_collateral_change"])


    def test_unexpected_rule_in_another_ingress_acl_is_collateral(self):
        it_sales = _intent(40, 30)
        it_servers = _intent(40, 100)
        _BatchFakeQuery.frames_by_filter["SALES_IN"] = pd.DataFrame({
            "Flow": [_Flow("10.30.30.10", "10.40.40.10", "IP")]
        })
        with self._patched_validator() as validator:
            result = validator.validate_policies(
                [it_sales, it_servers], expected_specs=[it_sales, it_servers]
            )
        self.assertFalse(result["checks"]["no_collateral_change"])
        self.assertEqual(len(result["collateral_examples"]), 1)


if __name__ == "__main__":
    unittest.main()
