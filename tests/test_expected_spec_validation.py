"""Tests that Batfish validates candidates against independent expected traffic specs."""

import importlib
import sys
import types
import unittest
from contextlib import contextmanager
from unittest.mock import patch

import pandas as pd


class _FakeHeaderConstraints:
    def __init__(self, **kwargs):
        self.values = kwargs


class _FakeQuery:
    permitted_frame = pd.DataFrame()
    denied_frame = pd.DataFrame({"Flow": ["expected traffic denied"]})
    collateral_frame = pd.DataFrame()
    unscoped_frame = pd.DataFrame()
    action_frames = {}
    reachability_frame = pd.DataFrame({"Flow": ["target reachability changed"]})
    reachability_collateral_frame = pd.DataFrame()

    def __init__(self):
        self.calls = []
        self.current = None

    def searchFilters(self, **kwargs):
        self.current = {"kind": "searchFilters", **kwargs}
        self.calls.append({"query": self.current})
        return self

    def differentialReachability(self, **kwargs):
        self.current = {"kind": "differentialReachability", **kwargs}
        self.calls.append({"query": self.current})
        return self

    def answer(self, **kwargs):
        self.calls[-1]["answer"] = kwargs
        return self

    def frame(self):
        query = self.current
        if query["kind"] == "differentialReachability":
            return (
                self.reachability_collateral_frame
                if query.get("invertSearch")
                else self.reachability_frame
            ).copy()
        if query.get("invertSearch"):
            return self.collateral_frame.copy()
        key = (query.get("filters"), query.get("action"))
        if key in self.action_frames:
            return self.action_frames[key].copy()
        if query.get("action") == "permit":
            return self.permitted_frame.copy()
        if query.get("action") == "deny":
            return self.denied_frame.copy()
        return self.unscoped_frame.copy()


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


def _intent(source, destination, *, protocol="tcp", source_port=None, destination_port=None, direction="one_way"):
    return {
        "action": "block",
        "source_endpoint": source,
        "destination_endpoint": destination,
        "direction": direction,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
    }


class ExpectedSpecBatfishValidationTests(unittest.TestCase):
    def setUp(self):
        _FakeQuery.permitted_frame = pd.DataFrame()
        _FakeQuery.denied_frame = pd.DataFrame({"Flow": ["expected traffic denied"]})
        _FakeQuery.collateral_frame = pd.DataFrame()
        _FakeQuery.unscoped_frame = pd.DataFrame()
        _FakeQuery.action_frames = {}
        _FakeQuery.reachability_frame = pd.DataFrame({"Flow": ["target reachability changed"]})
        _FakeQuery.reachability_collateral_frame = pd.DataFrame()

    @contextmanager
    def _patched_validator(self):
        pybatfish = types.ModuleType("pybatfish")
        pybatfish.__path__ = []
        client = types.ModuleType("pybatfish.client")
        client.__path__ = []
        session_module = types.ModuleType("pybatfish.client.session")
        session_module.Session = _FakeSession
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

    @staticmethod
    def _it_sales_endpoints():
        return (
            {"type": "subnet", "address": "10.40.40.0/24"},
            {"type": "subnet", "address": "10.30.30.0/24"},
        )

    def test_exact_candidate_passes_against_independent_expected_spec(self):
        source, destination = self._it_sales_endpoints()
        candidate = _intent(
            source, destination, protocol="tcp",
            destination_port={"operator": "eq", "start": 443, "end": 443},
        )
        expected = {
            "status": "ready",
            "source": source,
            "destination": destination,
            "direction": "one_way",
            "protocol": "tcp",
            "source_port": None,
            "destination_port": {"operator": "eq", "start": 443, "end": 443},
        }

        with self._patched_validator() as validator:
            result = validator.validate(candidate, expected_spec=expected)
        self.assertTrue(result["passed"])
        self.assertEqual(result["expected_policy"]["directions"][0]["acl_name"], "IT_IN")
        header_calls = [
            call["query"]["headers"].values
            for call in _FakeSession.last_instance.q.calls
            if call["query"]["kind"] == "searchFilters" and call["query"].get("action") in {"permit", "deny"}
        ]
        self.assertEqual(header_calls[0]["srcIps"], "10.40.40.0/24")
        self.assertEqual(header_calls[0]["dstIps"], "10.30.30.0/24")
        self.assertEqual(header_calls[0]["ipProtocols"], ["TCP"])
        self.assertEqual(header_calls[0]["dstPorts"], "443")
        self.assertNotIn("srcPorts", header_calls[0])

    def test_all_tcp_candidate_fails_collateral_when_expected_is_only_tcp_443(self):
        source, destination = self._it_sales_endpoints()
        # Candidate is too broad: it blocks every TCP port, omitting destination eq 443.
        candidate = _intent(source, destination, protocol="tcp")
        expected = {
            "source": source,
            "destination": destination,
            "direction": "one_way",
            "protocol": "tcp",
            "source_port": None,
            "destination_port": {"operator": "eq", "start": 443, "end": 443},
        }
        _FakeQuery.collateral_frame = pd.DataFrame({"Flow": ["TCP/80 changed unexpectedly"]})

        with self._patched_validator() as validator:
            result = validator.validate(candidate, expected_spec=expected)
        self.assertFalse(result["passed"])
        self.assertTrue(result["checks"]["target_traffic_not_permitted"])
        self.assertTrue(result["checks"]["target_traffic_denied"])
        self.assertFalse(result["checks"]["no_collateral_change"])
        collateral_query = [
            call["query"] for call in _FakeSession.last_instance.q.calls
            if call["query"]["kind"] == "searchFilters" and call["query"].get("invertSearch")
        ][0]
        self.assertEqual(collateral_query["headers"].values["dstPorts"], "443")
        self.assertEqual(collateral_query["filters"], "IT_IN")

    def test_wrong_direction_candidate_is_checked_against_expected_source_acl(self):
        it, sales = self._it_sales_endpoints()
        candidate = _intent(sales, it, protocol="ip")  # Candidate points Sales -> IT.
        expected = {
            "source": it,
            "destination": sales,
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        _FakeQuery.permitted_frame = pd.DataFrame({"Flow": ["expected IT->Sales still permitted"]})
        _FakeQuery.denied_frame = pd.DataFrame()

        with self._patched_validator() as validator:
            result = validator.validate(candidate, expected_spec=expected)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["target_traffic_not_permitted"])
        self.assertFalse(result["checks"]["target_traffic_denied"])
        expected_filter_queries = [
            call["query"] for call in _FakeSession.last_instance.q.calls
            if call["query"]["kind"] == "searchFilters" and "headers" in call["query"]
        ]
        self.assertTrue(all(call["filters"] == "IT_IN" for call in expected_filter_queries))

    def test_extra_reverse_acl_rule_is_collateral_for_one_way_expected_spec(self):
        it, sales = self._it_sales_endpoints()
        # Candidate adds both directions, but ground truth requires IT -> Sales only.
        candidate = _intent(it, sales, direction="both_directions")
        expected = {
            "source": it,
            "destination": sales,
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        _FakeQuery.unscoped_frame = pd.DataFrame({"Flow": ["extra Sales -> IT rule changed SALES_IN"]})

        with self._patched_validator() as validator:
            result = validator.validate(candidate, expected_spec=expected)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["no_collateral_change"])
        unrelated_query = [
            call["query"] for call in _FakeSession.last_instance.q.calls
            if call["query"]["kind"] == "searchFilters" and "headers" not in call["query"]
        ][0]
        self.assertIn("SALES_IN", unrelated_query["filters"])

    def test_allow_candidate_passes_against_independent_expected_spec(self):
        source = {"type": "subnet", "address": "10.10.10.0/24"}
        destination = {"type": "subnet", "address": "10.20.20.0/24"}
        candidate = _intent(source, destination, protocol="ip")
        candidate["action"] = "allow"
        expected = {
            "action": "allow",
            "source": source,
            "destination": destination,
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        _FakeQuery.permitted_frame = pd.DataFrame({"Flow": ["expected traffic permitted"]})
        _FakeQuery.denied_frame = pd.DataFrame()

        with self._patched_validator() as validator:
            result = validator.validate(candidate, expected_spec=expected)

        self.assertTrue(result["passed"])
        self.assertTrue(result["checks"]["target_traffic_permitted"])
        self.assertTrue(result["checks"]["target_traffic_not_denied"])
        self.assertEqual(result["expected_policy"]["action"], "allow")

    def test_allow_expected_spec_fails_when_candidate_denies_target(self):
        source = {"type": "subnet", "address": "10.10.10.0/24"}
        destination = {"type": "subnet", "address": "10.20.20.0/24"}
        candidate = _intent(source, destination, protocol="ip")
        candidate["action"] = "block"
        expected = {
            "action": "allow",
            "source": source,
            "destination": destination,
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        _FakeQuery.permitted_frame = pd.DataFrame()
        _FakeQuery.denied_frame = pd.DataFrame({"Flow": ["expected traffic denied"]})

        with self._patched_validator() as validator:
            result = validator.validate(candidate, expected_spec=expected)

        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["target_traffic_permitted"])
        self.assertFalse(result["checks"]["target_traffic_not_denied"])

    def test_cumulative_candidate_can_validate_mixed_allow_and_block_policies(self):
        from endpoint_utils import endpoint_for_segment

        block_intent = {
            "action": "block",
            "source_endpoint": endpoint_for_segment(40),
            "destination_endpoint": endpoint_for_segment(30),
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        allow_intent = {
            "action": "allow",
            "source_endpoint": endpoint_for_segment(10),
            "destination_endpoint": endpoint_for_segment(20),
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        _FakeQuery.action_frames = {
            ("IT_IN", "permit"): pd.DataFrame(),
            ("IT_IN", "deny"): pd.DataFrame({"Flow": ["IT to Sales denied"]}),
            ("FINANCE_IN", "permit"): pd.DataFrame({"Flow": ["Finance to Marketing permitted"]}),
            ("FINANCE_IN", "deny"): pd.DataFrame(),
        }

        with self._patched_validator() as validator:
            result = validator.validate_policies(
                [block_intent, allow_intent],
                expected_specs=[block_intent, allow_intent],
            )

        self.assertTrue(result["passed"])
        self.assertTrue(result["checks"]["all_block_policies_denied"])
        self.assertTrue(result["checks"]["all_allow_policies_permitted"])
        self.assertEqual(len(result["direction_results"]), 2)
        candidate_names = {
            call["answer"]["snapshot"]
            for call in _FakeSession.last_instance.q.calls
            if "answer" in call and "snapshot" in call["answer"]
        }
        self.assertEqual(len(candidate_names), 1)

    def test_bidirectional_expected_spec_checks_both_legs_same_candidate(self):
        it, sales = self._it_sales_endpoints()
        candidate = _intent(it, sales, direction="both_directions")
        expected = {
            "source": it,
            "destination": sales,
            "direction": "both_directions",
            "protocol": "ip",
            "source_port": None,
            "destination_port": None,
        }
        with self._patched_validator() as validator:
            result = validator.validate(candidate, expected_spec=expected)
        self.assertTrue(result["passed"])
        queries = [
            call for call in _FakeSession.last_instance.q.calls
            if call["query"]["kind"] == "searchFilters"
        ]
        self.assertEqual(len(queries), 7)
        candidate_names = {call["answer"]["snapshot"] for call in queries}
        self.assertEqual(len(candidate_names), 1)
        acl_specific = {call["query"]["filters"] for call in queries if "headers" in call["query"]}
        self.assertEqual(acl_specific, {"IT_IN", "SALES_IN"})
        unscoped = [call for call in queries if "headers" not in call["query"]]
        self.assertEqual(len(unscoped), 1)
        self.assertEqual(
            {call["query"]["nodes"] for call in unscoped},
            {"dist-sw01"},
        )
        self.assertEqual(
            {call["query"]["filters"] for call in unscoped},
            {"FINANCE_IN,MARKETING_IN,SERVER_IN"},
        )

    def test_differential_reachability_is_skipped_by_default(self):
        source, destination = self._it_sales_endpoints()
        candidate = _intent(source, destination)
        with self._patched_validator() as validator:
            result = validator.validate(candidate)
        self.assertTrue(result["passed"])
        self.assertEqual(result["reachability"]["status"], "skipped")
        self.assertFalse(any(
            call["query"]["kind"] == "differentialReachability"
            for call in _FakeSession.last_instance.q.calls
        ))

    def test_optional_differential_reachability_runs_target_and_complement_queries(self):
        source, destination = self._it_sales_endpoints()
        candidate = _intent(source, destination)
        with self._patched_validator() as validator:
            result = validator.validate(candidate, check_reachability=True)
        self.assertTrue(result["passed"])
        self.assertTrue(result["reachability"]["enabled"])
        self.assertEqual(result["reachability"]["status"], "completed")
        self.assertTrue(result["checks"]["end_to_end_target_reachability_changed"])
        self.assertTrue(result["checks"]["end_to_end_no_collateral_reachability_change"])
        reachability_calls = [
            call for call in _FakeSession.last_instance.q.calls
            if call["query"]["kind"] == "differentialReachability"
        ]
        self.assertEqual(len(reachability_calls), 2)
        self.assertEqual(
            {call["answer"]["reference_snapshot"] for call in reachability_calls},
            {"baseline"},
        )

    def test_expected_spec_rejects_non_ready_status(self):
        source, destination = self._it_sales_endpoints()
        candidate = _intent(source, destination)
        with self._patched_validator() as validator:
            with self.assertRaises(ValueError):
                validator.validate(
                    candidate,
                    expected_spec={"status": "clarification_required"},
                )

    def test_endpoint_style_expected_spec_requires_explicit_selector_fields(self):
        source, destination = self._it_sales_endpoints()
        candidate = _intent(source, destination)
        incomplete = {
            "source": source,
            "destination": destination,
            "direction": "one_way",
            "protocol": "ip",
            "source_port": None,
            # destination_port deliberately omitted
        }
        with self._patched_validator() as validator:
            with self.assertRaisesRegex(ValueError, "destination_port"):
                validator.validate(candidate, expected_spec=incomplete)

    def test_all_ready_benchmark_specs_normalize_independently(self):
        import json
        from pathlib import Path
        from batfish_validator import BatfishValidator

        cases = json.loads((Path(__file__).resolve().parent.parent / "data" / "test_intents.json").read_text(encoding="utf-8"))
        ready_cases = [case for case in cases if case["expected"]["status"] == "ready"]
        self.assertEqual(len(ready_cases), 12)
        for case in ready_cases:
            with self.subTest(case_id=case["id"]):
                policy = BatfishValidator._policy_from_spec(case["expected"])
                self.assertEqual(len(policy["directions"]), 2 if case["expected"]["direction"] == "both_directions" else 1)
                self.assertEqual(policy["protocol"], case["expected"]["protocol"])
                self.assertEqual(policy["source_port"], case["expected"]["source_port"])
                self.assertEqual(policy["destination_port"], case["expected"]["destination_port"])


if __name__ == "__main__":
    unittest.main()
