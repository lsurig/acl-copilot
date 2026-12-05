import importlib
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from acl_generator import build_candidate_config
from inventory import BASE_SNAPSHOT_PATH
from llm import (
    _resolve_supported_request,
    _validate_model_result,
    resolve_clarification,
)
from traffic_selector import (
    normalize_traffic_selector,
    parse_traffic_selector,
    validate_request_selector_coverage,
    RequestSelectorValidationError,
)


class TrafficSelectorParsingTests(unittest.TestCase):
    def interpret(self, text):
        return _resolve_supported_request([{"role": "user", "content": text}])

    def test_existing_request_defaults_to_all_ip(self):
        result = self.interpret("Block traffic from IT to Sales")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["protocol"], "ip")
        self.assertIsNone(result["intent"]["source_port"])
        self.assertIsNone(result["intent"]["destination_port"])

    def test_digits_embedded_in_inventory_hostname_are_not_ports(self):
        result = self.interpret("Block traffic from Marketing to srv-app02")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["protocol"], "ip")
        self.assertIsNone(result["intent"]["source_port"])
        self.assertIsNone(result["intent"]["destination_port"])

    def test_standalone_numeric_port_still_triggers_protocol_clarification(self):
        result = parse_traffic_selector("Block traffic to Sales 443")
        self.assertEqual(result["status"], "clarification_required")
        self.assertIn("443", result["question"])

    def test_tcp_without_port_is_supported(self):
        result = self.interpret("Block TCP traffic from IT to Sales")
        self.assertEqual(result["intent"]["protocol"], "tcp")

    def test_udp_without_port_is_supported(self):
        result = self.interpret("Block UDP traffic from Sales to Finance")
        self.assertEqual(result["intent"]["protocol"], "udp")

    def test_icmp_without_port_is_supported(self):
        result = self.interpret("Block ICMP traffic from Marketing to Servers")
        self.assertEqual(result["intent"]["protocol"], "icmp")
        self.assertIsNone(result["intent"]["source_port"])
        self.assertIsNone(result["intent"]["destination_port"])

    def test_icmp_type_and_code_matching_are_rejected(self):
        requests = (
            "Block ICMP type 8 from Marketing to Servers",
            "Block ICMP code 3 from Marketing to Servers",
            "Block ICMP echo request from Marketing to Servers",
            "Block ICMP destination unreachable from Marketing to Servers",
        )
        for request in requests:
            with self.subTest(request=request):
                result = self.interpret(request)
                self.assertEqual(result["status"], "unsupported")
                self.assertIn("ICMP type/code", result["reason"])

    def test_ip_traffic_is_explicitly_all_ip_protocols(self):
        result = self.interpret("Block all IP traffic from IT to Sales")
        self.assertEqual(result["intent"]["protocol"], "ip")

    def test_destination_port_exact(self):
        result = self.interpret("Block TCP traffic from IT to Sales on destination port 443")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["destination_port"], {
            "operator": "eq", "start": 443, "end": 443
        })
        self.assertIsNone(result["intent"]["source_port"])

    def test_source_port_exact(self):
        result = self.interpret("Block TCP traffic from source port 55000 from IT to Servers")
        self.assertEqual(result["intent"]["source_port"], {
            "operator": "eq", "start": 55000, "end": 55000
        })

    def test_source_and_destination_port_ranges(self):
        result = self.interpret(
            "Block TCP traffic from host 10.40.40.25 to server subnet "
            "on source port range 10000-20000 and destination port 8000-8100"
        )
        intent = result["intent"]
        self.assertEqual(intent["source_port"], {
            "operator": "range", "start": 10000, "end": 20000
        })
        self.assertEqual(intent["destination_port"], {
            "operator": "range", "start": 8000, "end": 8100
        })

    def test_udp_destination_port_range(self):
        result = self.interpret("Block UDP traffic from Sales to Finance on destination port 5000 to 5100")
        self.assertEqual(result["intent"]["destination_port"], {
            "operator": "range", "start": 5000, "end": 5100
        })

    def test_port_without_protocol_asks_tcp_or_udp(self):
        result = self.interpret("Block traffic from IT to Sales on destination port 443")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["protocol"])
        self.assertIn("TCP or UDP", result["question"])

    def test_protocol_clarification_resolves_port_policy(self):
        request = "Block traffic from IT to Sales on destination port 443"
        pending = self.interpret(request)
        result = resolve_clarification(request, pending, "TCP")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["protocol"], "tcp")
        self.assertEqual(result["intent"]["destination_port"]["start"], 443)

    def test_generic_port_asks_source_or_destination_and_resolves(self):
        request = "Block traffic from IT to Sales on port 443"
        pending = self.interpret(request)
        self.assertEqual(pending["missing_fields"], ["protocol"])
        pending = resolve_clarification(request, pending, "TCP")
        self.assertEqual(pending["missing_fields"], ["port_role"])
        result = resolve_clarification(request, pending, "destination")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["destination_port"]["start"], 443)
        self.assertIsNone(result["intent"]["source_port"])

    def test_missing_numeric_port_value_can_be_clarified(self):
        request = "Block TCP traffic from IT to Sales on destination port"
        pending = self.interpret(request)
        self.assertEqual(pending["missing_fields"], ["port_value"])
        result = resolve_clarification(request, pending, "443")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["destination_port"]["start"], 443)

    def test_bidirectional_policy_preserves_protocol_and_destination_port(self):
        request = "Block TCP traffic between IT and Sales on destination port 443"
        pending = self.interpret(request)
        self.assertEqual(pending["missing_fields"], ["direction"])
        result = resolve_clarification(request, pending, "both directions")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["direction"], "both_directions")
        self.assertEqual(result["intent"]["protocol"], "tcp")
        self.assertEqual(result["intent"]["destination_port"]["start"], 443)

    def test_tcp_and_udp_together_are_not_silently_combined(self):
        result = self.interpret("Block TCP and UDP traffic from IT to Sales")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("one protocol at a time", result["reason"])

    def test_ports_with_icmp_are_rejected(self):
        result = self.interpret("Block ICMP traffic from IT to Sales on destination port 443")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("only with TCP or UDP", result["reason"])

    def test_ports_with_all_ip_are_rejected(self):
        result = self.interpret("Block all IP traffic from IT to Sales on destination port 443")
        self.assertEqual(result["status"], "unsupported")

    def test_invalid_port_numbers_are_rejected(self):
        for port in ("0", "65536"):
            with self.subTest(port=port):
                result = self.interpret(f"Block TCP traffic from IT to Sales on destination port {port}")
                self.assertEqual(result["status"], "unsupported")

    def test_reversed_port_range_is_rejected(self):
        result = self.interpret("Block TCP traffic from IT to Sales on destination port range 9000-8000")
        self.assertEqual(result["status"], "unsupported")


    def test_protocol_adjacent_port_shorthands_are_not_broadened(self):
        samples = (
            ("Block TCP 443 from Sales to Servers", 443, 443),
            ("Block TCP on 443 from Sales to Servers", 443, 443),
            ("Block tcp/443 from Sales to Servers", 443, 443),
            ("Block 443/tcp from Sales to Servers", 443, 443),
            ("Block TCP 8000-8100 from Sales to Servers", 8000, 8100),
        )
        for request, start, end in samples:
            with self.subTest(request=request):
                pending = self.interpret(request)
                self.assertEqual(pending["status"], "clarification_required")
                self.assertEqual(pending["missing_fields"], ["port_role"])
                answer = resolve_clarification(request, pending, "destination")
                self.assertEqual(answer["status"], "ready")
                port = answer["intent"]["destination_port"]
                self.assertEqual((port["start"], port["end"]), (start, end))
                self.assertIsNone(answer["intent"]["source_port"])

    def test_named_service_words_are_rejected_instead_of_defaulting_to_ip(self):
        for service in ("SSH", "HTTPS", "DNS", "RDP", "ping", "web"):
            with self.subTest(service=service):
                result = self.interpret(f"Block {service} traffic from IT to Servers")
                self.assertEqual(result["status"], "unsupported")
                self.assertIn("Named service", result["reason"])

    def test_unconsumed_number_near_protocol_is_not_silently_ignored(self):
        result = self.interpret("Block TCP traffic from IT to Sales 443")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["port_role"])
        self.assertIn("443", result["question"])

    def test_clarified_numeric_port_without_port_keyword_is_enforced(self):
        request = "Block TCP traffic from IT to Sales 443"
        pending = self.interpret(request)
        self.assertEqual(pending["status"], "clarification_required")
        result = resolve_clarification(request, pending, "destination")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["intent"]["destination_port"]["start"], 443)

    def test_protocol_port_shorthand_range_without_role_is_clarified(self):
        result = self.interpret("Block TCP 8000-8100 from IT to Sales")
        self.assertEqual(result["status"], "clarification_required")
        self.assertEqual(result["missing_fields"], ["port_role"])
        self.assertIn("8000-8100", result["question"])

    def test_invalid_port_value_and_range_are_returned_as_unsupported(self):
        for request in (
            "Block TCP traffic from IT to Sales on destination port 0",
            "Block TCP traffic from IT to Sales on destination port 65536",
            "Block TCP traffic from IT to Sales on destination port range 9000-8000",
        ):
            with self.subTest(request=request):
                result = self.interpret(request)
                self.assertEqual(result["status"], "unsupported")

    def test_multiple_protocols_in_structured_intent_are_rejected(self):
        with self.assertRaises(ValueError):
            normalize_traffic_selector({"protocol": "sctp"})

    def test_named_service_alias_is_not_misread_as_all_ip(self):
        result = self.interpret("Block HTTPS traffic from IT to Servers")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("numeric", result["reason"])


class TrafficSelectorAclGenerationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base_config = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")

    def resolve(self, text, answer=None):
        result = _resolve_supported_request([{"role": "user", "content": text}])
        if result["status"] == "clarification_required" and answer:
            result = resolve_clarification(text, result, answer)
        self.assertEqual(result["status"], "ready", result)
        return result["intent"]

    def test_tcp_destination_port_generates_extended_acl_entry(self):
        intent = self.resolve("Block TCP traffic from IT to Sales on destination port 443")
        candidate, policy = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny tcp 10.40.40.0/24 10.30.30.0/24 eq 443", candidate)
        self.assertEqual(policy["protocol"], "tcp")

    def test_udp_source_port_range_generates_extended_acl_entry(self):
        intent = self.resolve("Block UDP traffic from source port range 10000-20000 from Sales to Finance")
        candidate, policy = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny udp 10.30.30.0/24 range 10000 20000 10.10.10.0/24", candidate)
        self.assertEqual(policy["source_port"]["operator"], "range")

    def test_host_with_both_port_constraints_generates_correct_operand_order(self):
        intent = self.resolve(
            "Block TCP traffic from host 10.40.40.25 to server subnet "
            "on source port 55000 and destination port range 8000-8100"
        )
        candidate, _ = build_candidate_config(self.base_config, intent)
        self.assertIn(
            "5 deny tcp host 10.40.40.25 eq 55000 10.0.100.0/24 range 8000 8100",
            candidate,
        )

    def test_icmp_acl_has_no_port_operands(self):
        # Marketing_IN has a baseline catch-all explicit deny, so use Sales
        # to exercise ICMP ACL rendering on an ACL that permits by default.
        intent = self.resolve("Block ICMP traffic from Sales to Servers")
        candidate, _ = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny icmp 10.30.30.0/24 10.0.100.0/24", candidate)

    def test_tcp_without_port_still_generates_protocol_specific_rule(self):
        intent = self.resolve("Block TCP traffic from IT to Sales")
        candidate, _ = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny tcp 10.40.40.0/24 10.30.30.0/24", candidate)

    def test_bidirectional_policy_generates_selector_in_both_source_acls(self):
        intent = self.resolve(
            "Block TCP traffic between IT and Sales on destination port 443",
            answer="both directions",
        )
        candidate, policy = build_candidate_config(self.base_config, intent)
        self.assertIn("5 deny tcp 10.40.40.0/24 10.30.30.0/24 eq 443", candidate)
        self.assertIn("5 deny tcp 10.30.30.0/24 10.40.40.0/24 eq 443", candidate)
        self.assertEqual({leg["acl_name"] for leg in policy["directions"]}, {"IT_IN", "SALES_IN"})

    def test_direct_structured_invalid_protocol_port_combination_is_rejected(self):
        intent = self.resolve("Block TCP traffic from IT to Sales")
        intent["protocol"] = "icmp"
        intent["destination_port"] = {"operator": "eq", "start": 443, "end": 443}
        with self.assertRaises(ValueError):
            build_candidate_config(self.base_config, intent)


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


class TrafficSelectorBatfishTests(unittest.TestCase):
    def _patched_validator(self):
        pybatfish = types.ModuleType("pybatfish")
        pybatfish.__path__ = []
        client = types.ModuleType("pybatfish.client")
        client.__path__ = []
        session_module = types.ModuleType("pybatfish.client.session")
        session_module.Session = _FakeSession
        datamodel_module = types.ModuleType("pybatfish.datamodel")
        datamodel_module.HeaderConstraints = _FakeHeaderConstraints
        return patch.dict(sys.modules, {
            "pybatfish": pybatfish,
            "pybatfish.client": client,
            "pybatfish.client.session": session_module,
            "pybatfish.datamodel": datamodel_module,
        })

    def test_batfish_queries_exact_tcp_destination_port(self):
        request = "Block TCP traffic from IT to Sales on destination port 443"
        intent = _resolve_supported_request([{"role": "user", "content": request}])["intent"]
        with self._patched_validator():
            sys.modules.pop("batfish_validator", None)
            module = importlib.import_module("batfish_validator")
            result = module.BatfishValidator(host="mock").validate(intent)
        self.assertTrue(result["passed"])
        searches = [call["search"] for call in _FakeSession.last_instance.q.calls]
        self.assertEqual(len(searches), 4)
        headers = searches[0]["headers"].values
        self.assertEqual(headers["ipProtocols"], ["TCP"])
        self.assertEqual(headers["dstPorts"], "443")
        self.assertNotIn("srcPorts", headers)
        self.assertEqual(headers["srcIps"], "10.40.40.0/24")
        self.assertEqual(headers["dstIps"], "10.30.30.0/24")

    def test_batfish_queries_udp_source_and_destination_ranges(self):
        request = (
            "Block UDP traffic from source port range 10000-20000 "
            "and destination port range 8000-8100 from Sales to Finance"
        )
        intent = _resolve_supported_request([{"role": "user", "content": request}])["intent"]
        with self._patched_validator():
            sys.modules.pop("batfish_validator", None)
            module = importlib.import_module("batfish_validator")
            result = module.BatfishValidator(host="mock").validate(intent)
        self.assertTrue(result["passed"])
        headers = _FakeSession.last_instance.q.calls[0]["search"]["headers"].values
        self.assertEqual(headers["ipProtocols"], ["UDP"])
        self.assertEqual(headers["srcPorts"], "10000-20000")
        self.assertEqual(headers["dstPorts"], "8000-8100")


if __name__ == "__main__":
    unittest.main()


class RequestSelectorCoverageGuardTests(unittest.TestCase):
    def setUp(self):
        self.correct = {
            "protocol": "tcp",
            "source_port": None,
            "destination_port": {"operator": "eq", "start": 443, "end": 443},
        }

    def test_correct_tcp_443_selector_matches_request(self):
        result = validate_request_selector_coverage(
            "Block TCP traffic from IT to Sales on destination port 443",
            self.correct,
        )
        self.assertEqual(result, self.correct)

    def test_all_tcp_candidate_is_rejected_when_request_says_tcp_443(self):
        broad = {"protocol": "tcp", "source_port": None, "destination_port": None}
        with self.assertRaisesRegex(RequestSelectorValidationError, "does not preserve the selector"):
            validate_request_selector_coverage(
                "Block TCP traffic from IT to Sales on destination port 443",
                broad,
            )

    def test_wrong_port_is_rejected(self):
        wrong = {
            "protocol": "tcp", "source_port": None,
            "destination_port": {"operator": "eq", "start": 8443, "end": 8443},
        }
        with self.assertRaises(RequestSelectorValidationError):
            validate_request_selector_coverage(
                "Block TCP traffic from IT to Sales on destination port 443", wrong
            )

    def test_named_service_is_rejected_even_if_model_supplies_generic_ip_intent(self):
        generic = {"protocol": "ip", "source_port": None, "destination_port": None}
        with self.assertRaisesRegex(RequestSelectorValidationError, "Named service"):
            validate_request_selector_coverage("Block HTTPS from IT to Servers", generic)

    def test_unqualified_tcp_shorthand_requires_user_port_role(self):
        with self.assertRaisesRegex(RequestSelectorValidationError, "source port or the destination port"):
            validate_request_selector_coverage("Block TCP 443 from IT to Sales", self.correct)

    def test_clarification_answers_allow_protocol_and_role_to_be_checked(self):
        request = "Block traffic from IT to Sales on port 443"
        result = validate_request_selector_coverage(
            request,
            self.correct,
            clarification_answers=["TCP", "destination"],
        )
        self.assertEqual(result, self.correct)

    def test_final_acl_generation_guard_blocks_all_tcp_broadening(self):
        base_config = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")
        intent = _resolve_supported_request([{
            "role": "user",
            "content": "Block TCP traffic from IT to Sales on destination port 443",
        }])["intent"]
        intent["destination_port"] = None
        with self.assertRaises(RequestSelectorValidationError):
            build_candidate_config(
                base_config,
                intent,
                original_request="Block TCP traffic from IT to Sales on destination port 443",
            )

    def test_bidirectional_destination_port_remains_destination_port_on_both_legs(self):
        base_config = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")
        intent = _resolve_supported_request([{
            "role": "user",
            "content": "Block TCP traffic between IT and Sales in both directions on destination port 443",
        }])["intent"]
        candidate, _ = build_candidate_config(base_config, intent)
        self.assertIn("deny tcp 10.40.40.0/24 10.30.30.0/24 eq 443", candidate)
        self.assertIn("deny tcp 10.30.30.0/24 10.40.40.0/24 eq 443", candidate)
        self.assertNotIn("eq 443 10.30.30.0/24", candidate)
        self.assertNotIn("eq 443 10.40.40.0/24", candidate)
