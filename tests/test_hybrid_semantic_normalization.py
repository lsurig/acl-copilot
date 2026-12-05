import unittest
from unittest.mock import patch

import llm


def canonical_llm_result(
    source_type="subnet",
    source_address="10.40.40.0/24",
    destination_type="subnet",
    destination_address="10.30.30.0/24",
    direction="one_way",
    protocol="ip",
    source_port=None,
    destination_port=None,
):
    return {
        "status": "ready",
        "intent": {
            "action": "block",
            "source_endpoint": {"type": source_type, "address": source_address},
            "destination_endpoint": {"type": destination_type, "address": destination_address},
            "direction": direction,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
        },
    }


def legacy_regex_result(**overrides):
    intent = {
        "action": "block",
        "source_department": "IT",
        "source_vlan": 40,
        "source_subnet": "10.40.40.0/24",
        "destination": "department VLAN",
        "destination_department": "Sales",
        "destination_vlan": 30,
        "destination_subnet": "10.30.30.0/24",
        "direction": "one_way",
        "protocol": "ip",
        "source_port": None,
        "destination_port": None,
    }
    intent.update(overrides)
    return {"status": "ready", "intent": intent}


class HybridSemanticNormalizationTests(unittest.TestCase):
    def test_screenshot_shape_nested_llm_equals_flat_regex(self):
        """Inventory metadata and endpoint object layout must not cause a false diff."""
        llm_result = canonical_llm_result()
        llm_result["intent"]["source_endpoint"].update({
            "match_cidr": "10.40.40.0/24",
            "segment_vlan": 40,
            "segment_name": "IT",
            "segment_subnet": "10.40.40.0/24",
            "acl_name": "IT_IN",
        })
        llm_result["intent"]["destination_endpoint"].update({
            "match_cidr": "10.30.30.0/24",
            "segment_vlan": 30,
            "segment_name": "Sales",
            "segment_subnet": "10.30.30.0/24",
            "acl_name": "SALES_IN",
        })
        regex_result = legacy_regex_result()

        self.assertEqual(llm._intent_signature(llm_result), llm._intent_signature(regex_result))
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), [])

    def test_hybrid_returns_llm_result_when_nested_and_flat_shapes_are_equivalent(self):
        llm_result = canonical_llm_result()
        regex_result = legacy_regex_result()
        with patch("llm._call_llm", return_value=llm_result), \
             patch("llm._regex_interpret", return_value=regex_result):
            result = llm.interpret_request(
                [{"role": "user", "content": "Block traffic from IT to Sales"}],
                mode="hybrid",
            )
        self.assertEqual(result["status"], "ready")
        self.assertNotIn("interpretations", result)
        self.assertEqual(result["hybrid_check"]["status"], "both_agree")

    def test_host_endpoint_normalizes_equivalent_host_notation(self):
        llm_result = canonical_llm_result(
            source_type="host", source_address="10.40.40.25",
            destination_type="host", destination_address="10.30.30.25",
        )
        regex_result = {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_type": "host",
                "source_address": "10.40.40.25",
                "source_match": "10.40.40.25/32",
                "source_subnet": "10.40.40.0/24",
                "destination_type": "host",
                "destination_address": "10.30.30.25",
                "destination_match": "10.30.30.25/32",
                "destination_subnet": "10.30.30.0/24",
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        }
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), [])

    def test_vlan_only_legacy_endpoint_resolves_to_canonical_subnet(self):
        llm_result = canonical_llm_result()
        regex_result = {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_vlan": 40,
                "destination_vlan": 30,
                "direction": "one_way",
                "protocol": "ip",
            },
        }
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), [])

    def test_bidirectional_aliases_are_semantically_equivalent(self):
        llm_result = canonical_llm_result(direction="both_directions")
        regex_result = legacy_regex_result(direction="bidirectional")
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), [])

    def test_degenerate_range_and_equal_port_are_semantically_equivalent(self):
        llm_result = canonical_llm_result(
            protocol="tcp",
            destination_port={"operator": "range", "start": 443, "end": 443},
        )
        regex_result = legacy_regex_result(
            protocol="tcp",
            destination_port={"operator": "eq", "start": 443, "end": 443},
        )
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), [])

    def test_real_port_range_is_compared_semantically(self):
        llm_result = canonical_llm_result(
            protocol="udp",
            source_port={"operator": "range", "start": 1000, "end": 2000},
        )
        regex_result = legacy_regex_result(
            protocol="udp",
            source_port={"operator": "range", "start": 1000, "end": 2001},
        )
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), ["source_port"])

    def test_protocol_difference_is_still_detected(self):
        llm_result = canonical_llm_result(protocol="tcp")
        regex_result = legacy_regex_result(protocol="udp")
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), ["protocol"])

    def test_endpoint_difference_is_still_detected(self):
        llm_result = canonical_llm_result()
        regex_result = legacy_regex_result(destination_subnet="10.10.10.0/24")
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), ["destination_endpoint"])

    def test_legacy_missing_optional_port_is_equivalent_to_explicit_null(self):
        # The regex baseline's legacy schema omitted unused selector fields;
        # omission there has the same meaning as an unconstrained (null) port.
        # LLM results remain schema-validated separately and must include the key.
        llm_result = canonical_llm_result()
        regex_result = legacy_regex_result()
        del regex_result["intent"]["source_port"]
        self.assertEqual(llm._mismatched_fields(llm_result, regex_result), [])


if __name__ == "__main__":
    unittest.main()
