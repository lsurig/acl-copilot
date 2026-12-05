"""Network-inventory guard tests for host endpoints used in generated ACLs."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from endpoint_utils import EndpointError, endpoint_for_ip
from inventory import BASE_SNAPSHOT_PATH, SEGMENTS
from llm import IntentInterpretationError, _resolve_supported_request, _validate_model_result


class NetworkEndpointSafetyTests(unittest.TestCase):
    def test_all_configured_svi_gateways_are_rejected_as_host_endpoints(self):
        for segment in SEGMENTS.values():
            with self.subTest(vlan=segment.vlan_id, gateway=segment.gateway):
                self.assertIsNotNone(segment.gateway)
                with self.assertRaisesRegex(EndpointError, "configured default gateway") as caught:
                    endpoint_for_ip(segment.gateway)
                message = str(caught.exception)
                self.assertIn(segment.label, message)
                self.assertIn(f"VLAN {segment.vlan_id}", message)
                self.assertIn(segment.subnet, message)

    def test_inventory_gateway_addresses_match_dist_sw01_svi_configuration(self):
        config = (Path(BASE_SNAPSHOT_PATH) / "configs" / "dist-sw01.cfg").read_text(encoding="utf-8")
        for segment in SEGMENTS.values():
            with self.subTest(vlan=segment.vlan_id):
                match = re.search(
                    rf"(?ms)^interface Vlan{segment.vlan_id}\s*\n(.*?)(?=^!\s*$|\Z)",
                    config,
                )
                self.assertIsNotNone(match, f"Missing SVI for VLAN {segment.vlan_id}")
                self.assertRegex(
                    match.group(1),
                    rf"(?m)^\s*ip address {re.escape(segment.gateway)}/\d+\s*$",
                )

    def test_gateway_as_slash_32_is_also_rejected(self):
        with self.assertRaisesRegex(EndpointError, "configured default gateway"):
            endpoint_for_ip("10.40.40.1/32")

    def test_entire_configured_subnet_remains_a_valid_endpoint(self):
        # A subnet endpoint intentionally includes the SVI address as one
        # member of the segment; only modelling that SVI as an end host is banned.
        endpoint = endpoint_for_ip("10.40.40.0/24")
        self.assertEqual(endpoint["type"], "subnet")
        self.assertEqual(endpoint["address"], "10.40.40.0/24")

    def test_valid_hosts_on_both_sides_of_gateway_remain_supported(self):
        for address in ("10.40.40.2", "10.40.40.254"):
            with self.subTest(address=address):
                endpoint = endpoint_for_ip(address)
                self.assertEqual(endpoint["type"], "host")
                self.assertEqual(endpoint["address"], address)

    def test_gateway_is_rejected_as_source_or_destination_in_natural_language(self):
        requests = (
            "Block traffic from 10.40.40.1 to 10.30.30.25",
            "Block traffic from 10.40.40.25 to 10.30.30.1",
        )
        for request in requests:
            with self.subTest(request=request):
                result = _resolve_supported_request([{"role": "user", "content": request}])
                self.assertEqual(result["status"], "unsupported")
                self.assertIn("default gateway", result["reason"].lower())

    def test_gateway_cannot_be_injected_through_llm_structured_output(self):
        model_result = {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "host", "address": "10.40.40.1"},
                "destination_endpoint": {"type": "host", "address": "10.30.30.25"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        }
        with self.assertRaisesRegex(IntentInterpretationError, "configured default gateway"):
            _validate_model_result(model_result)


if __name__ == "__main__":
    unittest.main()
