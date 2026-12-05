import json
import unittest
from pathlib import Path


class EvaluationDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((Path(__file__).resolve().parent.parent / "data" / "test_intents.json").read_text(encoding="utf-8"))

    def test_exactly_twenty_unique_cases(self):
        self.assertEqual(len(self.cases), 20)
        ids = [case["id"] for case in self.cases]
        self.assertEqual(len(ids), len(set(ids)))

    def test_each_case_has_required_top_level_fields(self):
        for case in self.cases:
            with self.subTest(case_id=case["id"]):
                self.assertEqual(set(case), {"id", "intent", "category", "expected"})
                self.assertTrue(case["intent"].strip())
                self.assertTrue(case["category"].strip())
                self.assertIn(case["expected"]["status"], {"ready", "clarification_required", "unsupported"})

    def test_ready_cases_have_complete_traffic_specification(self):
        for case in self.cases:
            expected = case["expected"]
            if expected["status"] != "ready":
                continue
            with self.subTest(case_id=case["id"]):
                self.assertEqual(set(expected), {"status", "source", "destination", "direction", "protocol", "source_port", "destination_port"})
                for endpoint_name in ("source", "destination"):
                    endpoint = expected[endpoint_name]
                    self.assertIn(endpoint["type"], {"host", "subnet"})
                    self.assertTrue(endpoint["address"])
                self.assertIn(expected["direction"], {"one_way", "both_directions"})
                self.assertIn(expected["protocol"], {"ip", "tcp", "udp", "icmp"})
                for port_name in ("source_port", "destination_port"):
                    port = expected[port_name]
                    if port is not None:
                        self.assertEqual(set(port), {"operator", "start", "end"})
                        self.assertIn(port["operator"], {"eq", "range"})
                        self.assertGreaterEqual(port["start"], 1)
                        self.assertLessEqual(port["end"], 65535)
                        self.assertLessEqual(port["start"], port["end"])
                if expected["protocol"] not in {"tcp", "udp"}:
                    self.assertIsNone(expected["source_port"])
                    self.assertIsNone(expected["destination_port"])

    def test_dataset_has_requested_status_mix(self):
        counts = {status: sum(c["expected"]["status"] == status for c in self.cases) for status in ("ready", "clarification_required", "unsupported")}
        self.assertEqual(counts, {"ready": 12, "clarification_required": 4, "unsupported": 4})

    def test_legacy_dataset_preserves_all_38_original_cases(self):
        legacy = json.loads((Path(__file__).resolve().parent.parent / "data" / "legacy_intents.json").read_text(encoding="utf-8"))
        self.assertEqual(len(legacy), 38)
        self.assertEqual(legacy[0]["intent"], "Block traffic from VLAN 20 to the server subnet.")
        self.assertEqual(legacy[-1]["intent"], "Block UDP traffic from Marketing to host 10.0.100.15 on destination port range 5000-5100.")


if __name__ == "__main__":
    unittest.main()
