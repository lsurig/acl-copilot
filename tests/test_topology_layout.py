import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (ROOT / "topology.py").read_text(encoding="utf-8")
DOT = SOURCE.split('TARGET_TOPOLOGY = r"""', 1)[1].split('"""', 1)[0]


class TopologyLayoutTests(unittest.TestCase):
    def test_vertical_hierarchy_is_internet_isp_firewall_core_distribution_access(self):
        markers = (
            'label="INTERNET / WAN',
            "isp_rtr01 [",
            "fw_asa01 [",
            'label="CORE LAYER (L3)',
            'label="DISTRIBUTION LAYER (L3)',
            'label="ACCESS LAYER (L2)',
        )
        positions = [DOT.index(marker) for marker in markers]
        self.assertEqual(positions, sorted(positions))

    def test_dmz_is_ranked_beside_the_core_layer(self):
        self.assertIn("{ rank=same; dmz_sw01; core_sw01; core_sw02; }", DOT)
        self.assertIn('label="DMZ / PUBLIC SERVER FARM · VLAN 200"', DOT)

    def test_planned_firewall_inside_and_dmz_links_are_visible(self):
        self.assertIn("fw_asa01 -> core_sw01", DOT)
        self.assertIn("fw_asa01 -> core_sw02", DOT)
        self.assertIn("fw_asa01 -> dmz_sw01", DOT)
        self.assertIn("style=dashed", DOT)

    def test_access_assignments_and_internal_server_network_remain_visible(self):
        for value in (
            "Finance + Marketing",
            "Sales",
            "IT",
            "10.10.10.0/24",
            "10.20.20.0/24",
            "10.30.30.0/24",
            "10.40.40.0/24",
            "10.0.100.20/24",
        ):
            with self.subTest(value=value):
                self.assertIn(value, DOT)


if __name__ == "__main__":
    unittest.main()
