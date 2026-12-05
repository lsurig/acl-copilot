import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOPOLOGY_SOURCE = (ROOT / "topology.py").read_text(encoding="utf-8")
TOPOLOGY_TEXT = TOPOLOGY_SOURCE.split('TARGET_TOPOLOGY = r"""', 1)[1].split('"""', 1)[0]


def _node_block(node_id: str) -> str:
    """Return one Graphviz node declaration, including its label attributes."""
    marker = f"{node_id} ["
    start = TOPOLOGY_TEXT.index(marker)
    end = TOPOLOGY_TEXT.index("];", start)
    return TOPOLOGY_TEXT[start:end]


class TargetTopologyNamingTests(unittest.TestCase):
    def test_all_agreed_network_device_hostnames_are_in_drawing(self):
        expected = [
            "core-sw01", "core-sw02",
            "dist-sw01", "dist-sw02",
            "access-sw01", "access-sw02", "access-sw03",
            "fw-asa01", "isp-rtr01", "dmz-sw01",
            "srv-web01", "srv-app01", "srv-app02", "inet-srv01",
        ]
        for hostname in expected:
            with self.subTest(hostname=hostname):
                self.assertIn(hostname, TOPOLOGY_TEXT)

    def test_access_switches_show_the_agreed_department_assignment(self):
        # The switch boxes identify their attached departments. VLAN IDs,
        # subnets and gateways are intentionally shown in the separate VLAN
        # boxes below, avoiding duplicate and overly dense switch labels.
        expected = {
            "access_sw01": ["access-sw01", "Finance + Marketing"],
            "access_sw02": ["access-sw02", "Sales"],
            "access_sw03": ["access-sw03", "IT"],
        }
        for node_id, expected_fragments in expected.items():
            with self.subTest(node=node_id):
                node_text = _node_block(node_id)
                for fragment in expected_fragments:
                    with self.subTest(fragment=fragment):
                        self.assertIn(fragment, node_text)

    def test_departmental_vlan_nodes_contain_vlan_subnet_and_gateway(self):
        expected = {
            "vlan10": ["FINANCE", "VLAN 10", "10.10.10.0/24", "10.10.10.1"],
            "vlan20": ["MARKETING", "VLAN 20", "10.20.20.0/24", "10.20.20.1"],
            "vlan30": ["SALES", "VLAN 30", "10.30.30.0/24", "10.30.30.1"],
            "vlan40": ["IT", "VLAN 40", "10.40.40.0/24", "10.40.40.1"],
        }
        for node_id, expected_fragments in expected.items():
            with self.subTest(node=node_id):
                node_text = _node_block(node_id)
                for fragment in expected_fragments:
                    with self.subTest(fragment=fragment):
                        self.assertIn(fragment, node_text)

    def test_access_switches_connect_to_the_correct_vlan_nodes(self):
        expected_edges = (
            "access_sw01 -> vlan10",
            "access_sw01 -> vlan20",
            "access_sw02 -> vlan30",
            "access_sw03 -> vlan40",
        )
        for edge in expected_edges:
            with self.subTest(edge=edge):
                self.assertIn(edge, TOPOLOGY_TEXT)

    def test_wireless_and_guest_components_are_not_in_target_drawing(self):
        for excluded in ("wlc01", "ap01", "ap02", "cluster_wireless", "GUEST Wi-Fi", "WLAN"):
            with self.subTest(excluded=excluded):
                self.assertNotIn(excluded, TOPOLOGY_TEXT)

    def test_dns_placeholder_is_replaced_by_internal_application_server(self):
        self.assertIn("srv-app02", TOPOLOGY_TEXT)
        self.assertNotIn("srv-dns01", TOPOLOGY_TEXT)

    def test_old_generic_graph_node_ids_are_replaced(self):
        for old_node in [
            "core1 [label=", "core2 [label=", "dist1 [label=", "dist2 [label=",
            "acc1 [label=", "acc2 [label=", "acc3 [label=", "asa [label=",
            "isp [label=", "dmzsw [label=",
        ]:
            with self.subTest(old_node=old_node):
                self.assertNotIn(old_node, TOPOLOGY_TEXT)

    def test_drawing_identifies_the_actual_core_and_distribution_implementation(self):
        self.assertIn("ENTERPRISE NETWORK · ROUTED OSPF CORE / DISTRIBUTION", TOPOLOGY_TEXT)
        self.assertIn(
            "Batfish implementation: four Arista switches, six routed links and OSPF area 0.",
            TOPOLOGY_SOURCE,
        )
        self.assertNotIn("arista1", TOPOLOGY_SOURCE)

    def test_naming_document_marks_core_and_distribution_as_implemented(self):
        document = (ROOT / "docs" / "TARGET_TOPOLOGY.md").read_text(encoding="utf-8")
        self.assertIn("Phase 2B", document)
        self.assertIn("core-sw01", document)
        self.assertIn("dist-sw01", document)
        self.assertNotIn("arista1", document)


if __name__ == "__main__":
    unittest.main()
