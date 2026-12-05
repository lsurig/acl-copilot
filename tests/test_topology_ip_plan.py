import ipaddress
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOPOLOGY_SOURCE = (ROOT / "topology.py").read_text(encoding="utf-8")
TOPOLOGY_TEXT = TOPOLOGY_SOURCE.split('TARGET_TOPOLOGY = r"""', 1)[1].split('"""', 1)[0]
PLAN = (ROOT / "docs" / "IP_ADDRESS_PLAN.md").read_text(encoding="utf-8")


class TopologyIpPlanTests(unittest.TestCase):
    def test_dmz_vlan_subnet_gateway_and_static_hosts_are_defined(self):
        for value in (
            "| VLAN ID | 200 |", "10.0.200.0/24", "10.0.200.1/24",
            "10.0.200.10/24", "10.0.200.20/24",
        ):
            with self.subTest(value=value):
                self.assertIn(value, PLAN)

    def test_department_vlan_access_switch_assignments_are_documented(self):
        expected = (
            "| 10 | FINANCE | `10.10.10.0/24` | `access-sw01` |",
            "| 20 | MARKETING | `10.20.20.0/24` | `access-sw01` |",
            "| 30 | SALES | `10.30.30.0/24` | `access-sw02` |",
            "| 40 | IT | `10.40.40.0/24` | `access-sw03` |",
        )
        for line in expected:
            with self.subTest(line=line):
                self.assertIn(line, PLAN)

    def test_internal_application_server_replaces_dns_placeholder(self):
        self.assertIn("srv-app02", PLAN)
        self.assertIn("10.0.100.20/24", PLAN)
        self.assertNotIn("| `srv-dns01` |", PLAN)

    def test_asa_inside_outside_and_dmz_addresses_are_defined(self):
        for value in ("10.0.2.1/29", "203.0.113.1/30", "10.0.200.1/24"):
            with self.subTest(value=value):
                self.assertIn(value, PLAN)

    def test_isp_edge_and_internet_test_host_addresses_are_defined(self):
        for value in ("203.0.113.2/30", "198.51.100.1/24", "198.51.100.10/24"):
            with self.subTest(value=value):
                self.assertIn(value, PLAN)

    def test_target_subnets_do_not_overlap(self):
        cidrs = [
            "10.10.10.0/24", "10.20.20.0/24", "10.30.30.0/24",
            "10.40.40.0/24", "10.0.100.0/24", "10.0.200.0/24",
            "10.0.2.0/29", "203.0.113.0/30", "198.51.100.0/24",
            "10.0.1.0/30", "10.0.1.4/30", "10.0.1.8/30", "10.0.1.12/30",
            "10.0.1.16/31", "10.0.1.18/31",
        ]
        networks = [ipaddress.ip_network(cidr) for cidr in cidrs]
        for index, network in enumerate(networks):
            for other in networks[index + 1:]:
                with self.subTest(network=str(network), other=str(other)):
                    self.assertFalse(network.overlaps(other))

    def test_streamlit_diagram_shows_requested_interface_and_server_addresses(self):
        for value in (
            "203.0.113.1/30", "10.0.2.1/29", "10.0.200.1/24",
            "203.0.113.2/30", "198.51.100.10/24", "10.0.100.20/24",
            "10.0.200.10/24", "10.0.200.20/24",
        ):
            with self.subTest(value=value):
                self.assertIn(value, TOPOLOGY_TEXT)

    def test_documentation_ranges_are_marked_as_non_production(self):
        self.assertIn("TEST-NET-3", PLAN)
        self.assertIn("TEST-NET-2", PLAN)
        self.assertIn("must not be used as", PLAN)


if __name__ == "__main__":
    unittest.main()


class ImplementedCoreDistributionAddressTests(unittest.TestCase):
    def test_ip_plan_marks_routed_core_distribution_and_peer_links_as_configured(self):
        for value in (
            "10.0.1.0/30", "10.0.1.4/30", "10.0.1.8/30", "10.0.1.12/30",
            "10.0.1.16/31", "10.0.1.18/31", "10.0.1.16/31", "10.0.1.17/31", "10.0.1.18/31", "10.0.1.19/31",
        ):
            with self.subTest(value=value):
                self.assertIn(value, PLAN)
        self.assertIn("configured", PLAN.lower())

    def test_core_distribution_implementation_status_is_documented(self):
        self.assertIn("core-sw01", PLAN)
        self.assertIn("core-sw02", PLAN)
        self.assertIn("dist-sw01", PLAN)
        self.assertIn("dist-sw02", PLAN)
        self.assertNotIn("arista1", PLAN)
