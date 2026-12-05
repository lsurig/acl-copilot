"""Offline consistency checks for the routed OSPF core/distribution snapshot."""

import json
import re
import unittest
from pathlib import Path

from inventory import CORE_NODES, DISTRIBUTION_NODES, IMPLEMENTED_NODES, POLICY_NODES

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "network" / "snapshot" / "configs"
L1_PATH = ROOT / "network" / "snapshot" / "batfish" / "layer1_topology.json"


def _interface_block(config: str, interface_name: str) -> str:
    match = re.search(rf"(?ms)^interface {re.escape(interface_name)}\n(.*?)(?=^!\s*$|\Z)", config)
    if not match:
        raise AssertionError(f"Missing interface {interface_name}")
    return match.group(0)


class MultiDeviceSnapshotTests(unittest.TestCase):
    def test_snapshot_contains_exactly_four_devices(self):
        configured = {path.stem for path in CONFIG_DIR.glob("*.cfg")}
        self.assertEqual(configured, set(IMPLEMENTED_NODES))
        self.assertEqual(set(CORE_NODES), {"core-sw01", "core-sw02"})
        self.assertEqual(set(DISTRIBUTION_NODES), {"dist-sw01", "dist-sw02"})
        self.assertEqual(POLICY_NODES, ("dist-sw01",))

    def test_config_hostname_matches_filename(self):
        for node in IMPLEMENTED_NODES:
            with self.subTest(node=node):
                self.assertIn(f"hostname {node}", (CONFIG_DIR / f"{node}.cfg").read_text())

    def test_all_four_core_distribution_links_are_routed(self):
        expected = {
            "core-sw01": ("10.0.1.1/30", "10.0.1.5/30"),
            "core-sw02": ("10.0.1.9/30", "10.0.1.13/30"),
            "dist-sw01": ("10.0.1.2/30", "10.0.1.10/30"),
            "dist-sw02": ("10.0.1.6/30", "10.0.1.14/30"),
        }
        for node, addresses in expected.items():
            config = (CONFIG_DIR / f"{node}.cfg").read_text()
            for address in addresses:
                self.assertIn(f"ip address {address}", config)

    def test_each_node_runs_ospf_on_all_transit_links(self):
        expected = {
            "core-sw01": ("Ethernet1", "Ethernet2", "Ethernet46"),
            "core-sw02": ("Ethernet1", "Ethernet2", "Ethernet46"),
            "dist-sw01": ("Ethernet46", "Ethernet49", "Ethernet50"),
            "dist-sw02": ("Ethernet46", "Ethernet49", "Ethernet50"),
        }
        for node, interfaces in expected.items():
            config = (CONFIG_DIR / f"{node}.cfg").read_text()
            self.assertIn("router ospf 1", config)
            self.assertIn("passive-interface default", config)
            for interface in interfaces:
                block = _interface_block(config, interface)
                self.assertIn("no switchport", block)
                self.assertIn("ip ospf area 0.0.0.0", block)
                self.assertIn(f"no passive-interface {interface}", config)

    def test_only_dist01_hosts_sv_is_and_acl_definitions(self):
        dist1 = (CONFIG_DIR / "dist-sw01.cfg").read_text()
        dist2 = (CONFIG_DIR / "dist-sw02.cfg").read_text()
        vlans = {
            10: ("10.10.10.1/24", "FINANCE_IN"),
            20: ("10.20.20.1/24", "MARKETING_IN"),
            30: ("10.30.30.1/24", "SALES_IN"),
            40: ("10.40.40.1/24", "IT_IN"),
            100: ("10.0.100.1/24", "SERVER_IN"),
        }
        for vlan, (address, acl) in vlans.items():
            block = _interface_block(dist1, f"Vlan{vlan}")
            self.assertIn(f"ip address {address}", block)
            self.assertIn(f"ip access-group {acl} in", block)
            self.assertNotIn("virtual-router", block)
            self.assertNotIn(f"interface Vlan{vlan}", dist2)
        for acl in vlans.values():
            self.assertIn(f"ip access-list {acl[1]}", dist1)
            self.assertNotIn(f"ip access-list {acl[1]}", dist2)

    def test_no_mlag_varp_or_static_routing_remains(self):
        for node in IMPLEMENTED_NODES:
            config = (CONFIG_DIR / f"{node}.cfg").read_text().lower()
            for forbidden in ("mlag", "varp", "ip virtual-router", "ip route ", "port-channel100"):
                self.assertNotIn(forbidden, config)

    def test_core_and_distribution_peer_links_are_routed_point_to_point(self):
        expected = {
            "core-sw01": ("10.0.1.16/31", "10.255.255.1"),
            "core-sw02": ("10.0.1.17/31", "10.255.255.2"),
            "dist-sw01": ("10.0.1.19/31", "10.255.255.3"),
            "dist-sw02": ("10.0.1.18/31", "10.255.255.4"),
        }
        for node, (address, router_id) in expected.items():
            config = (CONFIG_DIR / f"{node}.cfg").read_text()
            self.assertIn(f"ip address {address}", _interface_block(config, "Ethernet46"))
            self.assertIn(f"router-id {router_id}", config)

    def test_layer1_topology_has_four_core_dist_and_two_peer_links(self):
        topology = json.loads(L1_PATH.read_text())
        edges = topology["edges"]
        self.assertEqual(len(edges), 6)
        rendered = {
            (e["node1"]["hostname"], e["node1"]["interfaceName"],
             e["node2"]["hostname"], e["node2"]["interfaceName"])
            for e in edges
        }
        required = {
            ("core-sw01", "Ethernet1", "dist-sw01", "Ethernet49"),
            ("core-sw01", "Ethernet2", "dist-sw02", "Ethernet49"),
            ("core-sw02", "Ethernet1", "dist-sw01", "Ethernet50"),
            ("core-sw02", "Ethernet2", "dist-sw02", "Ethernet50"),
            ("core-sw01", "Ethernet46", "core-sw02", "Ethernet46"),
            ("dist-sw01", "Ethernet46", "dist-sw02", "Ethernet46"),
        }
        self.assertEqual(rendered, required)

    def test_distribution_ospf_advertises_all_department_and_server_prefixes(self):
        config = (CONFIG_DIR / "dist-sw01.cfg").read_text()
        for prefix in ("10.10.10.0/24", "10.20.20.0/24", "10.30.30.0/24", "10.40.40.0/24", "10.0.100.0/24"):
            self.assertIn(f"network {prefix} area 0.0.0.0", config)


if __name__ == "__main__":
    unittest.main()
