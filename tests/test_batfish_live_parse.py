"""Optional live Batfish smoke tests for the Phase 2A multi-device topology.

The tests skip when the local Batfish API is unreachable. They initialize a
temporary copy of the project snapshot, append representative ACL syntax to
dist-sw01.cfg, and inspect parse status, node presence, L1 edges and parser
warnings. The project's baseline files are never modified.
"""

from __future__ import annotations

import os
import shutil
import socket
import tempfile
import unittest
import uuid
from pathlib import Path

from inventory import BASE_SNAPSHOT_PATH, IMPLEMENTED_NODES, NETWORK_NAME


def _batfish_reachable() -> bool:
    host = os.getenv("BATFISH_HOST", "localhost")
    port = int(os.getenv("BATFISH_PORT", "9996"))
    try:
        with socket.create_connection((host, port), timeout=0.75):
            return True
    except OSError:
        return False


BATFISH_AVAILABLE = _batfish_reachable()


@unittest.skipUnless(
    BATFISH_AVAILABLE,
    "Batfish API is not reachable; live multi-device parser tests skipped.",
)
class LiveBatfishAclParseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from pybatfish.client.session import Session
        except ImportError as exc:  # pragma: no cover - depends on local environment
            raise unittest.SkipTest(f"pybatfish is not installed: {exc}") from exc

        cls.host = os.getenv("BATFISH_HOST", "localhost")
        cls.network = f"{NETWORK_NAME}-phase2a-smoke"
        cls.snapshot = f"phase2a-smoke-{uuid.uuid4().hex[:8]}"
        cls.temp_root = tempfile.TemporaryDirectory(prefix="batfish_phase2a_")
        cls.snapshot_dir = Path(cls.temp_root.name) / "snapshot"
        shutil.copytree(BASE_SNAPSHOT_PATH, cls.snapshot_dir)

        config_path = cls.snapshot_dir / "configs" / "dist-sw01.cfg"
        config = config_path.read_text(encoding="utf-8")
        cls.sample_commands = [
            "   5 deny ip 10.40.40.0/24 10.30.30.0/24",
            "   10 deny tcp 10.40.40.0/24 10.30.30.0/24 eq 443",
            "   15 deny udp 10.40.40.0/24 10.30.30.0/24 range 10000 20000",
            "   20 deny icmp 10.40.40.0/24 10.30.30.0/24",
            "   30 permit ip any any",
        ]
        sample_acl = "\n!\nip access-list PARSE_SMOKE\n" + "\n".join(cls.sample_commands) + "\n!\n"
        cls.sample_start_line = len(config.splitlines()) + 3
        config_path.write_text(config.rstrip() + sample_acl, encoding="utf-8")
        cls.sample_end_line = cls.sample_start_line + len(cls.sample_commands) + 1

        cls.bf = Session(host=cls.host)
        cls.bf.set_network(cls.network)
        cls.bf.init_snapshot(str(cls.snapshot_dir), name=cls.snapshot, overwrite=True)
        cls.parse_status = cls.bf.q.fileParseStatus().answer(snapshot=cls.snapshot).frame()
        cls.init_issues = cls.bf.q.initIssues().answer(snapshot=cls.snapshot).frame()
        cls.parse_warnings = cls.bf.q.parseWarning().answer(snapshot=cls.snapshot).frame()
        cls.node_properties = cls.bf.q.nodeProperties().answer(snapshot=cls.snapshot).frame()
        cls.layer1_edges = cls.bf.q.edges(edgeType="layer1").answer(snapshot=cls.snapshot).frame()

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "bf"):
            delete_snapshot = getattr(cls.bf, "delete_snapshot", None)
            if callable(delete_snapshot):
                try:
                    delete_snapshot(cls.snapshot)
                except Exception:
                    pass
        if hasattr(cls, "temp_root"):
            cls.temp_root.cleanup()

    def _warning_is_about_sample_acl(self, row) -> bool:
        values = {str(key): str(value) for key, value in row.to_dict().items()}
        filename = values.get("Filename", values.get("File_Name", ""))
        line_value = values.get("Line")
        if filename.replace("\\", "/").endswith("configs/dist-sw01.cfg") and line_value:
            try:
                line_number = int(float(line_value))
                if self.sample_start_line <= line_number <= self.sample_end_line:
                    return True
            except ValueError:
                pass
        searchable = " ".join(values.values()).lower()
        source_lines = values.get("Source_Lines", "")
        if "dist-sw01.cfg" in source_lines.replace("\\\\", "/"):
            import re
            for line_number in range(self.sample_start_line, self.sample_end_line + 1):
                if re.search(rf"(?<!\d){line_number}(?!\d)", source_lines):
                    return True
        sample_fragments = (
            "parse_smoke",
            "deny ip 10.40.40.0/24 10.30.30.0/24",
            "deny tcp 10.40.40.0/24 10.30.30.0/24 eq 443",
            "deny udp 10.40.40.0/24 10.30.30.0/24 range 10000 20000",
            "deny icmp 10.40.40.0/24 10.30.30.0/24",
        )
        return any(fragment in searchable for fragment in sample_fragments)

    def test_all_four_core_distribution_configs_parse_successfully(self):
        normalized = self.parse_status.copy()
        normalized["File_Name"] = normalized["File_Name"].astype(str).str.replace("\\\\", "/", regex=False)
        for node in IMPLEMENTED_NODES:
            expected_file = f"configs/{node}.cfg"
            rows = normalized[normalized["File_Name"] == expected_file]
            with self.subTest(node=node):
                self.assertEqual(len(rows), 1, self.parse_status.to_string(index=False))
                self.assertEqual(
                    rows.iloc[0]["Status"], "PASSED", self.parse_status.to_string(index=False)
                )

    def test_batfish_node_properties_contain_all_four_devices(self):
        self.assertIn("Node", self.node_properties.columns, self.node_properties.to_string(index=False))
        self.assertTrue(
            set(IMPLEMENTED_NODES).issubset(set(self.node_properties["Node"].astype(str))),
            self.node_properties.to_string(index=False),
        )

    def test_layer1_topology_contains_core_distribution_and_peer_links(self):
        self.assertGreaterEqual(len(self.layer1_edges), 6, self.layer1_edges.to_string(index=False))
        rendered = self.layer1_edges.to_string(index=False)
        for node in IMPLEMENTED_NODES:
            with self.subTest(node=node):
                self.assertIn(node, rendered)
        for interface in ("Ethernet1", "Ethernet2", "Ethernet46", "Ethernet49", "Ethernet50"):
            with self.subTest(interface=interface):
                self.assertIn(interface, rendered)

    def test_sample_acl_has_no_relevant_parse_warnings(self):
        relevant = [
            row for _, row in self.parse_warnings.iterrows()
            if self._warning_is_about_sample_acl(row)
        ]
        self.assertEqual(relevant, [], self.parse_warnings.to_string(index=False))

    def test_sample_acl_has_no_relevant_initialization_issues(self):
        relevant = [
            row for _, row in self.init_issues.iterrows()
            if self._warning_is_about_sample_acl(row)
        ]
        self.assertEqual(relevant, [], self.init_issues.to_string(index=False))


if __name__ == "__main__":
    unittest.main()
