"""Repository layout checks for source-controlled runtime assets."""

import unittest
from pathlib import Path

from inventory import BASE_SNAPSHOT_PATH, DATA_DIR, PROJECT_ROOT


class ProjectPathTests(unittest.TestCase):
    def test_project_root_is_anchored_to_inventory_module(self):
        self.assertEqual(PROJECT_ROOT, Path(__file__).resolve().parent.parent)

    def test_baseline_snapshot_and_all_device_configs_exist(self):
        self.assertTrue(BASE_SNAPSHOT_PATH.is_dir(), BASE_SNAPSHOT_PATH)
        for node in ("core-sw01", "core-sw02", "dist-sw01", "dist-sw02"):
            with self.subTest(node=node):
                self.assertTrue((BASE_SNAPSHOT_PATH / "configs" / f"{node}.cfg").is_file())
        self.assertTrue((BASE_SNAPSHOT_PATH / "batfish" / "layer1_topology.json").is_file())

    def test_evaluation_datasets_exist(self):
        for filename in ("test_intents.json", "heldout_intents.json", "legacy_intents.json"):
            with self.subTest(filename=filename):
                self.assertTrue((DATA_DIR / filename).is_file())


if __name__ == "__main__":
    unittest.main()
