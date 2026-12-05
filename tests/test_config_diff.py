"""Focused tests for baseline-to-candidate configuration diffs."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from batfish_validator import BatfishValidator


class ConfigDiffTests(unittest.TestCase):
    def test_diff_reports_added_and_removed_lines(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            snapshot = Path(temp_dir)
            configs_dir = snapshot / "configs"
            configs_dir.mkdir()
            (configs_dir / "dist-sw01.cfg").write_text(
                "hostname dist-sw01\nold rule\n", encoding="utf-8"
            )
            candidate = "hostname dist-sw01\nnew rule\n"

            with patch("batfish_validator.BASE_SNAPSHOT_PATH", snapshot), patch(
                "batfish_validator.POLICY_NODES", ("dist-sw01",)
            ):
                diffs = BatfishValidator._build_config_diffs({"dist-sw01": candidate})

        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["node"], "dist-sw01")
        self.assertEqual(diffs[0]["added_lines"], 1)
        self.assertEqual(diffs[0]["removed_lines"], 1)
        self.assertIn("+new rule", diffs[0]["diff"])
        self.assertIn("-old rule", diffs[0]["diff"])

    def test_no_diff_when_candidate_matches_baseline(self):
        baseline = (
            Path(__file__).resolve().parent.parent
            / "network"
            / "snapshot"
            / "configs"
            / "dist-sw01.cfg"
        ).read_text(encoding="utf-8")
        diffs = BatfishValidator._build_config_diffs({"dist-sw01": baseline})
        self.assertEqual(diffs, [])


if __name__ == "__main__":
    unittest.main()
