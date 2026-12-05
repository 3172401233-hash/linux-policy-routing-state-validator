import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from policy_routing.cli import main
from policy_routing.snapshot import load_snapshot


ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def test_demo_command_writes_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                return_code = main(["demo", "--output", str(output)])

            self.assertEqual(return_code, 0)
            report = load_snapshot(output)
            self.assertTrue(report["simulation_only"])
            self.assertGreater(report["summary"]["samples_total"], 0)
            summary = json.loads(stdout.getvalue())
            self.assertEqual(summary["status"], report["status"])

    def test_compare_command_writes_diff(self):
        with tempfile.TemporaryDirectory() as directory:
            old_path = Path(directory) / "old.json"
            new_path = Path(directory) / "new.json"
            output = Path(directory) / "diff.json"
            old_path.write_text(
                json.dumps({"rules": [{"id": "r1", "priority": 1, "table": "old"}]}),
                encoding="utf-8",
            )
            new_path.write_text(
                json.dumps({"rules": [{"id": "r2", "priority": 2, "table": "new"}]}),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                return_code = main(
                    ["compare", str(old_path), str(new_path), "--output", str(output)]
                )

            self.assertEqual(return_code, 0)
            diff = load_snapshot(output)
            self.assertEqual(diff["summary"]["rules_added"], 1)
            self.assertEqual(diff["summary"]["rules_removed"], 1)
            self.assertIn("diff", json.loads(stdout.getvalue()))

    def test_validate_example_without_output_prints_json(self):
        scenario = ROOT / "examples" / "migration_scenario.json"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            return_code = main(["validate", str(scenario)])
        self.assertEqual(return_code, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["schema"], "policy-routing-report/v1")
        self.assertIn("recovery_order", report)


if __name__ == "__main__":
    unittest.main()
