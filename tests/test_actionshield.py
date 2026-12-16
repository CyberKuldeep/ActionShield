import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from actionshield.cli import main, scan  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ActionShieldTests(unittest.TestCase):
    def test_vulnerable_workflow(self):
        report = scan([EXAMPLES / "vulnerable-workflow.yml"])
        rules = {f["rule"] for f in report["findings"]}
        for expected in ("script-injection", "pr-target-checkout",
                         "unpinned-action", "excessive-permissions",
                         "secret-echo", "self-hosted-pr", "curl-pipe-shell"):
            self.assertIn(expected, rules)
        self.assertEqual(report["grade"], "F")
        self.assertTrue(all(f["fix"] for f in report["findings"]))

    def test_safe_workflow_clean_grade_a(self):
        report = scan([EXAMPLES / "safe-workflow.yml"])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["grade"], "A")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(EXAMPLES / "safe-workflow.yml")]), 0)

    def test_missing_permissions_and_repo_dir_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: echo hi\n")
            report = scan([Path(tmp)])
            self.assertIn("missing-permissions",
                          {f["rule"] for f in report["findings"]})

    def test_json_and_exit_codes(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([str(EXAMPLES / "vulnerable-workflow.yml"), "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(buf.getvalue())["tool"], "actionshield")
        self.assertEqual(main(["/nonexistent-xyz"]), 2)

    def test_block_scalar_injection_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "w.yml"
            wf.write_text(
                "on: [issues]\npermissions:\n  contents: read\njobs:\n  t:\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: |\n"
                "          echo \"${{ github.event.comment.body }}\"\n")
            rules = {f["rule"] for f in scan([wf])["findings"]}
            self.assertIn("script-injection", rules)


if __name__ == "__main__":
    unittest.main()
