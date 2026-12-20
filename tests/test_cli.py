"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"TF-0{i:02d}" for i in range(1, 17)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "tfguard", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


LOW_ONLY_TF = (
    'resource "aws_s3_bucket" "b" {\n'
    '  acl = "private"\n'
    "  versioning {\n    enabled = false\n  }\n"
    "  server_side_encryption_configuration {\n    rule {}\n  }\n}\n"
    'resource "aws_s3_bucket_public_access_block" "b" {\n  bucket = "x"\n}\n'
)


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "tfguard 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_scan_help_lists_aliases(self):
        proc = run_cli("scan", "--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--fail-on", proc.stdout)
        self.assertIn("--min-severity", proc.stdout)
        self.assertIn("--format", proc.stdout)


class ScanExitCodeTests(unittest.TestCase):
    def test_examples_default_text_exit_one(self):
        proc = run_cli("scan", "examples")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(
            "tfguard 1.0.0: scanned 4 files, 15 findings "
            "(critical 5, high 4, medium 2, low 4)",
            proc.stdout,
        )
        self.assertIn("[CRITICAL] TF-001 S3 bucket ACL is public", proc.stdout)

    def test_public_s3_exit_one(self):
        proc = run_cli("scan", "examples/public-s3.tf")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 4 findings", proc.stdout)
        self.assertIn("examples/public-s3.tf:4 (aws_s3_bucket.uploads)", proc.stdout)

    def test_clean_file_exits_zero(self):
        proc = run_cli("scan", "examples/clean.tf")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_clean_file_with_min_severity_low_exits_zero(self):
        proc = run_cli("scan", "examples/clean.tf", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)

    def test_fail_on_critical_ignores_high_findings(self):
        proc = run_cli("scan", "examples/public-s3.tf", "--fail-on", "critical")
        self.assertEqual(proc.returncode, 1)  # TF-001 is critical

    def test_fail_on_critical_passes_high_only_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "high.tf"
            path.write_text(
                'resource "aws_security_group" "g" {\n  ingress {\n    from_port   = 80\n'
                '    to_port     = 80\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
                encoding="utf-8",
            )
            proc = run_cli("scan", str(path), "--fail-on", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("TF-007", proc.stdout)

    def test_low_only_file_passes_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "low.tf"
            path.write_text(LOW_ONLY_TF, encoding="utf-8")
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("TF-003", proc.stdout)

    def test_low_only_file_fails_on_low(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "low.tf"
            path.write_text(LOW_ONLY_TF, encoding="utf-8")
            proc = run_cli("scan", str(path), "--fail-on", "low")
        self.assertEqual(proc.returncode, 1)

    def test_min_severity_alias_fails_on_low(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "low.tf"
            path.write_text(LOW_ONLY_TF, encoding="utf-8")
            proc = run_cli("scan", str(path), "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)

    def test_min_severity_medium_passes_low_only_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "low.tf"
            path.write_text(LOW_ONLY_TF, encoding="utf-8")
            proc = run_cli("scan", str(path), "--min-severity", "medium")
        self.assertEqual(proc.returncode, 0)

    def test_fail_on_medium_fails_on_medium_and_high(self):
        proc = run_cli("scan", "examples/unencrypted.tf", "--fail-on", "medium")
        self.assertEqual(proc.returncode, 1)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("scan", "examples", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "tfguard")
        self.assertEqual(report["summary"], {"total": 15, "critical": 5, "high": 4, "medium": 2, "low": 4})
        self.assertEqual(len(report["findings"]), 15)

    def test_json_format_clean_file(self):
        proc = run_cli("scan", "examples/clean.tf", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    def test_json_does_not_leak_secret_value(self):
        proc = run_cli("scan", "examples/wildcard-iam.tf", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("changeme-please", proc.stdout)
        report = json.loads(proc.stdout)
        tf016 = [f for f in report["findings"] if f["rule_id"] == "TF-016"]
        self.assertEqual(tf016[0]["evidence"]["value"], "<redacted>")

    def test_sarif_format_stdout(self):
        proc = run_cli("scan", "examples/public-s3.tf", "--format", "sarif")
        self.assertEqual(proc.returncode, 1)
        log = json.loads(proc.stdout)
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(len(log["runs"][0]["tool"]["driver"]["rules"]), 16)
        self.assertEqual(len(log["runs"][0]["results"]), 4)

    def test_sarif_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.sarif"
            proc = run_cli("scan", "examples", "--format", "sarif", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            log = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(len(log["runs"][0]["results"]), 15)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("scan", "examples/clean.tf", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("scan", "examples", "--format", "xml")
        self.assertEqual(proc.returncode, 2)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_path_exits_two(self):
        proc = run_cli("scan", "examples/does-not-exist.tf")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("tfguard: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_empty_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no .tf files found", proc.stderr)

    def test_parse_error_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.tf"
            path.write_text('resource "a" "b" {\n  x = "oops\n}\n', encoding="utf-8")
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("tfguard: error:", proc.stderr)
        self.assertIn("unterminated string", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_invalid_utf8_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.tf"
            path.write_bytes(b"\xff\xfe\x00bad")
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not valid UTF-8 text", proc.stderr)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("S3 bucket ACL is public", proc.stdout)
        self.assertIn("Fix:", proc.stdout)

    def test_rules_command_has_16_fix_lines(self):
        proc = run_cli("rules")
        self.assertEqual(proc.stdout.count("Fix:"), 16)


if __name__ == "__main__":
    unittest.main()
