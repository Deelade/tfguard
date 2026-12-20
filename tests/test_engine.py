"""Tests for file loading and directory scanning."""

import tempfile
import unittest
from pathlib import Path

from tfguard.engine import load_file, scan_path
from tfguard.models import TfError

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"

PUBLIC_S3 = 'resource "aws_s3_bucket" "uploads" {\n  bucket = "x"\n  acl = "public-read"\n}\n'


class ScanPathTests(unittest.TestCase):
    def test_clean_example_single_file(self):
        result = scan_path(EXAMPLES / "clean.tf")
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.findings, ())
        self.assertEqual(result.summary(), {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    def test_examples_directory_counts(self):
        result = scan_path(EXAMPLES)
        self.assertEqual(result.files_scanned, 4)
        self.assertEqual(result.summary(), {"total": 15, "critical": 5, "high": 4, "medium": 2, "low": 4})

    def test_examples_directory_includes_cloudtrail_rule(self):
        ids = [f.rule_id for f in scan_path(EXAMPLES).findings]
        self.assertEqual(ids.count("TF-014"), 1)

    def test_public_s3_single_file_counts(self):
        result = scan_path(EXAMPLES / "public-s3.tf")
        self.assertEqual(result.summary(), {"total": 4, "critical": 1, "high": 0, "medium": 2, "low": 1})

    def test_single_file_scan_has_no_directory_rule(self):
        result = scan_path(EXAMPLES / "public-s3.tf")
        self.assertNotIn("TF-014", [f.rule_id for f in result.findings])

    def test_unencrypted_single_file_counts(self):
        result = scan_path(EXAMPLES / "unencrypted.tf")
        self.assertEqual(result.summary(), {"total": 5, "critical": 1, "high": 2, "medium": 1, "low": 1})

    def test_wildcard_iam_single_file_counts(self):
        result = scan_path(EXAMPLES / "wildcard-iam.tf")
        self.assertEqual(result.summary(), {"total": 6, "critical": 3, "high": 2, "medium": 0, "low": 1})

    def test_directory_scan_is_recursive_and_sorted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "b.tf").write_text('resource "aws_kms_key" "b" {\n  deletion_window_in_days = 30\n}\n', encoding="utf-8")
            sub = root / "sub"
            sub.mkdir()
            (sub / "a.tf").write_text(PUBLIC_S3, encoding="utf-8")
            (root / "notes.txt").write_text("ignored", encoding="utf-8")
            result = scan_path(root)
        self.assertEqual(result.files_scanned, 2)
        files = {f.file for f in result.findings}
        self.assertTrue(any(f.endswith("sub/a.tf") for f in files))
        self.assertFalse(any(f.endswith("notes.txt") for f in files))

    def test_directory_scan_finds_cloudtrail_in_other_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bucket.tf").write_text(PUBLIC_S3, encoding="utf-8")
            (root / "trail.tf").write_text('resource "aws_cloudtrail" "main" {\n  name = "main"\n}\n', encoding="utf-8")
            result = scan_path(root)
        self.assertNotIn("TF-014", [f.rule_id for f in result.findings])

    def test_directory_scan_without_cloudtrail_adds_tf014(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bucket.tf").write_text(PUBLIC_S3, encoding="utf-8")
            result = scan_path(root)
        tf014 = [f for f in result.findings if f.rule_id == "TF-014"]
        self.assertEqual(len(tf014), 1)
        self.assertEqual(tf014[0].line, 1)
        self.assertEqual(tf014[0].resource_type, "")
        self.assertEqual(tf014[0].evidence, {"files_scanned": 1})

    def test_explicit_non_tf_file_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "main.tf.txt"
            path.write_text(PUBLIC_S3, encoding="utf-8")
            result = scan_path(path)
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.summary()["total"], 4)

    def test_findings_sorted_by_severity_then_file_then_line(self):
        result = scan_path(EXAMPLES)
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        keys = [(-rank[f.severity], f.file, f.line, f.rule_id, f.resource_type, f.resource_name) for f in result.findings]
        self.assertEqual(keys, sorted(keys))

    def test_load_file_labels_custom(self):
        loaded = load_file(EXAMPLES / "public-s3.tf", "custom.tf")
        self.assertEqual(loaded.label, "custom.tf")
        self.assertEqual(loaded.blocks[0].kind, "resource")


class ScanErrorTests(unittest.TestCase):
    def test_missing_path_raises(self):
        with self.assertRaises(TfError) as ctx:
            scan_path(EXAMPLES / "nope.tf")
        self.assertIn("no such file or directory", str(ctx.exception))

    def test_empty_directory_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TfError) as ctx:
                scan_path(tmp)
        self.assertIn("no .tf files found", str(ctx.exception))

    def test_directory_without_tf_files_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "readme.txt").write_text("hi", encoding="utf-8")
            with self.assertRaises(TfError) as ctx:
                scan_path(tmp)
        self.assertIn("no .tf files found", str(ctx.exception))

    def test_invalid_utf8_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.tf"
            path.write_bytes(b"\xff\xfe\x00bad")
            with self.assertRaises(TfError) as ctx:
                scan_path(path)
        self.assertIn("not valid UTF-8 text", str(ctx.exception))

    def test_parse_error_names_file_and_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "good.tf").write_text(PUBLIC_S3, encoding="utf-8")
            (root / "broken.tf").write_text('resource "a" "b" {\n  x = "oops\n}\n', encoding="utf-8")
            with self.assertRaises(TfError) as ctx:
                scan_path(root)
        message = str(ctx.exception)
        self.assertIn("broken.tf:2: unterminated string", message)


if __name__ == "__main__":
    unittest.main()
