"""Tests for the text, JSON and SARIF renderers."""

import json
import unittest

from tfguard.formats import (
    FORMATS,
    SARIF_LEVELS,
    build_report,
    build_sarif,
    format_json,
    format_rules_text,
    format_sarif,
    format_text,
    render,
)
from tfguard.models import Finding, ScanResult
from tfguard.rules import RULES, RULES_BY_ID

RULE_IDS = [rule.id for rule in RULES]


def sample_finding(rule_id="TF-001", file="examples/public-s3.tf", line=4, rtype="aws_s3_bucket", rname="uploads"):
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        line=line,
        resource_type=rtype,
        resource_name=rname,
        title=rule.title,
        detail="Example detail.",
        remediation=rule.remediation,
        evidence={"acl": "public-read"},
    )


class TextFormatTests(unittest.TestCase):
    def test_clean_text_report(self):
        text = format_text(ScanResult(files_scanned=1, findings=()))
        self.assertIn("tfguard 1.0.0: scanned 1 file, 0 findings", text)
        self.assertIn("No findings.", text)

    def test_plural_files(self):
        text = format_text(ScanResult(files_scanned=4, findings=()))
        self.assertIn("scanned 4 files", text)

    def test_finding_block_contains_location_detail_evidence_fix(self):
        text = format_text(ScanResult(files_scanned=1, findings=(sample_finding(),)))
        self.assertIn("[CRITICAL] TF-001 S3 bucket ACL is public - examples/public-s3.tf:4 (aws_s3_bucket.uploads)", text)
        self.assertIn("Example detail.", text)
        self.assertIn('Evidence: acl=public-read', text)
        self.assertIn("Fix:", text)

    def test_non_string_evidence_is_json_encoded(self):
        finding = Finding(
            rule_id="TF-005", severity="critical", file="f.tf", line=2, resource_type="aws_security_group",
            resource_name="g", title="t", detail="d", remediation="r",
            evidence={"cidr_blocks": ["0.0.0.0/0"], "ports": [22]},
        )
        text = format_text(ScanResult(files_scanned=1, findings=(finding,)))
        self.assertIn('cidr_blocks=["0.0.0.0/0"]', text)
        self.assertIn("ports=[22]", text)

    def test_directory_finding_location_without_resource(self):
        finding = Finding(
            rule_id="TF-014", severity="low", file="examples", line=1, resource_type="", resource_name="",
            title="t", detail="d", remediation="r", evidence={"files_scanned": 4},
        )
        text = format_text(ScanResult(files_scanned=4, findings=(finding,)))
        self.assertIn("examples:1\n", text)
        self.assertNotIn("examples:1 (", text)

    def test_summary_counts_severities(self):
        findings = (sample_finding("TF-001"), sample_finding("TF-004", line=2), sample_finding("TF-003", line=3))
        text = format_text(ScanResult(files_scanned=1, findings=findings))
        self.assertIn("3 findings (critical 1, high 0, medium 1, low 1)", text)


class JsonFormatTests(unittest.TestCase):
    def test_report_structure(self):
        report = build_report(ScanResult(files_scanned=2, findings=(sample_finding(),)))
        self.assertEqual(report["tool"], "tfguard")
        self.assertEqual(report["version"], "1.0.0")
        self.assertEqual(report["files_scanned"], 2)
        self.assertEqual(report["summary"], {"total": 1, "critical": 1, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(len(report["findings"]), 1)

    def test_finding_dict_fields(self):
        report = build_report(ScanResult(files_scanned=1, findings=(sample_finding(),)))
        item = report["findings"][0]
        self.assertEqual(item["rule_id"], "TF-001")
        self.assertEqual(item["severity"], "critical")
        self.assertEqual(item["file"], "examples/public-s3.tf")
        self.assertEqual(item["line"], 4)
        self.assertEqual(item["resource_type"], "aws_s3_bucket")
        self.assertEqual(item["resource_name"], "uploads")
        self.assertEqual(item["title"], "S3 bucket ACL is public")
        self.assertEqual(item["remediation"], RULES_BY_ID["TF-001"].remediation)
        self.assertEqual(item["evidence"], {"acl": "public-read"})

    def test_format_json_is_valid_json_with_newline(self):
        text = format_json(ScanResult(files_scanned=1, findings=()))
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(json.loads(text)["summary"]["total"], 0)

    def test_empty_json_summary(self):
        report = build_report(ScanResult(files_scanned=0, findings=()))
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(report["findings"], [])


class SarifFormatTests(unittest.TestCase):
    def test_sarif_header(self):
        log = build_sarif(ScanResult(files_scanned=1, findings=()))
        self.assertEqual(log["version"], "2.1.0")
        self.assertIn("sarif-2.1.0.json", log["$schema"])
        self.assertEqual(log["runs"][0]["tool"]["driver"]["name"], "tfguard")
        self.assertEqual(log["runs"][0]["tool"]["driver"]["version"], "1.0.0")
        self.assertEqual(log["runs"][0]["tool"]["driver"]["informationUri"], "https://github.com/Deelade/tfguard")

    def test_sarif_lists_every_rule(self):
        log = build_sarif(ScanResult(files_scanned=1, findings=()))
        rules = log["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), len(RULES))
        self.assertEqual([r["id"] for r in rules], RULE_IDS)
        self.assertEqual(len(RULES), 16)

    def test_sarif_rule_metadata(self):
        log = build_sarif(ScanResult(files_scanned=1, findings=()))
        rule = log["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["shortDescription"]["text"], "S3 bucket ACL is public")
        self.assertEqual(rule["defaultConfiguration"]["level"], "error")
        self.assertEqual(rule["properties"]["severity"], "critical")
        self.assertEqual(rule["properties"]["security-severity"], "9.1")
        self.assertEqual(rule["properties"]["tags"], ["cloud", "s3", "public-access"])
        self.assertIn("Fix:", rule["help"]["text"])

    def test_sarif_levels_match_severity(self):
        for rule in RULES:
            self.assertIn(rule.severity, SARIF_LEVELS)
        self.assertEqual(SARIF_LEVELS["critical"], "error")
        self.assertEqual(SARIF_LEVELS["high"], "error")
        self.assertEqual(SARIF_LEVELS["medium"], "warning")
        self.assertEqual(SARIF_LEVELS["low"], "note")

    def test_sarif_result_mapping(self):
        log = build_sarif(ScanResult(files_scanned=1, findings=(sample_finding(),)))
        result = log["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "TF-001")
        self.assertEqual(result["ruleIndex"], 0)
        self.assertEqual(result["level"], "error")
        self.assertIn("S3 bucket ACL is public", result["message"]["text"])
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "examples/public-s3.tf")
        self.assertEqual(location["region"]["startLine"], 4)
        self.assertEqual(result["properties"]["resource_type"], "aws_s3_bucket")
        self.assertEqual(result["properties"]["resource_name"], "uploads")
        self.assertEqual(result["properties"]["evidence"], {"acl": "public-read"})

    def test_sarif_rule_index_matches_catalog_position(self):
        log = build_sarif(ScanResult(files_scanned=1, findings=(sample_finding("TF-016"),)))
        result = log["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "TF-016")
        self.assertEqual(result["ruleIndex"], RULE_IDS.index("TF-016"))

    def test_sarif_low_level_is_note(self):
        finding = sample_finding("TF-014", file="examples", line=1, rtype="", rname="")
        log = build_sarif(ScanResult(files_scanned=1, findings=(finding,)))
        self.assertEqual(log["runs"][0]["results"][0]["level"], "note")

    def test_sarif_start_line_minimum_one(self):
        finding = sample_finding()
        object.__setattr__(finding, "line", 0)
        log = build_sarif(ScanResult(files_scanned=1, findings=(finding,)))
        self.assertEqual(log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_format_sarif_is_valid_json(self):
        text = format_sarif(ScanResult(files_scanned=1, findings=()))
        self.assertEqual(json.loads(text)["runs"][0]["results"], [])


class RendererAndRulesTextTests(unittest.TestCase):
    def test_formats_tuple(self):
        self.assertEqual(FORMATS, ("text", "json", "sarif"))

    def test_render_selects_text(self):
        self.assertTrue(render(ScanResult(files_scanned=1, findings=()), "text").startswith("tfguard 1.0.0"))

    def test_render_selects_json(self):
        self.assertEqual(json.loads(render(ScanResult(files_scanned=1, findings=()), "json"))["tool"], "tfguard")

    def test_render_selects_sarif(self):
        self.assertEqual(json.loads(render(ScanResult(files_scanned=1, findings=()), "sarif"))["version"], "2.1.0")

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(ScanResult(files_scanned=1, findings=()), "xml")

    def test_rules_text_lists_every_rule_once(self):
        text = format_rules_text()
        for rule_id in RULE_IDS:
            self.assertEqual(text.count(rule_id), 1, rule_id)

    def test_rules_text_contains_description_and_fix(self):
        text = format_rules_text()
        self.assertIn("S3 bucket ACL is public", text)
        self.assertIn("Fix:", text)
        self.assertEqual(text.count("Fix:"), len(RULES))


if __name__ == "__main__":
    unittest.main()
