"""Tests for every tfguard detection rule."""

import json
import unittest

from tests.support import by_id, findings_for, findings_for_files, ids, ids_for

PUBLIC_S3 = 'resource "aws_s3_bucket" "uploads" {\n  bucket = "x"\n  acl = "public-read"\n}\n'


def sg(*blocks):
    body = "\n\n".join(blocks)
    return f'resource "aws_security_group" "g" {{\n  name = "g"\n\n{body}\n}}\n'


def ingress(from_port, to_port, protocol='"tcp"', cidr='["0.0.0.0/0"]'):
    return (
        "  ingress {\n"
        f"    from_port   = {from_port}\n"
        f"    to_port     = {to_port}\n"
        f"    protocol    = {protocol}\n"
        f"    cidr_blocks = {cidr}\n"
        "  }"
    )


def egress(from_port, to_port, protocol='"tcp"', cidr='["0.0.0.0/0"]'):
    return ingress(from_port, to_port, protocol, cidr).replace("ingress", "egress", 1)


def sg_rule(direction='"ingress"', from_port=22, to_port=22, protocol='"tcp"', cidr='["0.0.0.0/0"]'):
    return (
        'resource "aws_security_group_rule" "r" {\n'
        f"  type              = {direction}\n"
        f"  from_port         = {from_port}\n"
        f"  to_port           = {to_port}\n"
        f"  protocol          = {protocol}\n"
        f"  cidr_blocks       = {cidr}\n"
        "}\n"
    )


class S3RuleTests(unittest.TestCase):
    def test_tf001_public_read(self):
        findings = by_id(findings_for(PUBLIC_S3), "TF-001")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].line, 3)
        self.assertEqual(findings[0].evidence, {"acl": "public-read"})

    def test_tf001_public_read_write(self):
        text = 'resource "aws_s3_bucket" "b" {\n  acl = "public-read-write"\n}\n'
        self.assertIn("TF-001", ids_for(text))

    def test_tf001_case_insensitive(self):
        text = 'resource "aws_s3_bucket" "b" {\n  acl = "PUBLIC-READ"\n}\n'
        self.assertIn("TF-001", ids_for(text))

    def test_tf001_private_acl_is_clean(self):
        text = 'resource "aws_s3_bucket" "b" {\n  acl = "private"\n}\n'
        self.assertNotIn("TF-001", ids_for(text))

    def test_tf001_missing_acl_is_clean(self):
        text = 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
        self.assertNotIn("TF-001", ids_for(text))

    def test_tf001_bucket_acl_resource(self):
        text = 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read-write"\n}\n'
        findings = by_id(findings_for(text), "TF-001")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].resource_type, "aws_s3_bucket_acl")
        self.assertEqual(findings[0].resource_name, "a")

    def test_tf001_bucket_acl_resource_private_is_clean(self):
        text = 'resource "aws_s3_bucket_acl" "a" {\n  acl = "private"\n}\n'
        self.assertEqual(ids_for(text), [])

    def test_tf002_bucket_without_public_access_block(self):
        findings = by_id(findings_for(PUBLIC_S3), "TF-002")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].evidence, {"public_access_block": "missing"})

    def test_tf002_satisfied_in_same_file(self):
        text = PUBLIC_S3 + '\nresource "aws_s3_bucket_public_access_block" "b" {\n  bucket = "x"\n}\n'
        self.assertNotIn("TF-002", ids_for(text))

    def test_tf002_satisfied_in_other_file(self):
        findings = findings_for_files(
            {
                "bucket.tf": PUBLIC_S3,
                "pab.tf": 'resource "aws_s3_bucket_public_access_block" "b" {\n  bucket = "x"\n}\n',
            }
        )
        self.assertNotIn("TF-002", ids(findings))

    def test_tf002_not_raised_without_buckets(self):
        findings = findings_for('resource "aws_kms_key" "k" {\n  deletion_window_in_days = 30\n}\n')
        self.assertEqual(ids(findings), [])

    def test_tf003_missing_versioning(self):
        findings = by_id(findings_for(PUBLIC_S3), "TF-003")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")

    def test_tf003_nested_versioning_enabled(self):
        text = PUBLIC_S3[:-2] + "\n  versioning {\n    enabled = true\n  }\n}\n"
        self.assertNotIn("TF-003", ids_for(text))

    def test_tf003_nested_versioning_disabled(self):
        text = PUBLIC_S3[:-2] + "\n  versioning {\n    enabled = false\n  }\n}\n"
        self.assertIn("TF-003", ids_for(text))

    def test_tf003_separate_versioning_resource_enabled(self):
        text = PUBLIC_S3 + (
            '\nresource "aws_s3_bucket_versioning" "v" {\n  bucket = "x"\n'
            '  versioning_configuration {\n    status = "Enabled"\n  }\n}\n'
        )
        self.assertNotIn("TF-003", ids_for(text))

    def test_tf003_separate_versioning_resource_suspended(self):
        text = PUBLIC_S3 + (
            '\nresource "aws_s3_bucket_versioning" "v" {\n  bucket = "x"\n'
            '  versioning_configuration {\n    status = "Suspended"\n  }\n}\n'
        )
        self.assertIn("TF-003", ids_for(text))

    def test_tf004_missing_encryption(self):
        findings = by_id(findings_for(PUBLIC_S3), "TF-004")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    def test_tf004_nested_encryption_block(self):
        text = PUBLIC_S3[:-2] + (
            "\n  server_side_encryption_configuration {\n    rule {\n"
            '      apply_server_side_encryption_by_default {\n        sse_algorithm = "AES256"\n'
            "      }\n    }\n  }\n}\n"
        )
        self.assertNotIn("TF-004", ids_for(text))

    def test_tf004_separate_encryption_resource(self):
        text = PUBLIC_S3 + '\nresource "aws_s3_bucket_server_side_encryption_configuration" "e" {\n  bucket = "x"\n}\n'
        self.assertNotIn("TF-004", ids_for(text))


class SecurityGroupRuleTests(unittest.TestCase):
    def test_tf005_ssh_open(self):
        findings = by_id(findings_for(sg(ingress(22, 22))), "TF-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].evidence["ports"], [22])

    def test_tf005_rdp_open(self):
        findings = by_id(findings_for(sg(ingress(3389, 3389))), "TF-005")
        self.assertEqual(findings[0].evidence["ports"], [3389])

    def test_tf005_ipv6_world(self):
        text = 'resource "aws_security_group" "g" {\n  ingress {\n    from_port        = 22\n    to_port          = 22\n    protocol         = "tcp"\n    ipv6_cidr_blocks = ["::/0"]\n  }\n}\n'
        self.assertIn("TF-005", ids_for(text))

    def test_tf005_range_covering_ssh_and_other_ports(self):
        result = ids_for(sg(ingress(20, 25)))
        self.assertIn("TF-005", result)
        self.assertIn("TF-007", result)

    def test_tf005_all_ports_range(self):
        result = ids_for(sg(ingress(0, 65535)))
        self.assertIn("TF-005", result)
        self.assertIn("TF-007", result)

    def test_tf005_zero_to_zero_tcp(self):
        result = ids_for(sg(ingress(0, 0)))
        self.assertIn("TF-005", result)
        self.assertIn("TF-007", result)

    def test_tf005_private_cidr_is_clean(self):
        self.assertEqual(ids_for(sg(ingress(22, 22, cidr='["10.0.0.0/8"]'))), [])

    def test_tf005_not_raised_for_protocol_minus_one(self):
        result = ids_for(sg(ingress(0, 0, protocol='"-1"')))
        self.assertEqual(result, ["TF-006"])

    def test_tf005_security_group_rule_ingress(self):
        findings = by_id(findings_for(sg_rule()), "TF-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].resource_type, "aws_security_group_rule")

    def test_tf005_mixed_cidr_list(self):
        result = ids_for(sg(ingress(22, 22, cidr='["10.0.0.0/8", "0.0.0.0/0"]')))
        self.assertIn("TF-005", result)

    def test_tf006_all_protocols_open(self):
        findings = by_id(findings_for(sg(ingress(0, 0, protocol='"-1"'))), "TF-006")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].evidence["protocol"], "-1")

    def test_tf006_ipv6_all_protocols(self):
        text = 'resource "aws_security_group" "g" {\n  ingress {\n    from_port        = 0\n    to_port          = 0\n    protocol         = "-1"\n    ipv6_cidr_blocks = ["::/0"]\n  }\n}\n'
        self.assertIn("TF-006", ids_for(text))

    def test_tf006_private_cidr_is_clean(self):
        self.assertEqual(ids_for(sg(ingress(0, 0, protocol='"-1"', cidr='["172.16.0.0/12"]'))), [])

    def test_tf006_security_group_rule_ingress(self):
        text = sg_rule(protocol='"-1"', from_port=0, to_port=0)
        self.assertIn("TF-006", ids_for(text))

    def test_tf007_http_open(self):
        findings = by_id(findings_for(sg(ingress(80, 80))), "TF-007")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    def test_tf007_udp_open(self):
        self.assertIn("TF-007", ids_for(sg(ingress(53, 53, protocol='"udp"'))))

    def test_tf007_exact_ssh_port_does_not_trigger(self):
        self.assertNotIn("TF-007", ids_for(sg(ingress(22, 22))))

    def test_tf007_private_http_is_clean(self):
        self.assertEqual(ids_for(sg(ingress(80, 80, cidr='["192.168.0.0/16"]'))), [])

    def test_tf007_half_open_cidr_is_clean(self):
        self.assertEqual(ids_for(sg(ingress(80, 80, cidr='["0.0.0.0/1"]'))), [])

    def test_tf007_missing_protocol_still_flags_port(self):
        text = 'resource "aws_security_group" "g" {\n  ingress {\n    from_port   = 80\n    to_port     = 80\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
        self.assertEqual(ids_for(text), ["TF-007"])

    def test_tf007_missing_ports_skips(self):
        text = 'resource "aws_security_group" "g" {\n  ingress {\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
        self.assertEqual(ids_for(text), [])

    def test_tf007_inverted_range_skips(self):
        self.assertEqual(ids_for(sg(ingress(90, 80))), [])

    def test_tf007_security_group_rule_ingress(self):
        text = sg_rule(from_port=443, to_port=443)
        self.assertEqual(ids_for(text), ["TF-007"])

    def test_tf008_egress_all_protocols(self):
        findings = by_id(findings_for(sg(egress(0, 0, protocol='"-1"'))), "TF-008")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")

    def test_tf008_egress_full_range(self):
        self.assertEqual(ids_for(sg(egress(0, 65535))), ["TF-008"])

    def test_tf008_egress_zero_to_zero(self):
        self.assertEqual(ids_for(sg(egress(0, 0))), ["TF-008"])

    def test_tf008_egress_443_is_clean(self):
        self.assertEqual(ids_for(sg(egress(443, 443))), [])

    def test_tf008_egress_private_is_clean(self):
        self.assertEqual(ids_for(sg(egress(0, 0, protocol='"-1"', cidr='["10.0.0.0/8"]'))), [])

    def test_tf008_security_group_rule_egress(self):
        text = sg_rule(direction='"egress"', protocol='"-1"', from_port=0, to_port=0)
        self.assertIn("TF-008", ids_for(text))

    def test_egress_rule_does_not_raise_ingress_rules(self):
        result = ids_for(sg(egress(22, 22)))
        self.assertEqual(result, [])

    def test_rule_without_type_is_ignored(self):
        text = 'resource "aws_security_group_rule" "r" {\n  from_port   = 22\n  to_port     = 22\n  protocol    = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
        self.assertEqual(ids_for(text), [])


class StorageRuleTests(unittest.TestCase):
    def test_tf009_encrypted_false(self):
        findings = by_id(findings_for('resource "aws_ebs_volume" "v" {\n  encrypted = false\n}\n'), "TF-009")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].evidence, {"encrypted": False})

    def test_tf009_encrypted_missing(self):
        findings = by_id(findings_for('resource "aws_ebs_volume" "v" {\n  size = 10\n}\n'), "TF-009")
        self.assertEqual(findings[0].evidence, {"encrypted": "missing"})

    def test_tf009_encrypted_true_is_clean(self):
        self.assertEqual(ids_for('resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n'), [])

    def test_tf009_reference_is_unknown(self):
        self.assertEqual(ids_for('resource "aws_ebs_volume" "v" {\n  encrypted = var.enc\n}\n'), [])

    def _rds(self, body):
        return f'resource "aws_db_instance" "db" {{\n  engine = "postgres"\n{body}\n}}\n'

    def test_tf010_storage_encrypted_false(self):
        text = self._rds("  storage_encrypted = false\n  backup_retention_period = 7")
        findings = by_id(findings_for(text), "TF-010")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence, {"storage_encrypted": False})

    def test_tf010_storage_encrypted_missing(self):
        text = self._rds("  backup_retention_period = 7")
        findings = by_id(findings_for(text), "TF-010")
        self.assertEqual(findings[0].evidence, {"storage_encrypted": "missing"})

    def test_tf010_storage_encrypted_true_is_clean(self):
        text = self._rds("  storage_encrypted = true\n  backup_retention_period = 7")
        self.assertEqual(ids_for(text), [])

    def test_tf010_reference_is_unknown(self):
        text = self._rds("  storage_encrypted = var.enc\n  backup_retention_period = 7")
        self.assertEqual(ids_for(text), [])

    def test_tf011_publicly_accessible_true(self):
        text = self._rds("  storage_encrypted = true\n  backup_retention_period = 7\n  publicly_accessible = true")
        findings = by_id(findings_for(text), "TF-011")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].evidence, {"publicly_accessible": True})

    def test_tf011_publicly_accessible_false_is_clean(self):
        text = self._rds("  storage_encrypted = true\n  backup_retention_period = 7\n  publicly_accessible = false")
        self.assertEqual(ids_for(text), [])

    def test_tf011_publicly_accessible_reference_skips(self):
        text = self._rds("  storage_encrypted = true\n  backup_retention_period = 7\n  publicly_accessible = var.pub")
        self.assertEqual(ids_for(text), [])

    def test_tf012_backup_zero(self):
        text = self._rds("  storage_encrypted = true\n  backup_retention_period = 0")
        findings = by_id(findings_for(text), "TF-012")
        self.assertEqual(findings[0].evidence, {"backup_retention_period": 0})

    def test_tf012_backup_missing(self):
        text = self._rds("  storage_encrypted = true")
        findings = by_id(findings_for(text), "TF-012")
        self.assertEqual(findings[0].evidence, {"backup_retention_period": "missing"})

    def test_tf012_backup_positive_is_clean(self):
        text = self._rds("  storage_encrypted = true\n  backup_retention_period = 14")
        self.assertEqual(ids_for(text), [])

    def test_tf012_backup_reference_skips(self):
        text = self._rds("  storage_encrypted = true\n  backup_retention_period = local.days")
        self.assertEqual(ids_for(text), [])

    def test_tf015_deletion_window_3(self):
        findings = by_id(findings_for('resource "aws_kms_key" "k" {\n  deletion_window_in_days = 3\n}\n'), "TF-015")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].evidence, {"deletion_window_in_days": 3})

    def test_tf015_deletion_window_6(self):
        self.assertIn("TF-015", ids_for('resource "aws_kms_key" "k" {\n  deletion_window_in_days = 6\n}\n'))

    def test_tf015_deletion_window_7_is_clean(self):
        self.assertEqual(ids_for('resource "aws_kms_key" "k" {\n  deletion_window_in_days = 7\n}\n'), [])

    def test_tf015_deletion_window_30_is_clean(self):
        self.assertEqual(ids_for('resource "aws_kms_key" "k" {\n  deletion_window_in_days = 30\n}\n'), [])

    def test_tf015_deletion_window_missing_is_clean(self):
        self.assertEqual(ids_for('resource "aws_kms_key" "k" {\n  description = "x"\n}\n'), [])

    def test_tf015_deletion_window_reference_skips(self):
        self.assertEqual(ids_for('resource "aws_kms_key" "k" {\n  deletion_window_in_days = var.days\n}\n'), [])


class IamPolicyRuleTests(unittest.TestCase):
    def _jsonencode(self, action='"s3:GetObject"', resource='"arn:aws:s3:::b/*"'):
        return (
            'resource "aws_iam_policy" "p" {\n  name = "p"\n  policy = jsonencode({\n'
            '    Version = "2012-10-17"\n    Statement = [{\n      Effect = "Allow"\n'
            f"      Action = {action}\n      Resource = {resource}\n    }}]\n  }})\n}}\n"
        )

    def test_tf013_wildcard_action_and_resource(self):
        findings = by_id(findings_for(self._jsonencode('"*"', '"*"')), "TF-013")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].evidence, {"wildcard_action": True, "wildcard_resource": True})

    def test_tf013_wildcard_action_only(self):
        findings = by_id(findings_for(self._jsonencode('"*"')), "TF-013")
        self.assertEqual(findings[0].evidence, {"wildcard_action": True, "wildcard_resource": False})

    def test_tf013_wildcard_resource_only(self):
        findings = by_id(findings_for(self._jsonencode('"s3:GetObject"', '"*"')), "TF-013")
        self.assertEqual(findings[0].evidence, {"wildcard_action": False, "wildcard_resource": True})

    def test_tf013_wildcard_in_action_list(self):
        self.assertIn("TF-013", ids_for(self._jsonencode('["*"]')))

    def test_tf013_service_star_is_not_flagged(self):
        self.assertEqual(ids_for(self._jsonencode('["s3:*"]')), [])

    def test_tf013_scoped_policy_is_clean(self):
        self.assertEqual(ids_for(self._jsonencode()), [])

    def test_tf013_heredoc_json_quoted_keys(self):
        text = (
            'resource "aws_iam_role_policy" "p" {\n  role = "r"\n  policy = <<EOF\n'
            '{\n  "Version": "2012-10-17",\n  "Statement": [{"Effect": "Allow", '
            '"Action": ["*"], "Resource": ["arn:aws:s3:::b/*"]}]\n}\nEOF\n}\n'
        )
        findings = by_id(findings_for(text), "TF-013")
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].evidence["wildcard_action"])

    def test_tf013_heredoc_spaced_quoted_keys(self):
        text = (
            'resource "aws_iam_user_policy" "p" {\n  user = "u"\n  policy = <<-EOF\n'
            '    {\n      "Action" : "s3:GetObject",\n      "Resource" : "*"\n    }\n  EOF\n}\n'
        )
        findings = by_id(findings_for(text), "TF-013")
        self.assertEqual(findings[0].evidence, {"wildcard_action": False, "wildcard_resource": True})

    def test_tf013_group_policy_type(self):
        text = 'resource "aws_iam_group_policy" "p" {\n  policy = "{\\"Action\\": \\"*\\"}"\n}\n'
        self.assertIn("TF-013", ids_for(text))

    def test_tf013_not_action_does_not_match_action(self):
        text = 'resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Statement = [{ Effect = "Allow", NotAction = "*", Resource = "arn:aws:s3:::b" }]\n  })\n}\n'
        self.assertEqual(ids_for(text), [])

    def test_tf013_not_resource_does_not_match_resource(self):
        text = 'resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Statement = [{ Effect = "Allow", Action = "s3:GetObject", NotResource = "*" }]\n  })\n}\n'
        self.assertEqual(ids_for(text), [])

    def test_tf013_lowercase_action_name(self):
        text = 'resource "aws_iam_policy" "p" {\n  policy = jsonencode({ Statement = [{ action = "*", resource = "arn:aws:s3:::b" }] })\n}\n'
        self.assertIn("TF-013", ids_for(text))

    def test_tf013_resource_without_policy_is_clean(self):
        self.assertEqual(ids_for('resource "aws_iam_policy" "p" {\n  name = "p"\n}\n'), [])


class CloudTrailRuleTests(unittest.TestCase):
    def test_tf014_directory_without_cloudtrail(self):
        findings = by_id(findings_for_files({"a.tf": PUBLIC_S3}, root_label="myconfig"), "TF-014")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].file, "myconfig")
        self.assertEqual(findings[0].line, 1)
        self.assertEqual(findings[0].severity, "low")
        self.assertEqual(findings[0].evidence, {"files_scanned": 1})

    def test_tf014_directory_with_cloudtrail_is_clean(self):
        findings = findings_for_files(
            {"a.tf": PUBLIC_S3, "trail.tf": 'resource "aws_cloudtrail" "t" {\n  name = "t"\n}\n'}
        )
        self.assertNotIn("TF-014", ids(findings))

    def test_tf014_single_file_never_flags(self):
        findings = findings_for(PUBLIC_S3)
        self.assertNotIn("TF-014", ids(findings))

    def test_tf014_single_file_with_cloudtrail(self):
        findings = findings_for('resource "aws_cloudtrail" "t" {\n  name = "t"\n}\n')
        self.assertEqual(ids(findings), [])

    def test_tf014_counts_all_files(self):
        findings = findings_for_files({"a.tf": "x = 1\n", "b.tf": "y = 2\n", "c.tf": "z = 3\n"})
        tf014 = by_id(findings, "TF-014")
        self.assertEqual(tf014[0].evidence, {"files_scanned": 3})


class SecretRuleTests(unittest.TestCase):
    def _secret_findings(self, text):
        return by_id(findings_for(text), "TF-016")

    def test_tf016_password_attribute_literal(self):
        findings = self._secret_findings('resource "aws_db_instance" "db" {\n  password = "hunter2"\n}\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].evidence["value"], "<redacted>")
        self.assertEqual(findings[0].evidence["length"], 7)
        self.assertNotIn("hunter2", json.dumps(findings[0].to_dict()))

    def test_tf016_token_attribute(self):
        findings = self._secret_findings('resource "x_y" "z" {\n  auth_token = "abc123"\n}\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["attribute"], "auth_token")

    def test_tf016_api_key_attribute(self):
        findings = self._secret_findings('resource "x_y" "z" {\n  api_key = "key-123"\n}\n')
        self.assertEqual(len(findings), 1)

    def test_tf016_apikey_attribute(self):
        findings = self._secret_findings('resource "x_y" "z" {\n  apikey = "key-123"\n}\n')
        self.assertEqual(len(findings), 1)

    def test_tf016_passwd_attribute(self):
        findings = self._secret_findings('resource "x_y" "z" {\n  passwd = "pw"\n}\n')
        self.assertEqual(len(findings), 1)

    def test_tf016_client_secret_attribute(self):
        findings = self._secret_findings('resource "x_y" "z" {\n  client_secret = "shh"\n}\n')
        self.assertEqual(len(findings), 1)

    def test_tf016_nested_block_secret(self):
        text = 'resource "x_y" "z" {\n  auth {\n    token = "nested-secret"\n  }\n}\n'
        findings = self._secret_findings(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 3)

    def test_tf016_heredoc_secret(self):
        text = 'resource "x_y" "z" {\n  password = <<EOF\nsupersecret\nEOF\n}\n'
        findings = self._secret_findings(text)
        self.assertEqual(len(findings), 1)

    def test_tf016_variable_default_secret(self):
        text = 'variable "db_password" {\n  type    = string\n  default = "changeme"\n}\n'
        findings = self._secret_findings(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].resource_type, "variable")
        self.assertEqual(findings[0].resource_name, "db_password")
        self.assertEqual(findings[0].evidence["variable"], "db_password")
        self.assertEqual(findings[0].line, 3)

    def test_tf016_variable_default_api_token(self):
        findings = self._secret_findings('variable "api_token" {\n  default = "tok-123"\n}\n')
        self.assertEqual(len(findings), 1)

    def test_tf016_locals_secret(self):
        findings = self._secret_findings('locals {\n  db_password = "local-secret"\n}\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].resource_type, "locals")

    def test_tf016_provider_secret_key(self):
        findings = self._secret_findings('provider "aws" {\n  secret_key = "provider-secret"\n}\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].resource_type, "provider")

    def test_tf016_module_password(self):
        findings = self._secret_findings('module "db" {\n  password = "module-secret"\n}\n')
        self.assertEqual(len(findings), 1)

    def test_tf016_reference_is_clean(self):
        self.assertEqual(self._secret_findings('resource "aws_db_instance" "db" {\n  password = var.db_password\n}\n'), [])

    def test_tf016_interpolation_is_clean(self):
        self.assertEqual(self._secret_findings('resource "aws_db_instance" "db" {\n  password = "${var.db_password}"\n}\n'), [])

    def test_tf016_empty_string_is_clean(self):
        self.assertEqual(self._secret_findings('resource "aws_db_instance" "db" {\n  password = ""\n}\n'), [])

    def test_tf016_whitespace_string_is_clean(self):
        self.assertEqual(self._secret_findings('resource "aws_db_instance" "db" {\n  password = "   "\n}\n'), [])

    def test_tf016_bool_is_not_a_literal_string(self):
        self.assertEqual(self._secret_findings('resource "x_y" "z" {\n  secret_enabled = true\n}\n'), [])

    def test_tf016_secret_arn_is_ignored(self):
        self.assertEqual(self._secret_findings('resource "x_y" "z" {\n  secret_arn = "arn:aws:secretsmanager:us-east-1:1:secret:x"\n}\n'), [])

    def test_tf016_secret_name_is_ignored(self):
        self.assertEqual(self._secret_findings('resource "x_y" "z" {\n  secret_name = "prod/db"\n}\n'), [])

    def test_tf016_secret_id_is_ignored(self):
        self.assertEqual(self._secret_findings('resource "x_y" "z" {\n  secret_id = "abc"\n}\n'), [])

    def test_tf016_password_file_is_ignored(self):
        self.assertEqual(self._secret_findings('resource "x_y" "z" {\n  password_file = "/run/secrets/db"\n}\n'), [])

    def test_tf016_token_url_is_ignored(self):
        self.assertEqual(self._secret_findings('resource "x_y" "z" {\n  token_url = "https://auth.test/token"\n}\n'), [])

    def test_tf016_plain_attribute_is_ignored(self):
        self.assertEqual(self._secret_findings('resource "x_y" "z" {\n  bucket = "my-bucket"\n}\n'), [])

    def test_tf016_variable_without_default_is_clean(self):
        self.assertEqual(self._secret_findings('variable "db_password" {\n  type = string\n}\n'), [])

    def test_tf016_non_secret_variable_default_is_clean(self):
        self.assertEqual(self._secret_findings('variable "region" {\n  default = "us-east-1"\n}\n'), [])

    def test_tf016_uppercase_attribute_name(self):
        findings = self._secret_findings('resource "x_y" "z" {\n  PASSWORD = "shout"\n}\n')
        self.assertEqual(len(findings), 1)


class MixedConfigurationTests(unittest.TestCase):
    def test_clean_configuration_has_no_findings(self):
        text = (
            'resource "aws_s3_bucket" "b" {\n  acl = "private"\n  versioning {\n    enabled = true\n  }\n'
            "  server_side_encryption_configuration {\n    rule {}\n  }\n}\n"
            'resource "aws_s3_bucket_public_access_block" "b" {\n  bucket = "x"\n}\n'
            'resource "aws_security_group" "g" {\n  ingress {\n    from_port = 443\n    to_port = 443\n'
            '    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}\n'
            'resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n'
            'resource "aws_db_instance" "d" {\n  storage_encrypted = true\n  publicly_accessible = false\n'
            "  backup_retention_period = 7\n}\n"
            'resource "aws_kms_key" "k" {\n  deletion_window_in_days = 30\n}\n'
            'resource "aws_iam_policy" "p" {\n  policy = jsonencode({ Statement = [{ Action = "s3:GetObject", Resource = "arn:aws:s3:::b/*" }] })\n}\n'
        )
        self.assertEqual(ids_for(text), [])

    def test_multiple_rules_on_one_bucket(self):
        result = ids_for(PUBLIC_S3)
        self.assertEqual(result, ["TF-001", "TF-002", "TF-004", "TF-003"])

    def test_findings_sorted_by_severity(self):
        result = ids_for(PUBLIC_S3)
        self.assertEqual(result[0], "TF-001")
        self.assertEqual(result[-1], "TF-003")

    def test_finding_fields_are_populated(self):
        finding = by_id(findings_for(PUBLIC_S3), "TF-001")[0]
        self.assertEqual(finding.resource_type, "aws_s3_bucket")
        self.assertEqual(finding.resource_name, "uploads")
        self.assertEqual(finding.title, "S3 bucket ACL is public")
        self.assertTrue(finding.remediation)
        self.assertTrue(finding.detail)


if __name__ == "__main__":
    unittest.main()
