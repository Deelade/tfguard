# TFGuard

[![CI](https://github.com/Deelade/tfguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/tfguard/actions/workflows/ci.yml)

Static security scanner for Terraform (HCL) files. TFGuard parses `.tf` source with a small block parser, checks resources and attributes against 16 rules mapped to stable IDs and severities, and reports them as text, JSON or SARIF 2.1.0 for code scanning. Written in Python 3.10+ with zero external dependencies.

## Why

Terraform mistakes become cloud incidents: a bucket with `acl = "public-read"`, a security group open to `0.0.0.0/0` on port 22, an unencrypted database or a wildcard IAM policy. TFGuard is a fast, offline check you can run in a laptop terminal or a CI job before `terraform apply` reaches an account.

## How it works

1. **Parse** each `.tf` file with a small tokenizer and block parser that understands comments (`#`, `//`, `/* ... */`), quoted strings with escapes, heredocs (`<<EOF` and `<<-EOF`), nested blocks, lists and expressions such as `jsonencode({...})`. Each block and attribute keeps its source line.
2. **Evaluate** resources against the rule catalog. Rules use literal attribute values (strings, booleans, numbers, string lists) and leave unresolved references such as `var.x` alone. A few rules look at the whole scanned configuration (for example, the S3 public access block, versioning, encryption and CloudTrail checks).
3. **Report** findings sorted by severity (critical, high, medium, low), then file, line, rule ID and resource.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m tfguard scan PATH [--format text|json|sarif] [--fail-on critical|high|medium|low] [-o FILE]
python -m tfguard rules
python -m tfguard --version
```

`PATH` can be a single `.tf` file or a directory (searched recursively for `*.tf`, sorted by path). `--min-severity` is accepted as an alias of `--fail-on`.

### Example: scan the bundled configuration

```
$ python -m tfguard scan examples
tfguard 1.0.0: scanned 4 files, 15 findings (critical 5, high 4, medium 2, low 4)

[CRITICAL] TF-001 S3 bucket ACL is public - examples/public-s3.tf:4 (aws_s3_bucket.uploads)
  Bucket ACL is 'public-read', which exposes the bucket publicly.
  Evidence: acl=public-read
  Fix: Set acl = "private" and manage public access through bucket policies only when the data is meant to be public.

[CRITICAL] TF-011 RDS instance is publicly accessible - examples/unencrypted.tf:12 (aws_db_instance.orders)
  RDS instance sets publicly_accessible = true.
  Evidence: publicly_accessible=true
  Fix: Set publicly_accessible = false and place the database in private subnets behind a security group that only allows application hosts.

[CRITICAL] TF-016 Hardcoded secret in literal value - examples/wildcard-iam.tf:4 (variable.db_password)
  Variable 'db_password' has a literal default secret (15 characters; value redacted).
  Evidence: variable=db_password; attribute=default; length=15; value=<redacted>
  Fix: Remove the literal value, rotate the secret, and read it from a secrets manager or an input variable with no default.

[CRITICAL] TF-005 Security group exposes SSH or RDP to the internet - examples/wildcard-iam.tf:10 (aws_security_group.admin)
  Allows internet access to port(s) 22 (SSH/RDP) from 0.0.0.0/0.
  Evidence: cidr_blocks=["0.0.0.0/0"]; protocol=tcp; from_port=22; to_port=22; ports=[22]
  Fix: Restrict port 22 and 3389 to a trusted CIDR range, use a VPN or bastion host, and prefer Session Manager over open SSH or RDP.
...
```

That run exits with code `1` because findings at or above the default `--fail-on high` threshold exist.

In the directory run, the configuration contains `aws_s3_bucket_public_access_block` (in `examples/clean.tf`), so the config-wide check TF-002 does not fire. The directory-only CloudTrail check TF-014 adds one low finding because no example defines `aws_cloudtrail`.

### Bundled examples

| File | What it contains | Findings (single-file scan) |
| --- | --- | --- |
| `examples/clean.tf` | private encrypted bucket with versioning and public access block, scoped security group, encrypted EBS and RDS, 30-day KMS key, scoped IAM policy | 0 |
| `examples/public-s3.tf` | bucket with `acl = "public-read"`, no public access block, versioning or encryption | 4 (1 critical, 2 medium, 1 low) |
| `examples/unencrypted.tf` | unencrypted EBS and RDS, public RDS, backups off, KMS deletion window of 3 days | 5 (1 critical, 2 high, 1 medium, 1 low) |
| `examples/wildcard-iam.tf` | security group with open SSH, open port 8080 and all-protocol ingress, unrestricted egress, wildcard IAM policy, literal password variable default | 6 (3 critical, 2 high, 1 low) |

Scanning the whole `examples` directory gives 4 files and 15 findings: 5 critical, 4 high, 2 medium and 4 low.

### Other formats

```
$ python -m tfguard scan examples --format json
{
  "tool": "tfguard",
  "version": "1.0.0",
  "files_scanned": 4,
  "summary": {
    "total": 15,
    "critical": 5,
    "high": 4,
    "medium": 2,
    "low": 4
  },
  "findings": [...]
}
```

`--format sarif` emits a SARIF 2.1.0 log with rule metadata (title, description, help text, `security-severity`, tags and default level) and one result per finding with file, start line, resource and evidence properties. For `examples/public-s3.tf` it contains 16 rules and 4 results (levels: error, warning, warning, note). Use `-o report.sarif` to write to a file instead of stdout.

Secret values are never printed: TF-016 reports the attribute name and value length, and the evidence uses `value=<redacted>`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, no finding at or above `--fail-on`/`--min-severity` (default `high`) |
| `1` | Scan completed and at least one finding is at or above the threshold |
| `2` | Usage, I/O or parse error (missing path, empty directory, invalid UTF-8, HCL syntax error, bad output path) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| TF-001 | critical | `aws_s3_bucket` or `aws_s3_bucket_acl` with `acl` set to `public-read` or `public-read-write` (case-insensitive) |
| TF-002 | medium | An `aws_s3_bucket` in a configuration that has no `aws_s3_bucket_public_access_block` resource anywhere in the scanned files |
| TF-003 | low | An `aws_s3_bucket` without a `versioning { enabled = true }` block and without an `aws_s3_bucket_versioning` resource whose `versioning_configuration.status` is `Enabled` |
| TF-004 | medium | An `aws_s3_bucket` without a `server_side_encryption_configuration` block and without an `aws_s3_bucket_server_side_encryption_configuration` resource |
| TF-005 | critical | Security group ingress (inline `ingress` block or `aws_security_group_rule` with `type = "ingress"`) open to `0.0.0.0/0` or `::/0` and covering port 22 or 3389 |
| TF-006 | critical | Security group ingress with `protocol = "-1"` open to `0.0.0.0/0` or `::/0` |
| TF-007 | high | Security group ingress open to `0.0.0.0/0` or `::/0` on other ports; also fires with TF-005 when the port range spans more than just SSH or RDP |
| TF-008 | low | Security group egress open to `0.0.0.0/0` or `::/0` with `protocol = "-1"`, `0-0` or `0-65535` |
| TF-009 | high | `aws_ebs_volume` with `encrypted = false` or no `encrypted` attribute |
| TF-010 | high | `aws_db_instance` with `storage_encrypted = false` or no `storage_encrypted` attribute |
| TF-011 | critical | `aws_db_instance` with `publicly_accessible = true` |
| TF-012 | low | `aws_db_instance` with `backup_retention_period = 0` or no `backup_retention_period` attribute |
| TF-013 | high | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy` or `aws_iam_group_policy` whose `policy` attribute (jsonencode, heredoc or string) grants `Action "*"` or `Resource "*"` |
| TF-014 | low | Directory scan only: no `aws_cloudtrail` resource exists in any scanned `.tf` file |
| TF-015 | medium | `aws_kms_key` with `deletion_window_in_days` below 7 |
| TF-016 | critical | Literal string value in a secret-like attribute (`password`, `passwd`, `secret`, `token`, `api_key`, `apikey`; ARN/ID/name/file/path/URL-style suffixes are ignored) or in the `default` of a secret-named variable; value redacted |

Every finding carries the rule ID, severity, file, line, resource type and name, plain detail, evidence and a concrete fix. Each rule fires at most once per resource, attribute or configuration.

## Project layout

```
tfguard/
  __init__.py    version
  __main__.py    python -m tfguard entry point
  models.py      Rule, Token, Attribute, Block, LoadedFile, Finding, ScanResult, TfError
  hcl.py         tokenizer, block parser, attribute helpers
  rules.py       rule catalog, config facts, resource and secret evaluation
  engine.py      file loading, directory scan, orchestration
  formats.py     text, JSON and SARIF 2.1.0 renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (251 tests)
examples/        four sample Terraform files
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 251 tests and covers the tokenizer and parser (comments, escapes, heredocs, nested blocks, line numbers, syntax errors), every rule with positive and negative cases, the attribute helpers, configuration-wide facts across files, finding order, all three output formats, SARIF rule and result mapping, secret redaction and CLI exit codes and thresholds. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Static heuristics on HCL source, not a Terraform plan or policy engine. It does not call AWS, run `terraform`, or resolve variables, locals, modules or data sources. Attributes that are references are treated as unknown and skipped where a literal value is required.
- The HCL parser is a subset: blocks, labels, attributes, strings, heredocs, numbers, booleans, lists and balanced expressions. It does not evaluate expressions or compute values.
- IAM wildcard detection is a regex over the `policy` attribute text. Only full wildcards `"*"` on `Action` or `Resource` are reported; service wildcards such as `s3:*` are not.
- Security group checks cover inline `ingress`/`egress` blocks and `aws_security_group_rule` resources, including `ipv6_cidr_blocks` with `::/0`. `aws_vpc_security_group_ingress_rule` and egress-only resources are not checked.
- The S3 public access block, versioning and encryption checks are configuration-wide: a compliant resource in one file satisfies the check for buckets in other files of the same scan.
- TF-014 only runs for directory scans; a single-file scan cannot know about the rest of the configuration.
- Secret detection is name-based: attributes such as `password`, `token` or `secret` with literal string values, and secret-named variables with literal defaults. It does not scan file contents, user data scripts or non-secret-named attributes such as `value`.
- The rules list is curated. It is not a full CIS or AWS Foundational Security Best Practices benchmark.
- `.tfvars` and `.tf.json` files are not scanned.

## License

MIT. See [LICENSE](LICENSE).
