"""Detection rules and evaluation for tfguard."""

from __future__ import annotations

import re

from .hcl import attr_bool, attr_number, attr_string, attr_string_list, literal_string
from .models import (
    SEVERITY_RANK,
    Attribute,
    Block,
    Finding,
    LoadedFile,
    Rule,
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="TF-001",
        title="S3 bucket ACL is public",
        severity="critical",
        description=(
            "An S3 bucket or bucket ACL resource sets acl to public-read or "
            "public-read-write, which exposes the bucket to anonymous internet access."
        ),
        remediation=(
            "Set acl = \"private\" and manage public access through bucket policies "
            "only when the data is meant to be public."
        ),
        security_severity="9.1",
        tags=("cloud", "s3", "public-access"),
    ),
    Rule(
        id="TF-002",
        title="S3 bucket has no public access block",
        severity="medium",
        description=(
            "The configuration creates an S3 bucket but never defines an "
            "aws_s3_bucket_public_access_block resource."
        ),
        remediation=(
            "Add an aws_s3_bucket_public_access_block resource with block_public_acls, "
            "block_public_policy, ignore_public_acls and restrict_public_buckets set to true."
        ),
        security_severity="6.0",
        tags=("cloud", "s3", "public-access"),
    ),
    Rule(
        id="TF-003",
        title="S3 bucket versioning is not enabled",
        severity="low",
        description=(
            "The S3 bucket has no versioning block with enabled = true and no "
            "aws_s3_bucket_versioning resource with status Enabled."
        ),
        remediation=(
            "Enable versioning with a versioning { enabled = true } block or an "
            "aws_s3_bucket_versioning resource so overwritten and deleted objects can be recovered."
        ),
        security_severity="3.0",
        tags=("cloud", "s3", "recovery"),
    ),
    Rule(
        id="TF-004",
        title="S3 bucket has no server-side encryption",
        severity="medium",
        description=(
            "The S3 bucket has no server_side_encryption_configuration block and no "
            "aws_s3_bucket_server_side_encryption_configuration resource."
        ),
        remediation=(
            "Enable default encryption with server_side_encryption_configuration "
            "(for example AES256 or aws:kms)."
        ),
        security_severity="6.0",
        tags=("cloud", "s3", "encryption"),
    ),
    Rule(
        id="TF-005",
        title="Security group exposes SSH or RDP to the internet",
        severity="critical",
        description=(
            "A security group ingress rule allows 0.0.0.0/0 (or ::/0) to port 22 or "
            "3389, exposing remote administration to the whole internet."
        ),
        remediation=(
            "Restrict port 22 and 3389 to a trusted CIDR range, use a VPN or bastion "
            "host, and prefer Session Manager over open SSH or RDP."
        ),
        security_severity="9.3",
        tags=("network", "security-group", "exposure"),
    ),
    Rule(
        id="TF-006",
        title="Security group allows all protocols from the internet",
        severity="critical",
        description=(
            "A security group ingress rule uses protocol \"-1\" with an internet-wide "
            "CIDR block, which allows every port and protocol."
        ),
        remediation=(
            "Replace protocol \"-1\" with the exact protocol and port range required, "
            "and limit cidr_blocks to trusted networks."
        ),
        security_severity="9.5",
        tags=("network", "security-group", "exposure"),
    ),
    Rule(
        id="TF-007",
        title="Security group ingress is open to the internet",
        severity="high",
        description=(
            "A security group ingress rule allows 0.0.0.0/0 (or ::/0) on ports other "
            "than the SSH and RDP ports."
        ),
        remediation=(
            "Limit cidr_blocks to the networks that need access; use an internet-facing "
            "load balancer for public services instead of open instance ports."
        ),
        security_severity="8.0",
        tags=("network", "security-group", "exposure"),
    ),
    Rule(
        id="TF-008",
        title="Security group egress is unrestricted",
        severity="low",
        description=(
            "A security group egress rule allows all protocols or all ports to "
            "0.0.0.0/0 (or ::/0)."
        ),
        remediation=(
            "Scope egress to the protocols, ports and destination CIDRs the workload "
            "really needs to reach."
        ),
        security_severity="3.5",
        tags=("network", "security-group", "egress"),
    ),
    Rule(
        id="TF-009",
        title="EBS volume is not encrypted",
        severity="high",
        description="An aws_ebs_volume resource sets encrypted = false or omits encrypted.",
        remediation="Set encrypted = true on the volume, or enable EBS encryption by default in the account.",
        security_severity="7.5",
        tags=("cloud", "ebs", "encryption"),
    ),
    Rule(
        id="TF-010",
        title="RDS storage is not encrypted",
        severity="high",
        description="An aws_db_instance resource sets storage_encrypted = false or omits it.",
        remediation="Set storage_encrypted = true and choose an encrypted KMS key for the database.",
        security_severity="7.8",
        tags=("cloud", "rds", "encryption"),
    ),
    Rule(
        id="TF-011",
        title="RDS instance is publicly accessible",
        severity="critical",
        description="An aws_db_instance resource sets publicly_accessible = true.",
        remediation=(
            "Set publicly_accessible = false and place the database in private subnets "
            "behind a security group that only allows application hosts."
        ),
        security_severity="9.4",
        tags=("cloud", "rds", "exposure"),
    ),
    Rule(
        id="TF-012",
        title="RDS automated backups are disabled",
        severity="low",
        description=(
            "An aws_db_instance resource sets backup_retention_period = 0 or omits "
            "backup_retention_period, which disables automated backups."
        ),
        remediation="Set backup_retention_period to 7 days or more for production databases.",
        security_severity="3.0",
        tags=("cloud", "rds", "recovery"),
    ),
    Rule(
        id="TF-013",
        title="IAM policy grants wildcard action or resource",
        severity="high",
        description=(
            "An IAM policy resource grants Action \"*\" or Resource \"*\" in a "
            "jsonencode or heredoc policy document."
        ),
        remediation=(
            "List the exact actions the workload needs and scope Resource to specific ARNs."
        ),
        security_severity="8.0",
        tags=("cloud", "iam", "wildcard"),
    ),
    Rule(
        id="TF-014",
        title="CloudTrail is not defined in this configuration",
        severity="low",
        description=(
            "A directory scan found no aws_cloudtrail resource in any scanned file."
        ),
        remediation=(
            "Define an aws_cloudtrail resource with multi-region trails and log file "
            "validation, or confirm the trail is managed elsewhere."
        ),
        security_severity="3.2",
        tags=("cloud", "cloudtrail", "logging"),
    ),
    Rule(
        id="TF-015",
        title="KMS key deletion window is shorter than 7 days",
        severity="medium",
        description=(
            "An aws_kms_key resource sets deletion_window_in_days below 7, which leaves "
            "little time to recover a key deleted by mistake."
        ),
        remediation="Set deletion_window_in_days to at least 7 (30 is the Terraform default).",
        security_severity="5.5",
        tags=("cloud", "kms", "recovery"),
    ),
    Rule(
        id="TF-016",
        title="Hardcoded secret in literal value",
        severity="critical",
        description=(
            "A resource attribute or variable default with a secret-like name holds a "
            "literal string value. The value is redacted from reports."
        ),
        remediation=(
            "Remove the literal value, rotate the secret, and read it from a secrets "
            "manager or an input variable with no default."
        ),
        security_severity="9.0",
        tags=("cloud", "secrets", "credentials"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}

PUBLIC_ACLS = frozenset({"public-read", "public-read-write"})
IAM_POLICY_RESOURCES = frozenset(
    {
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
    }
)
WORLD_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
SSH_RDP_PORTS = (22, 3389)

SECRET_KEYWORDS = ("password", "passwd", "secret", "token", "api_key", "apikey")
SECRET_EXCLUDE_SUFFIXES = (
    "_arn",
    "_id",
    "_ids",
    "_name",
    "_names",
    "_file",
    "_path",
    "_paths",
    "_ref",
    "_url",
    "_uri",
    "_type",
    "_endpoint",
    "_prefix",
    "_policy",
    "_policies",
    "_length",
    "_expiry",
    "_ttl",
    "_header",
)

_ACTION_WILDCARD = re.compile(
    r'(?<![A-Za-z])["\']?Action["\']?\s*[:=]\s*(?:\[\s*)?["\']\*["\']', re.I
)
_RESOURCE_WILDCARD = re.compile(
    r'(?<![A-Za-z])["\']?Resource["\']?\s*[:=]\s*(?:\[\s*)?["\']\*["\']', re.I
)


def _finding(
    rule_id: str,
    file: str,
    line: int,
    detail: str,
    evidence: dict[str, object],
    resource_type: str = "",
    resource_name: str = "",
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        line=line,
        resource_type=resource_type,
        resource_name=resource_name,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=dict(evidence),
    )


# ------------------------------------------------------------------ facts


def build_facts(loaded: list[LoadedFile]) -> dict[str, bool]:
    """Collect configuration-wide facts used by cross-resource rules."""
    facts = {
        "public_access_block": False,
        "bucket_versioning": False,
        "bucket_sse": False,
        "cloudtrail": False,
    }
    for loaded_file in loaded:
        for block in loaded_file.blocks:
            if block.kind != "resource" or not block.labels:
                continue
            rtype = block.labels[0]
            if rtype == "aws_s3_bucket_public_access_block":
                facts["public_access_block"] = True
            elif rtype == "aws_s3_bucket_versioning":
                for child in block.blocks:
                    if child.kind != "versioning_configuration":
                        continue
                    status = child.attributes.get("status")
                    if status is not None and (attr_string(status) or "").lower() == "enabled":
                        facts["bucket_versioning"] = True
            elif rtype == "aws_s3_bucket_server_side_encryption_configuration":
                facts["bucket_sse"] = True
            elif rtype == "aws_cloudtrail":
                facts["cloudtrail"] = True
    return facts


# ------------------------------------------------------------------ network helpers


def _open_cidrs(attrs: dict[str, Attribute]) -> list[str]:
    found: list[str] = []
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        attr = attrs.get(key)
        if attr is None:
            continue
        values = attr_string_list(attr)
        if not values:
            continue
        for value in values:
            if value in WORLD_CIDRS and value not in found:
                found.append(value)
    return found


def _ingress_findings(
    file: str,
    line: int,
    attrs: dict[str, Attribute],
    resource_type: str,
    resource_name: str,
) -> list[Finding]:
    cidrs = _open_cidrs(attrs)
    if not cidrs:
        return []
    proto_attr = attrs.get("protocol")
    proto = attr_string(proto_attr) if proto_attr is not None else None
    from_attr = attrs.get("from_port")
    to_attr = attrs.get("to_port")
    from_port = attr_number(from_attr) if from_attr is not None else None
    to_port = attr_number(to_attr) if to_attr is not None else None
    evidence: dict[str, object] = {
        "cidr_blocks": cidrs,
        "protocol": proto,
        "from_port": from_port,
        "to_port": to_port,
    }
    if proto == "-1":
        return [
            _finding(
                "TF-006",
                file,
                line,
                f"Allows every protocol from the internet ({', '.join(cidrs)}).",
                evidence,
                resource_type,
                resource_name,
            )
        ]
    if from_port is None or to_port is None or from_port > to_port:
        return []
    all_ports = (from_port == 0 and to_port == 0) or (
        from_port <= 0 and to_port >= 65535
    )

    def covers(port: int) -> bool:
        return all_ports or (from_port <= port <= to_port)

    out: list[Finding] = []
    exposed = [port for port in SSH_RDP_PORTS if covers(port)]
    if exposed:
        port_evidence = dict(evidence)
        port_evidence["ports"] = exposed
        out.append(
            _finding(
                "TF-005",
                file,
                line,
                f"Allows internet access to port(s) {', '.join(str(p) for p in exposed)} "
                f"(SSH/RDP) from {', '.join(cidrs)}.",
                port_evidence,
                resource_type,
                resource_name,
            )
        )
    covers_other = (
        all_ports or to_port > from_port or int(from_port) not in SSH_RDP_PORTS
    )
    if covers_other:
        out.append(
            _finding(
                "TF-007",
                file,
                line,
                f"Allows internet ingress on port range {int(from_port)}-{int(to_port)} "
                f"from {', '.join(cidrs)}.",
                evidence,
                resource_type,
                resource_name,
            )
        )
    return out


def _egress_findings(
    file: str,
    line: int,
    attrs: dict[str, Attribute],
    resource_type: str,
    resource_name: str,
) -> list[Finding]:
    cidrs = _open_cidrs(attrs)
    if not cidrs:
        return []
    proto_attr = attrs.get("protocol")
    proto = attr_string(proto_attr) if proto_attr is not None else None
    from_attr = attrs.get("from_port")
    to_attr = attrs.get("to_port")
    from_port = attr_number(from_attr) if from_attr is not None else None
    to_port = attr_number(to_attr) if to_attr is not None else None
    all_ports = (
        from_port is not None
        and to_port is not None
        and ((from_port == 0 and to_port == 0) or (from_port <= 0 and to_port >= 65535))
    )
    if proto != "-1" and not all_ports:
        return []
    evidence: dict[str, object] = {
        "cidr_blocks": cidrs,
        "protocol": proto,
        "from_port": from_port,
        "to_port": to_port,
    }
    return [
        _finding(
            "TF-008",
            file,
            line,
            f"Allows unrestricted egress to the internet ({', '.join(cidrs)}, "
            f"protocol {proto}).",
            evidence,
            resource_type,
            resource_name,
        )
    ]


# ------------------------------------------------------------------ secrets


def _is_secret_name(name: str) -> bool:
    low = name.lower()
    if not any(keyword in low for keyword in SECRET_KEYWORDS):
        return False
    return not any(low.endswith(suffix) for suffix in SECRET_EXCLUDE_SUFFIXES)


def _literal_secret(attr: Attribute) -> str | None:
    value = literal_string(attr)
    if value is None:
        return None
    if not value.strip():
        return None
    if "${" in value:
        return None
    return value


def _scan_secret_attributes(
    file: str,
    block: Block,
    resource_type: str,
    resource_name: str,
    out: list[Finding],
) -> None:
    for attr in block.attributes.values():
        if not _is_secret_name(attr.name):
            continue
        value = _literal_secret(attr)
        if value is None:
            continue
        out.append(
            _finding(
                "TF-016",
                file,
                attr.line,
                f"Attribute {attr.name!r} holds a literal secret "
                f"({len(value)} characters; value redacted).",
                {"attribute": attr.name, "length": len(value), "value": "<redacted>"},
                resource_type,
                resource_name,
            )
        )
    for child in block.blocks:
        _scan_secret_attributes(file, child, resource_type, resource_name, out)


# ------------------------------------------------------------------ resources


def _evaluate_resource(
    file: str,
    block: Block,
    rtype: str,
    rname: str,
    facts: dict[str, bool],
    out: list[Finding],
) -> None:
    attrs = block.attributes

    if rtype == "aws_s3_bucket":
        acl_attr = attrs.get("acl")
        acl = attr_string(acl_attr) if acl_attr is not None else None
        if acl is not None and acl.lower() in PUBLIC_ACLS:
            out.append(
                _finding(
                    "TF-001",
                    file,
                    acl_attr.line,
                    f"Bucket ACL is {acl!r}, which exposes the bucket publicly.",
                    {"acl": acl},
                    rtype,
                    rname,
                )
            )
        if not facts["public_access_block"]:
            out.append(
                _finding(
                    "TF-002",
                    file,
                    block.line,
                    "No aws_s3_bucket_public_access_block resource exists in this "
                    "configuration.",
                    {"public_access_block": "missing"},
                    rtype,
                    rname,
                )
            )
        versioning_ok = facts["bucket_versioning"]
        if not versioning_ok:
            for child in block.blocks:
                if child.kind != "versioning":
                    continue
                enabled = child.attributes.get("enabled")
                if enabled is not None and attr_bool(enabled) is True:
                    versioning_ok = True
        if not versioning_ok:
            out.append(
                _finding(
                    "TF-003",
                    file,
                    block.line,
                    "Bucket versioning is not enabled in this configuration.",
                    {"versioning": "disabled or missing"},
                    rtype,
                    rname,
                )
            )
        sse_ok = facts["bucket_sse"] or any(
            child.kind == "server_side_encryption_configuration"
            for child in block.blocks
        )
        if not sse_ok:
            out.append(
                _finding(
                    "TF-004",
                    file,
                    block.line,
                    "No server-side encryption configuration is set for this bucket.",
                    {"server_side_encryption": "missing"},
                    rtype,
                    rname,
                )
            )
    elif rtype == "aws_s3_bucket_acl":
        acl_attr = attrs.get("acl")
        acl = attr_string(acl_attr) if acl_attr is not None else None
        if acl is not None and acl.lower() in PUBLIC_ACLS:
            out.append(
                _finding(
                    "TF-001",
                    file,
                    acl_attr.line,
                    f"Bucket ACL is {acl!r}, which exposes the bucket publicly.",
                    {"acl": acl},
                    rtype,
                    rname,
                )
            )
    elif rtype == "aws_security_group":
        for child in block.blocks:
            if child.kind == "ingress":
                out.extend(
                    _ingress_findings(file, child.line, child.attributes, rtype, rname)
                )
            elif child.kind == "egress":
                out.extend(
                    _egress_findings(file, child.line, child.attributes, rtype, rname)
                )
    elif rtype == "aws_security_group_rule":
        type_attr = attrs.get("type")
        direction = attr_string(type_attr) if type_attr is not None else None
        if direction == "ingress":
            out.extend(_ingress_findings(file, block.line, attrs, rtype, rname))
        elif direction == "egress":
            out.extend(_egress_findings(file, block.line, attrs, rtype, rname))
    elif rtype == "aws_ebs_volume":
        enc = attrs.get("encrypted")
        if enc is None:
            out.append(
                _finding(
                    "TF-009",
                    file,
                    block.line,
                    "EBS volume does not set encrypted = true.",
                    {"encrypted": "missing"},
                    rtype,
                    rname,
                )
            )
        elif attr_bool(enc) is False:
            out.append(
                _finding(
                    "TF-009",
                    file,
                    enc.line,
                    "EBS volume sets encrypted = false.",
                    {"encrypted": False},
                    rtype,
                    rname,
                )
            )
    elif rtype == "aws_db_instance":
        enc = attrs.get("storage_encrypted")
        if enc is None or attr_bool(enc) is False:
            line = enc.line if enc is not None else block.line
            out.append(
                _finding(
                    "TF-010",
                    file,
                    line,
                    "RDS storage encryption is not enabled.",
                    {
                        "storage_encrypted": attr_bool(enc)
                        if enc is not None
                        else "missing"
                    },
                    rtype,
                    rname,
                )
            )
        pub = attrs.get("publicly_accessible")
        if pub is not None and attr_bool(pub) is True:
            out.append(
                _finding(
                    "TF-011",
                    file,
                    pub.line,
                    "RDS instance sets publicly_accessible = true.",
                    {"publicly_accessible": True},
                    rtype,
                    rname,
                )
            )
        backup = attrs.get("backup_retention_period")
        if backup is None:
            out.append(
                _finding(
                    "TF-012",
                    file,
                    block.line,
                    "RDS instance does not set backup_retention_period.",
                    {"backup_retention_period": "missing"},
                    rtype,
                    rname,
                )
            )
        else:
            num = attr_number(backup)
            if num is not None and num <= 0:
                out.append(
                    _finding(
                        "TF-012",
                        file,
                        backup.line,
                        "RDS automated backups are disabled "
                        "(backup_retention_period = 0).",
                        {"backup_retention_period": num},
                        rtype,
                        rname,
                    )
                )
    elif rtype in IAM_POLICY_RESOURCES:
        policy = attrs.get("policy")
        if policy is not None:
            raw = policy.raw.replace('\\"', '"')
            wild_action = bool(_ACTION_WILDCARD.search(raw))
            wild_resource = bool(_RESOURCE_WILDCARD.search(raw))
            if wild_action or wild_resource:
                parts: list[str] = []
                if wild_action:
                    parts.append("Action")
                if wild_resource:
                    parts.append("Resource")
                out.append(
                    _finding(
                        "TF-013",
                        file,
                        policy.line,
                        "IAM policy grants wildcard "
                        + " and ".join(parts)
                        + ' ("*").',
                        {
                            "wildcard_action": wild_action,
                            "wildcard_resource": wild_resource,
                        },
                        rtype,
                        rname,
                    )
                )
    elif rtype == "aws_kms_key":
        window = attrs.get("deletion_window_in_days")
        if window is not None:
            num = attr_number(window)
            if num is not None and num < 7:
                out.append(
                    _finding(
                        "TF-015",
                        file,
                        window.line,
                        f"KMS key deletion window is {num} day(s); use at least 7.",
                        {"deletion_window_in_days": num},
                        rtype,
                        rname,
                    )
                )


def evaluate_configuration(
    loaded: list[LoadedFile], is_directory: bool, root_label: str
) -> tuple[Finding, ...]:
    """Evaluate every loaded file and return findings in report order."""
    facts = build_facts(loaded)
    findings: list[Finding] = []

    for loaded_file in loaded:
        file = loaded_file.label
        for block in loaded_file.blocks:
            if block.kind == "resource":
                if len(block.labels) >= 2:
                    rtype, rname = block.labels[0], block.labels[1]
                elif len(block.labels) == 1:
                    rtype, rname = block.labels[0], ""
                else:
                    continue
                _evaluate_resource(file, block, rtype, rname, facts, findings)
                _scan_secret_attributes(file, block, rtype, rname, findings)
            elif block.kind == "variable":
                vname = block.labels[0] if block.labels else ""
                default_attr = block.attributes.get("default")
                if default_attr is not None and _is_secret_name(vname):
                    value = _literal_secret(default_attr)
                    if value is not None:
                        findings.append(
                            _finding(
                                "TF-016",
                                file,
                                default_attr.line,
                                f"Variable {vname!r} has a literal default secret "
                                f"({len(value)} characters; value redacted).",
                                {
                                    "variable": vname,
                                    "attribute": "default",
                                    "length": len(value),
                                    "value": "<redacted>",
                                },
                                "variable",
                                vname,
                            )
                        )
                _scan_secret_attributes(file, block, "variable", vname, findings)
            else:
                _scan_secret_attributes(
                    file,
                    block,
                    block.kind,
                    block.labels[0] if block.labels else "",
                    findings,
                )

    if is_directory and not facts["cloudtrail"]:
        findings.append(
            _finding(
                "TF-014",
                root_label,
                1,
                f"No aws_cloudtrail resource was found in this configuration "
                f"({len(loaded)} file(s) scanned).",
                {"files_scanned": len(loaded)},
            )
        )

    findings.sort(
        key=lambda f: (
            -SEVERITY_RANK[f.severity],
            f.file,
            f.line,
            f.rule_id,
            f.resource_type,
            f.resource_name,
        )
    )
    return tuple(findings)
