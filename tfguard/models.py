"""Data models shared by the tfguard modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class TfError(Exception):
    """Raised when a Terraform file cannot be read, parsed or understood."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class Token:
    """One lexical token with its source line."""

    kind: str
    value: str
    line: int


@dataclass(frozen=True)
class Attribute:
    """One attribute inside a block (name = expression)."""

    name: str
    tokens: tuple[Token, ...]
    raw: str
    line: int


@dataclass(frozen=True)
class Block:
    """One HCL block with labels, attributes and nested blocks."""

    kind: str
    labels: tuple[str, ...]
    attributes: dict[str, Attribute]
    blocks: tuple["Block", ...]
    line: int


@dataclass(frozen=True)
class LoadedFile:
    """One parsed .tf file and the label used in reports."""

    label: str
    blocks: tuple[Block, ...]


@dataclass(frozen=True)
class Finding:
    """One rule hit on one resource, attribute or configuration."""

    rule_id: str
    severity: str
    file: str
    line: int
    resource_type: str
    resource_name: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "resource_type": self.resource_type,
            "resource_name": self.resource_name,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ScanResult:
    """Result of scanning one file or a directory of Terraform files."""

    files_scanned: int
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
