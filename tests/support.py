"""Shared helpers for the tfguard test suite."""

from tfguard.hcl import parse_hcl
from tfguard.models import LoadedFile
from tfguard.rules import evaluate_configuration


def findings_for(text, label="main.tf"):
    """Evaluate one HCL text as a single-file scan."""
    loaded = [LoadedFile(label, parse_hcl(text, label))]
    return evaluate_configuration(loaded, is_directory=False, root_label=label)


def findings_for_files(files, is_directory=True, root_label="config"):
    """Evaluate a mapping of label -> HCL text as one configuration."""
    loaded = [LoadedFile(label, parse_hcl(text, label)) for label, text in files.items()]
    return evaluate_configuration(loaded, is_directory=is_directory, root_label=root_label)


def ids(findings):
    """Return the rule IDs of findings in order."""
    return [finding.rule_id for finding in findings]


def ids_for(text):
    return ids(findings_for(text))


def by_id(findings, rule_id):
    return [finding for finding in findings if finding.rule_id == rule_id]
