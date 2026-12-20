"""Terraform file loading, directory scanning and orchestration."""

from __future__ import annotations

from pathlib import Path

from .hcl import parse_hcl
from .models import LoadedFile, ScanResult, TfError
from .rules import evaluate_configuration


def load_file(path: Path, label: str | None = None) -> LoadedFile:
    """Read and parse one Terraform file."""
    label = label or path.as_posix()
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise TfError(f"{label}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise TfError(f"{label}: cannot read file: {exc.strerror or exc}") from exc
    return LoadedFile(label=label, blocks=parse_hcl(text, label))


def scan_path(path: str | Path) -> ScanResult:
    """Scan one .tf file or every ``*.tf`` file under a directory."""
    root = Path(path)
    if not root.exists():
        raise TfError(f"{root}: no such file or directory")

    if root.is_dir():
        files = sorted(
            (candidate for candidate in root.rglob("*.tf") if candidate.is_file()),
            key=lambda candidate: candidate.as_posix(),
        )
        if not files:
            raise TfError(f"{root}: no .tf files found")
        is_directory = True
    else:
        files = [root]
        is_directory = False

    loaded = [load_file(file_path) for file_path in files]
    findings = evaluate_configuration(
        loaded, is_directory=is_directory, root_label=root.as_posix()
    )
    return ScanResult(files_scanned=len(files), findings=findings)
