"""Shared finding types, severity ordering, and file-walking utilities."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "data",
}


@dataclass
class Finding:
    """Normalized security finding produced by deterministic pre-analyzers."""

    domain: str          # owasp | docker | kernel | triage
    rule_id: str         # e.g. OWASP-A03-SQLI, DOCK-001, KRN-SYSCTL-01, CISA-KEV
    severity: str        # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: str
    file_path: str
    line: int
    evidence: str
    recommendation: str
    cwe: str = ""
    owasp: str = ""
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity.upper(), 99),
            f.file_path,
            f.line,
            f.rule_id,
        ),
    )


def iter_files(target: Path, extensions: set[str] | None = None) -> Iterable[Path]:
    """Yield files under target while skipping large vendor/data directories."""
    if target.is_file():
        if extensions is None or target.suffix.lower() in extensions:
            yield target
        return

    for path in sorted(target.rglob("*")):
        if not path.is_file() or path.name.endswith(".sentinel.bak"):
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if extensions is None or path.suffix.lower() in extensions:
            yield path


def format_findings_markdown(findings: list[Finding]) -> str:
    """Format deterministic findings into concise Markdown for reports and LLM prompts."""
    if not findings:
        return "No deterministic rule matches triggered."

    lines = ["| Severity | Rule | Location | CWE/OWASP | Finding |", "|---|---|---|---|---|"]
    for f in sort_findings(findings):
        tag = f.cwe or f.owasp or "-"
        loc = f"`{f.file_path}:{f.line}`" if f.line else f"`{f.file_path}`"
        title = f.title.replace("|", "/")
        lines.append(f"| {f.severity} | `{f.rule_id}` | {loc} | {tag} | {title} |")
    return "\n".join(lines)
