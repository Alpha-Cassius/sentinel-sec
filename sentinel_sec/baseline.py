"""Security posture scoring (0-100 / Grade A+..F) and deterministic baseline regression diffing."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

from sentinel_sec.analyzers.common import Finding, sort_findings

SEVERITY_WEIGHTS = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}


def compute_security_score(findings: list[Finding]) -> dict[str, Any]:
    counts = Counter(f.severity.upper() for f in findings)
    penalty = sum(SEVERITY_WEIGHTS.get(sev, 0) * cnt for sev, cnt in counts.items())
    score = max(0, 100 - penalty)
    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "counts": {
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
        },
    }


def fingerprint_finding(f: Finding, root: Path | None = None) -> str:
    fp = Path(f.file_path)
    if root is not None:
        try:
            rel = fp.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = fp.as_posix()
    else:
        rel = fp.as_posix()
    raw = f"{f.rule_id}|{rel}|{f.evidence.strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def save_baseline(findings: list[Finding], out_path: Path, root: Path | None = None) -> int:
    entries = [
        {
            "fingerprint": fingerprint_finding(f, root),
            "rule_id": f.rule_id,
            "severity": f.severity,
            "file_path": f.file_path,
            "title": f.title,
        }
        for f in sort_findings(findings)
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"fingerprints": entries}, indent=2), encoding="utf-8")
    return len(entries)


def filter_new_regressions(
    findings: list[Finding],
    baseline_path: Path,
    root: Path | None = None,
) -> tuple[list[Finding], int]:
    """Return (new_findings_only, suppressed_baseline_count)."""
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    known = {e["fingerprint"] for e in data.get("fingerprints", []) if "fingerprint" in e}
    new_items: list[Finding] = []
    matched = 0
    for f in findings:
        if fingerprint_finding(f, root) in known:
            matched += 1
        else:
            new_items.append(f)
    return sort_findings(new_items), matched
