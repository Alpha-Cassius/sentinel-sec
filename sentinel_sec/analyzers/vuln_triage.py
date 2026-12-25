"""Air-gapped vulnerability triage analyzer backed by local CISA KEV, FIRST EPSS, MITRE CWE, and OSV."""

from __future__ import annotations

import re
from pathlib import Path

from sentinel_sec.analyzers.common import Finding, sort_findings
from sentinel_sec.analyzers.deps_osv import scan_dependencies_offline
from sentinel_sec.config import KB_DB_PATH
from sentinel_sec.rag.store import KnowledgeStore

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
MANIFEST_NAMES = {"package.json", "package-lock.json", "poetry.lock", "go.mod", "cargo.toml"}


def triage_text(text: str, source_label: str = "input", db_path: Path = KB_DB_PATH) -> tuple[list[Finding], dict]:
    """Extract CVE/CWE identifiers and enrich offline from CISA KEV, FIRST EPSS, and MITRE CWE."""
    cves = sorted({m.upper() for m in CVE_RE.findall(text)})
    cwes = sorted({m.upper() for m in CWE_RE.findall(text)})

    findings: list[Finding] = []
    kev_hits: list[dict] = []
    epss_hits: dict[str, dict] = {}
    cwe_hits: list[dict] = []

    src_path = Path(source_label)
    if src_path.exists() and src_path.is_file():
        lname = src_path.name.lower()
        if lname in MANIFEST_NAMES or (lname.startswith("requirements") and lname.endswith(".txt")):
            findings.extend(scan_dependencies_offline(src_path, db_path=db_path))

    store: KnowledgeStore | None = KnowledgeStore(db_path) if db_path.exists() else None
    try:
        for cve in cves:
            kev = store.lookup_kev(cve) if store else None
            epss = store.lookup_epss(cve) if store else None
            if epss:
                epss_hits[cve] = epss

            epss_str = (
                f"EPSS={epss['epss']:.2%} (p{epss['percentile']*100:.1f})"
                if epss
                else "EPSS=N/A"
            )

            if kev:
                kev_hits.append(kev)
                ransomware = kev.get("ransomware_use", "Unknown")
                cwe_list = kev.get("cwes") or []
                for c in cwe_list:
                    if c not in cwes:
                        cwes.append(c)
                findings.append(
                    Finding(
                        domain="triage",
                        rule_id="CISA-KEV-ACTIVE",
                        severity="CRITICAL",
                        title=f"{cve} is in CISA Known Exploited Vulnerabilities ({kev['vendor']} {kev['product']})",
                        file_path=source_label,
                        line=1,
                        evidence=f"{epss_str} | Added {kev['date_added']} | Due {kev['due_date']} | Ransomware: {ransomware}",
                        recommendation=kev.get("required_action") or "Patch immediately per vendor advisory or isolate affected service.",
                        cwe=", ".join(cwe_list),
                    )
                )
            else:
                if epss and epss["epss"] >= 0.5:
                    sev = "HIGH"
                elif epss and epss["epss"] >= 0.1:
                    sev = "MEDIUM"
                else:
                    sev = "LOW" if epss else "MEDIUM"
                findings.append(
                    Finding(
                        domain="triage",
                        rule_id="CVE-EPSS-TRIAGE",
                        severity=sev,
                        title=f"{cve} ({epss_str}, not in offline CISA KEV snapshot)",
                        file_path=source_label,
                        line=1,
                        evidence=f"Exploit prediction: {epss_str}",
                        recommendation="Verify affected component reachability, exploit prerequisites, and vendor patch availability.",
                    )
                )

        for cwe in cwes:
            info = store.lookup_cwe(cwe) if store else None
            if info:
                cwe_hits.append(info)
    finally:
        if store:
            store.close()

    return sort_findings(findings), {
        "cves": cves,
        "cwes": cwes,
        "kev_hits": kev_hits,
        "epss_hits": epss_hits,
        "cwe_hits": cwe_hits,
    }
