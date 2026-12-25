"""Run an offline head-to-head capability & speed benchmark of sentinel-sec."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinel_sec.analyzers.docker_sandbox import analyze_dockerfile, generate_hardened_dockerfile
from sentinel_sec.analyzers.kernel_hardening import analyze_kconfig, analyze_sysctl
from sentinel_sec.analyzers.owasp import analyze_code_path
from sentinel_sec.analyzers.vuln_triage import triage_text
from sentinel_sec.rag.store import KnowledgeStore

FIXTURES = ROOT / "tests" / "fixtures"


def main() -> None:
    t0 = time.perf_counter()

    # 1. Inter-procedural taint & OWASP precision
    taint_findings = analyze_code_path(FIXTURES / "taint_app.py")
    vuln_findings = analyze_code_path(FIXTURES / "vuln_app.py")

    # 2. Deterministic Dockerfile hardening & self-verification
    raw_df = (FIXTURES / "Dockerfile.insecure").read_text(encoding="utf-8")
    df_before = analyze_dockerfile(FIXTURES / "Dockerfile.insecure", raw_df)
    hardened_df = generate_hardened_dockerfile(raw_df)
    df_after = analyze_dockerfile(Path("hardened.Dockerfile"), hardened_df)

    # 3. Kernel sysctl + kconfig audit
    sysctl_findings, sysctl_patch = analyze_sysctl(FIXTURES / "sysctl.insecure.conf")
    kcfg_findings = analyze_kconfig(FIXTURES / "kernel.insecure.config")

    # 4. Global Offline OSV + KEV + EPSS triage
    req_findings, _ = triage_text(
        (FIXTURES / "requirements.vuln.txt").read_text(encoding="utf-8"),
        source_label=str(FIXTURES / "requirements.vuln.txt"),
    )
    adv_findings, adv_meta = triage_text(
        (FIXTURES / "cve_advisory.txt").read_text(encoding="utf-8"),
        source_label=str(FIXTURES / "cve_advisory.txt"),
    )

    store = KnowledgeStore()
    try:
        kb = store.stats()
    finally:
        store.close()

    elapsed = round(time.perf_counter() - t0, 3)
    report = {
        "benchmark_seconds": elapsed,
        "knowledge_base": kb,
        "results": {
            "taint_app_findings": len(taint_findings),
            "vuln_app_findings": len(vuln_findings),
            "dockerfile_before_crit_high": sum(1 for f in df_before if f.severity in {"CRITICAL", "HIGH"}),
            "dockerfile_after_hardening_crit_high": sum(1 for f in df_after if f.severity in {"CRITICAL", "HIGH"}),
            "sysctl_findings": len(sysctl_findings),
            "sysctl_patch_lines": len(sysctl_patch.splitlines()),
            "kconfig_findings": len(kcfg_findings),
            "requirements_osv_findings": len(req_findings),
            "advisory_kev_hits": len(adv_meta["kev_hits"]),
            "advisory_epss_scores": adv_meta["epss_hits"],
        },
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
