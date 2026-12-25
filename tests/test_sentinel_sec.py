"""Automated offline verification & superiority benchmark suite for alpha-cassius/sentinel-sec."""

from __future__ import annotations

import os
import unittest
from pathlib import Path

from sentinel_sec.agent import _resolve_sandboxed, format_agent_result, run_agent
from sentinel_sec.analyzers.bug_finder import analyze_app_bugs
from sentinel_sec.analyzers.deps_osv import parse_dependency_manifest, scan_dependencies_offline
from sentinel_sec.analyzers.docker_sandbox import (
    analyze_compose,
    analyze_dockerfile,
    generate_hardened_dockerfile,
    generate_seccomp_profile,
)
from sentinel_sec.analyzers.iac import analyze_github_workflow, analyze_kubernetes_yaml, analyze_terraform
from sentinel_sec.analyzers.kernel_hardening import (
    analyze_kconfig,
    analyze_kernel_cmdline,
    analyze_sysctl,
    analyze_systemd_unit,
    generate_kconfig_fragment,
    generate_systemd_override,
)
from sentinel_sec.analyzers.owasp import analyze_code_path
from sentinel_sec.analyzers.patch_verifier import verify_llm_response_patches
from sentinel_sec.analyzers.secrets import filter_suppressed_findings, scan_secrets
from sentinel_sec.analyzers.taint import analyze_python_taint
from sentinel_sec.analyzers.vuln_triage import triage_text
from sentinel_sec.baseline import compute_security_score, filter_new_regressions, save_baseline
from sentinel_sec.config import KB_DB_PATH, get_airgapped_ollama_host
from sentinel_sec.rag.store import KnowledgeStore
from sentinel_sec.reporter import render_report, render_structured_markdown, to_sarif
from sentinel_sec.skills import learn_skill, remove_skill
from sentinel_sec.sysenv import detect_host_profile
from sentinel_sec.user_prefs import VALID_FORMATS, load_prefs, set_pref

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class TestSentinelSec(unittest.TestCase):
    def test_airgap_rejects_remote_ollama_host(self) -> None:
        old = os.environ.get("OLLAMA_HOST")
        try:
            os.environ["OLLAMA_HOST"] = "https://remote-cloud.example.com:11434"
            with self.assertRaises(RuntimeError):
                get_airgapped_ollama_host()
            os.environ["OLLAMA_HOST"] = "http://127.0.0.1:11434"
            self.assertEqual(get_airgapped_ollama_host(), "http://127.0.0.1:11434")
        finally:
            if old is None:
                os.environ.pop("OLLAMA_HOST", None)
            else:
                os.environ["OLLAMA_HOST"] = old

    def test_interprocedural_taint_and_sanitizer_precision(self) -> None:
        findings = analyze_python_taint(FIXTURES / "taint_app.py")
        rules = {f.rule_id for f in findings}
        self.assertIn("TAINT-SQLI", rules)
        self.assertIn("TAINT-CMDI", rules)
        # Ensure parameterized safe_user() at lines 22-25 is NOT flagged
        safe_lines = {f.line for f in findings if 22 <= f.line <= 26}
        self.assertEqual(safe_lines, set())

    def test_owasp_analyzer_catches_top10_flaws(self) -> None:
        findings = analyze_code_path(FIXTURES / "vuln_app.py")
        rules = {f.rule_id for f in findings}
        self.assertTrue(bool(rules & {"OWASP-A02-SECRET", "SEC-ENTROPY-SECRET"}))
        self.assertIn("OWASP-A03-SQLI", rules)
        self.assertIn("OWASP-A03-CMDI", rules)
        self.assertIn("OWASP-A08-DESER", rules)
        self.assertIn("OWASP-A02-TLS", rules)
        self.assertIn("OWASP-A10-SSRF", rules)

    def test_docker_hardener_produces_clean_dockerfile(self) -> None:
        raw_df = (FIXTURES / "Dockerfile.insecure").read_text(encoding="utf-8")
        df_rules = {f.rule_id for f in analyze_dockerfile(FIXTURES / "Dockerfile.insecure", raw_df)}
        self.assertIn("DOCK-001", df_rules)
        self.assertIn("DOCK-005", df_rules)

        hardened = generate_hardened_dockerfile(raw_df)
        post_findings = analyze_dockerfile(Path("hardened.Dockerfile"), text=hardened)
        serious = [f for f in post_findings if f.severity in {"CRITICAL", "HIGH"}]
        self.assertEqual(serious, [])

        cmp_rules = {f.rule_id for f in analyze_compose(FIXTURES / "docker-compose.insecure.yml")}
        self.assertIn("DOCK-CMP-001", cmp_rules)
        self.assertIn("DOCK-CMP-002", cmp_rules)

    def test_kernel_sysctl_and_kconfig_auditors(self) -> None:
        findings, patch = analyze_sysctl(FIXTURES / "sysctl.insecure.conf")
        self.assertGreaterEqual(len(findings), 10)
        self.assertIn("kernel.kptr_restrict = 2", patch)
        self.assertIn("kernel.unprivileged_bpf_disabled = 1", patch)

        kcfg = analyze_kconfig(FIXTURES / "kernel.insecure.config")
        kcfg_titles = " ".join(f.title for f in kcfg)
        self.assertIn("CONFIG_STRICT_KERNEL_RWX", kcfg_titles)
        self.assertIn("CONFIG_RANDOMIZE_BASE", kcfg_titles)
        self.assertIn("CONFIG_DEVMEM", kcfg_titles)
        frag = generate_kconfig_fragment(kcfg)
        self.assertIn("CONFIG_STRICT_KERNEL_RWX=y", frag)
        self.assertIn("# CONFIG_DEVMEM is not set", frag)

        cmd_findings = analyze_kernel_cmdline(Path("cmdline"), text="root=/dev/sda1 quiet")
        self.assertGreaterEqual(len(cmd_findings), 5)

        sysd_findings = analyze_systemd_unit(Path("app.service"), text="[Service]\nExecStart=/usr/bin/app\n")
        override = generate_systemd_override(sysd_findings)
        self.assertIn("NoNewPrivileges=yes", override)
        self.assertIn("ProtectSystem=strict", override)

    def test_learn_skill_from_offline_markdown_and_remove(self) -> None:
        if not KB_DB_PATH.exists():
            self.skipTest("KB not built yet")
        md_file = FIXTURES / "custom_skill_test.md"
        md_file.write_text(
            "# Zero Trust WireGuard Hardening\n"
            "Enforce persistent keepalives, strict AllowedIPs, and nftables egress lockdown on wg0.\n"
            "Rotate preshared keys every 24h in air-gapped enclave nodes.\n",
            encoding="utf-8",
        )
        try:
            res = learn_skill(str(md_file), "wg-enclave-test", domain="kernel", embed=False)
            self.assertGreaterEqual(res["chunks_indexed"], 1)

            store = KnowledgeStore(KB_DB_PATH)
            try:
                hits = store.search("WireGuard nftables wg0", skill_name="wg-enclave-test", top_k=3)
                self.assertGreater(len(hits), 0)
            finally:
                store.close()

            deleted = remove_skill("wg-enclave-test")
            self.assertGreaterEqual(deleted, 1)
        finally:
            if md_file.exists():
                md_file.unlink()

    def test_app_bug_finder_and_sarif_structured_report(self) -> None:
        bugs = analyze_app_bugs(FIXTURES / "buggy_app.py")
        rules = {f.rule_id for f in bugs}
        self.assertIn("BUG-MUTABLE-DEFAULT", rules)
        self.assertIn("BUG-ASSERT-AUTH", rules)
        self.assertIn("BUG-HTTP-TIMEOUT", rules)
        self.assertIn("BUG-BARE-EXCEPT", rules)
        self.assertIn("BUG-WEAK-PRNG", rules)

        sarif = to_sarif(bugs)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(bugs))

        md = render_structured_markdown("Bug Audit", bugs, [])
        self.assertIn("## Executive Summary", md)
        self.assertIn("## Findings Matrix", md)
        self.assertIn("## Actionable Remediation Cards", md)
        self.assertIn("**Abuse Mechanism:**", md)
        self.assertIn("**Verification:**", md)

    def test_cross_platform_env_and_all_7_output_formats(self) -> None:
        prof = detect_host_profile()
        self.assertIn(prof.os_family, {"windows", "linux", "macos", "android", "bsd", "unknown"})
        self.assertTrue(len(prof.hardening_focus) >= 1)

        bugs = analyze_app_bugs(FIXTURES / "buggy_app.py")
        for fmt in VALID_FORMATS:
            rendered = render_report(fmt, "Format Test", bugs, [], host_profile=prof.to_dict())
            self.assertGreater(len(rendered), 20, f"Empty output for format={fmt}")
            if fmt == "html":
                self.assertIn("<html", rendered)
            elif fmt == "csv":
                self.assertIn("severity,domain,rule_id", rendered)

        tmp_prefs = FIXTURES / ".tmp_prefs.json"
        try:
            updated = set_pref("format", "json", path=tmp_prefs)
            self.assertEqual(updated["default_format"], "json")
            self.assertEqual(load_prefs(tmp_prefs)["default_format"], "json")
        finally:
            if tmp_prefs.exists():
                tmp_prefs.unlink()

    def test_autonomous_agent_react_loop_sandbox_and_verified_patch(self) -> None:
        import shutil

        sandbox = FIXTURES / ".tmp_agent_ws"
        if sandbox.exists():
            shutil.rmtree(sandbox)
        sandbox.mkdir(parents=True)
        try:
            shutil.copy2(FIXTURES / "Dockerfile.insecure", sandbox / "Dockerfile")

            # Verify sandbox path jail blocks directory escape and .git access
            with self.assertRaises(ValueError):
                _resolve_sandboxed(sandbox, "../vuln_app.py")
            with self.assertRaises(ValueError):
                _resolve_sandboxed(sandbox, ".git/config")

            # Scripted multi-step ReAct sequence testing scan -> harden -> re-scan -> finish
            plan = iter([
                {"thought": "List workspace files", "tool": "list_files", "args": {"subpath": "."}},
                {"thought": "Scan workspace", "tool": "scan_workspace", "args": {"subpath": "."}},
                {"thought": "Harden Dockerfile", "tool": "harden_dockerfile", "args": {"path": "Dockerfile", "write": True}},
                {"thought": "Re-scan after fix", "tool": "scan_workspace", "args": {"subpath": "."}},
                {
                    "thought": "Complete audit",
                    "tool": "finish",
                    "args": {"summary": "Hardened Dockerfile cleanly.", "recommendations": ["Pin base image digest"]},
                },
            ])
            res = run_agent(sandbox, apply_changes=True, max_steps=6, decision_fn=lambda _: next(plan))
            self.assertEqual(res.steps_taken, 5)
            self.assertEqual(len(res.applied_patches), 1)
            self.assertTrue((sandbox / "Dockerfile.sentinel.bak").exists())
            serious_after = [f for f in res.findings_after if f["severity"] in {"CRITICAL", "HIGH"}]
            self.assertEqual(serious_after, [])
            self.assertIn("Applied & Verified Patches", format_agent_result(res, "md"))
            self.assertIn('"steps_taken": 5', format_agent_result(res, "json"))
        finally:
            if sandbox.exists():
                shutil.rmtree(sandbox)

    def test_precision_secrets_and_inline_suppression(self) -> None:
        sec_file = FIXTURES / ".tmp_secrets_test.py"
        sec_file.write_text(
            'AWS_ID = "AKIA1234567890ABCDEF"\n'
            'GH_PAT = "ghp_1234567890abcdef1234567890abcdef1234"\n'
            'IGNORED_KEY = "AKIAZZZZZZZZZZZZZZZZ"  # sentinel-sec: ignore\n'
            'API_KEY = "REPLACE_WITH_YOUR_KEY_HERE"\n',
            encoding="utf-8",
        )
        try:
            hits = scan_secrets(sec_file)
            rules = {f.rule_id for f in hits}
            self.assertIn("SEC-AWS-KEY", rules)
            self.assertIn("SEC-GH-PAT", rules)
            self.assertEqual(len(hits), 2)
            kept = filter_suppressed_findings(hits, FIXTURES)
            self.assertEqual(len(kept), 2)
        finally:
            if sec_file.exists():
                sec_file.unlink()

    def test_iac_kubernetes_github_actions_and_terraform(self) -> None:
        k8s = analyze_kubernetes_yaml(
            Path("deploy.yaml"),
            text=(
                "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
                "      hostNetwork: true\n      containers:\n        - name: web\n"
                "          securityContext:\n            privileged: true\n"
            ),
        )
        k8s_rules = {f.rule_id for f in k8s}
        self.assertIn("K8S-HOST-NET", k8s_rules)
        self.assertIn("K8S-PRIVILEGED", k8s_rules)

        gha = analyze_github_workflow(
            Path(".github/workflows/ci.yml"),
            text=(
                "on: pull_request_target\njobs:\n  build:\n    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "      - run: echo ${{ github.event.issue.title }}\n"
            ),
        )
        gha_rules = {f.rule_id for f in gha}
        self.assertIn("GHA-SCRIPT-INJECTION", gha_rules)
        self.assertIn("GHA-UNPINNED-ACTION", gha_rules)

        tf = analyze_terraform(
            Path("main.tf"),
            text='acl = "public-read"\ncidr_blocks = ["0.0.0.0/0"]\nencrypted = false\n',
        )
        tf_rules = {f.rule_id for f in tf}
        self.assertIn("TF-PUBLIC-BUCKET", tf_rules)
        self.assertIn("TF-OPEN-CIDR", tf_rules)
        self.assertIn("TF-UNENCRYPTED", tf_rules)

    def test_lockfile_parsing_baseline_diff_score_and_seccomp(self) -> None:
        lock_file = FIXTURES / "package-lock.json"
        lock_file.write_text(
            '{"packages": {"node_modules/lodash": {"version": "4.17.15"}}}',
            encoding="utf-8",
        )
        try:
            deps = parse_dependency_manifest(lock_file)
            self.assertEqual(deps, [("npm", "lodash", "4.17.15", 1)])
        finally:
            if lock_file.exists():
                lock_file.unlink()

        bugs = analyze_app_bugs(FIXTURES / "buggy_app.py")
        posture = compute_security_score(bugs)
        self.assertLess(posture["score"], 100)
        self.assertIn(posture["grade"], {"A+", "A", "B", "C", "D", "F"})

        bl_file = FIXTURES / ".tmp_baseline.json"
        try:
            save_baseline(bugs, bl_file, root=FIXTURES)
            new_only, matched = filter_new_regressions(bugs, bl_file, root=FIXTURES)
            self.assertEqual(new_only, [])
            self.assertEqual(matched, len(bugs))
        finally:
            if bl_file.exists():
                bl_file.unlink()

        seccomp = generate_seccomp_profile()
        self.assertEqual(seccomp["defaultAction"], "SCMP_ACT_ERRNO")
        blocked = seccomp["syscalls"][1]["names"]
        self.assertIn("ptrace", blocked)
        self.assertIn("io_uring_setup", blocked)

    def test_closed_loop_patch_verifier_catches_bad_llm_fixes(self) -> None:
        bad_llm = (
            "```dockerfile\n"
            "FROM python:latest\n"
            "ENV API_SECRET=12345678\n"
            "RUN chmod 777 /app\n"
            "```\n"
            "```ini\n"
            "kernel.kptr_restrict = 1\n"
            "```"
        )
        checks = verify_llm_response_patches(bad_llm)
        self.assertEqual(len(checks), 2)
        self.assertFalse(checks[0].passed)
        self.assertFalse(checks[1].passed)

    def test_global_offline_kev_epss_osv_and_rag(self) -> None:
        if not KB_DB_PATH.exists():
            self.skipTest("KB not built yet")
        text = (FIXTURES / "cve_advisory.txt").read_text(encoding="utf-8")
        findings, meta = triage_text(text, source_label="cve_advisory.txt")
        self.assertIn("CVE-2021-44228", meta["cves"])
        self.assertIn("CVE-2021-44228", meta["epss_hits"])
        self.assertTrue(any(f.rule_id == "CISA-KEV-ACTIVE" for f in findings))

        dep_findings = scan_dependencies_offline(FIXTURES / "requirements.vuln.txt")
        self.assertGreater(len(dep_findings), 3)

        store = KnowledgeStore(KB_DB_PATH)
        try:
            hits = store.search("SQL injection parameterized query", domain="owasp", top_k=3)
            self.assertGreater(len(hits), 0)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
