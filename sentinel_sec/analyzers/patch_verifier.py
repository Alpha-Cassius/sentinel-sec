"""Closed-loop deterministic verifier for LLM-generated patches and configs."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from sentinel_sec.analyzers.common import Finding
from sentinel_sec.analyzers.docker_sandbox import analyze_dockerfile
from sentinel_sec.analyzers.kernel_hardening import analyze_sysctl
from sentinel_sec.analyzers.owasp import REGEX_RULES

FENCED_BLOCK_RE = re.compile(r"```([a-zA-Z0-9_+-]*)\n(.*?)```", re.DOTALL)


@dataclass
class PatchVerification:
    block_type: str
    passed: bool
    summary: str
    residual_findings: list[Finding]


def verify_llm_response_patches(response_text: str) -> list[PatchVerification]:
    """Extract fenced code/config blocks from an LLM reply and verify them deterministically."""
    results: list[PatchVerification] = []
    for lang, body in FENCED_BLOCK_RE.findall(response_text):
        lang_l = lang.strip().lower()
        code = body.strip()
        if not code:
            continue

        if lang_l in {"dockerfile", "docker"} or ("FROM " in code and ("USER " in code or "RUN " in code)):
            findings = analyze_dockerfile(Path("llm_patch.Dockerfile"), text=code)
            serious = [f for f in findings if f.severity in {"CRITICAL", "HIGH", "MEDIUM"}]
            results.append(
                PatchVerification(
                    block_type="dockerfile",
                    passed=len(serious) == 0,
                    summary=(
                        "Dockerfile patch verified clean (0 Critical/High/Medium findings)."
                        if not serious
                        else f"Dockerfile patch still has {len(serious)} residual issue(s): "
                        + ", ".join(f.rule_id for f in serious)
                    ),
                    residual_findings=serious,
                )
            )
        elif lang_l in {"ini", "conf", "sysctl"} or ("kernel." in code and "=" in code):
            findings, _ = analyze_sysctl(Path("llm_patch.sysctl.conf"), text=code)
            # Only fail on explicitly weak values present in the snippet (ignore missing keys in partial snippets)
            weak = [f for f in findings if f.title.startswith("Weak sysctl setting")]
            results.append(
                PatchVerification(
                    block_type="sysctl",
                    passed=len(weak) == 0,
                    summary=(
                        "sysctl patch verified clean (no weak parameter values)."
                        if not weak
                        else f"sysctl patch contains {len(weak)} weak setting(s): "
                        + ", ".join(f.title for f in weak)
                    ),
                    residual_findings=weak,
                )
            )
        elif lang_l in {"python", "py"}:
            try:
                ast.parse(code)
            except SyntaxError as exc:
                results.append(
                    PatchVerification(
                        block_type="python",
                        passed=False,
                        summary=f"Python patch has SyntaxError at line {exc.lineno}: {exc.msg}",
                        residual_findings=[],
                    )
                )
                continue

            residual: list[Finding] = []
            for idx, line in enumerate(code.splitlines(), start=1):
                for rule_id, sev, owasp, cwe, title, pat, rec in REGEX_RULES:
                    if pat.search(line):
                        residual.append(
                            Finding(
                                domain="owasp",
                                rule_id=rule_id,
                                severity=sev,
                                title=title,
                                file_path="llm_patch.py",
                                line=idx,
                                evidence=line.strip()[:120],
                                recommendation=rec,
                                cwe=cwe,
                                owasp=owasp,
                            )
                        )
            results.append(
                PatchVerification(
                    block_type="python",
                    passed=len(residual) == 0,
                    summary=(
                        "Python patch syntax-valid and clean of static OWASP anti-patterns."
                        if not residual
                        else f"Python patch still triggers {len(residual)} rule(s): "
                        + ", ".join(f.rule_id for f in residual)
                    ),
                    residual_findings=residual,
                )
            )

    return results
