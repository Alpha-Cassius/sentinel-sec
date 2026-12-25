"""Structured executive SecOps reporting (Markdown, JSON, SARIF, YAML, CSV, HTML, Compact)."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from sentinel_sec import __company__, __creator__, __version__
from sentinel_sec.analyzers.common import Finding, sort_findings
from sentinel_sec.baseline import compute_security_score

# Defensive insight per rule prefix: (why_it_matters_concise, safe_ci_verification_test)
DEVELOPER_PLAYBOOK: dict[str, tuple[str, str]] = {
    "OWASP-A03-SQLI": (
        "Unsanitized input alters SQL syntax, allowing unauthorized data reads or writes.",
        "Regression test: assert `?id=1' OR '1'='1` returns HTTP 400 or zero unintended rows using parameterized binds.",
    ),
    "TAINT-SQLI": (
        "Tainted user input reaches SQL execution across function boundaries without parameterization.",
        "Regression test: mock/query with SQL metacharacters and assert parameterized tuple execution (`?` / `$1`).",
    ),
    "OWASP-A03-CMDI": (
        "Shell metacharacters (`;`, `&&`, `$()`) in `shell=True` strings execute arbitrary OS commands.",
        "Regression test: pass `127.0.0.1; id` and assert `subprocess` receives argv list with `shell=False` or rejects input.",
    ),
    "TAINT-CMDI": (
        "User-controlled input flows into command execution; shell interpreters expand metacharacters.",
        "Regression test: verify `shell=False` and strict regex allowlist (`^[a-zA-Z0-9.-]+$`) rejects `;` or `|`.",
    ),
    "OWASP-A08-DESER": (
        "Binary/YAML object deserializers instantiate arbitrary Python classes during parsing.",
        "Regression test: feed malformed YAML tag `!!python/object` and assert `yaml.safe_load` raises `ConstructorError`.",
    ),
    "TAINT-DESER": (
        "Untrusted bytes/YAML parsed via `pickle`/`yaml.load` lead directly to code execution.",
        "Regression test: assert endpoint rejects non-JSON payloads and `yaml.safe_load` blocks custom object tags.",
    ),
    "OWASP-A10-SSRF": (
        "Server fetches arbitrary URLs, exposing internal localhost services or cloud metadata (`169.254.169.254`).",
        "Regression test: pass `http://127.0.0.1:8080` and `http://169.254.169.254` and assert validator blocks private/link-local IPs.",
    ),
    "TAINT-SSRF": (
        "Tainted URL reaches HTTP client without scheme/IP allowlisting.",
        "Regression test: resolve target host via `ipaddress` and assert `.is_private` / `.is_loopback` / `.is_link_local` raises error.",
    ),
    "OWASP-A02-SECRET": (
        "Static secrets committed in code/config are recoverable from git history and build artifacts.",
        "CI check: run secret scan pre-commit and verify secret values are read exclusively from environment/vault.",
    ),
    "DOCK-001": (
        "Processes running as UID 0 inside a container have root privilege if a container/mount boundary breaks.",
        "Verify: `docker run --rm <image> id` must report non-zero UID (e.g., `uid=10001(app)`).",
    ),
    "DOCK-005": (
        "Build-time `ENV`/`ARG` secrets persist permanently in image layers (`docker history`).",
        "Verify: `docker history --no-trunc <image>` contains zero secret values.",
    ),
    "BUG-ASSERT-AUTH": (
        "Python removes `assert` statements completely when executed with `-O` / `PYTHONOPTIMIZE=1`.",
        "Regression test: run `python -O -m pytest` and confirm unauthorized requests still return HTTP 403 / PermissionError.",
    ),
    "BUG-HTTP-TIMEOUT": (
        "Missing HTTP timeouts allow a slow upstream to exhaust all server worker threads (self-DoS).",
        "Verify: enforce explicit `timeout=(connect, read)` on all `requests`/`httpx` calls.",
    ),
}


def _playbook_for(rule_id: str) -> tuple[str, str]:
    if rule_id in DEVELOPER_PLAYBOOK:
        return DEVELOPER_PLAYBOOK[rule_id]
    if rule_id.startswith("KRN-SYSCTL"):
        return (
            "Permissive kernel sysctl values expose kernel pointers, eBPF JIT, or ptrace memory inspection.",
            "Verify: `sysctl <key>` matches the hardened target after `sysctl --system`.",
        )
    if rule_id.startswith("KRN-KCFG"):
        return (
            "Missing KSPP kernel build hardening flags weaken KASLR, W^X memory protection, or heap isolation.",
            "Verify: `grep <CONFIG_OPT> /boot/config-$(uname -r)` matches the hardened target.",
        )
    if rule_id.startswith("CISA-KEV") or rule_id.startswith("OSV-"):
        return (
            "Known vulnerable or actively exploited component increases breach likelihood across exposed entrypoints.",
            "Verify: upgrade package version and re-run `python -m sentinel_sec triage -f <manifest> --no-llm` until 0 hits.",
        )
    return (
        "Security/reliability weakness may degrade isolation, integrity, or availability under adversarial input.",
        "Add a unit/integration test confirming invalid or untrusted input is rejected safely.",
    )


def render_structured_markdown(
    title: str,
    findings: list[Finding],
    rag_citations: list[dict[str, Any]],
    extra_notes: str = "",
    llm_json: dict[str, Any] | None = None,
    verifications: list[Any] | None = None,
    host_summary: str = "",
) -> str:
    """Render an executive, structured SecOps report (no rambling prose)."""
    sorted_f = sort_findings(findings)
    counts = Counter(f.severity for f in sorted_f)
    posture = compute_security_score(sorted_f)
    lines: list[str] = [
        f"# {title}",
        "",
        "## Executive Summary",
        f"- **Security Score:** **{posture['score']}/100 (Grade {posture['grade']})**",
        f"- **Total Findings:** {len(sorted_f)} "
        f"(`CRITICAL`: {counts['CRITICAL']}, `HIGH`: {counts['HIGH']}, "
        f"`MEDIUM`: {counts['MEDIUM']}, `LOW`: {counts['LOW']})",
    ]
    if host_summary:
        lines.append(f"- **Host Environment:** {host_summary}")
    if llm_json and llm_json.get("executive_summary"):
        lines.append(f"- **Assessment:** {llm_json['executive_summary']}")
    lines.append("")

    if not sorted_f:
        lines.append("_No issues detected across checked rules._")
    else:
        lines.extend([
            "## Findings Matrix",
            "| Severity | Rule ID | Location | CWE / OWASP | Summary |",
            "|---|---|---|---|---|",
        ])
        for f in sorted_f:
            tag = f.cwe or f.owasp or "-"
            loc = f"`{f.file_path}:{f.line}`" if f.line else f"`{f.file_path}`"
            lines.append(f"| **{f.severity}** | `{f.rule_id}` | {loc} | {tag} | {f.title.replace('|', '/')} |")
        lines.append("")

        lines.append("## Actionable Remediation Cards")
        for idx, f in enumerate(sorted_f[:15], start=1):
            risk_why, verify_step = _playbook_for(f.rule_id)
            tag = f" ({f.cwe}" + (f", {f.owasp}" if f.owasp else "") + ")" if (f.cwe or f.owasp) else ""
            lines.extend([
                f"### {idx}. [{f.severity}] `{f.rule_id}` — {f.title}{tag}",
                f"- **Location:** `{f.file_path}:{f.line}`",
                f"- **Evidence:** `{f.evidence}`",
                f"- **Abuse Mechanism:** {risk_why}",
                f"- **Fix:** {f.recommendation}",
                f"- **Verification:** {verify_step}",
                "",
            ])
        if len(sorted_f) > 15:
            lines.append(f"_Showing top 15 of {len(sorted_f)} findings (use `--format json` or `--format sarif` for complete list)._\n")

    if extra_notes:
        lines.extend([extra_notes, ""])

    if llm_json and llm_json.get("top_actions"):
        lines.append("## Prioritized Patch & Verification Plan")
        for act in llm_json["top_actions"][:6]:
            lines.append(
                f"- **[{act.get('priority', 'P1')}] {act.get('target', 'Component')}**: "
                f"{act.get('fix', '')} *(Verify: `{act.get('verify_cmd', 're-scan')}`)*"
            )
        if llm_json.get("hardened_patch"):
            lang = llm_json.get("patch_language", "")
            lines.extend(["", "### Model Hardened Patch", f"```{lang}", llm_json["hardened_patch"].strip(), "```"])
        lines.append("")

    if verifications:
        lines.append("## Closed-Loop Patch Verification")
        for v in verifications:
            badge = "PASS" if v.passed else "WARN"
            lines.append(f"- **[{badge}]** `{v.block_type}`: {v.summary}")
        lines.append("")

    if rag_citations:
        lines.append("## Grounded References")
        for c in rag_citations:
            lines.append(f"- **[{c['citation']}]** {c['title']} *(score={c['score']:.4f})*")

    return "\n".join(lines).rstrip() + "\n"


def to_sarif(findings: list[Finding], tool_name: str = "alpha-cassius/sentinel-sec") -> dict[str, Any]:
    """Export findings as SARIF v2.1.0 for IDE & CI/CD security tabs."""
    sev_to_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in sort_findings(findings):
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "help": {"text": f.recommendation},
                "properties": {"cwe": f.cwe, "owasp": f.owasp},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": sev_to_level.get(f.severity.upper(), "warning"),
            "message": {"text": f"{f.title}. Evidence: {f.evidence}. Fix: {f.recommendation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": Path(f.file_path).as_posix()},
                        "region": {"startLine": max(1, int(f.line or 1))},
                    }
                }
            ],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": __version__,
                        "organization": __company__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _build_structured_dict(
    title: str,
    findings: list[Finding],
    rag_citations: list[dict[str, Any]],
    llm_json: dict[str, Any] | None = None,
    verifications: list[Any] | None = None,
    host_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    sorted_f = sort_findings(findings)
    counts = Counter(f.severity for f in sorted_f)
    posture = compute_security_score(sorted_f)
    enriched_findings = []
    for f in sorted_f:
        d = f.to_dict()
        why, verify = _playbook_for(f.rule_id)
        d["abuse_mechanism"] = why
        d["verification"] = verify
        enriched_findings.append(d)

    payload: dict[str, Any] = {
        "tool": "alpha-cassius/sentinel-sec",
        "version": __version__,
        "company": __company__,
        "creator": __creator__,
        "title": title,
        "security_score": posture["score"],
        "security_grade": posture["grade"],
        "summary": {
            "total": len(sorted_f),
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
        },
        "findings": enriched_findings,
        "rag_citations": rag_citations,
    }
    if host_profile:
        payload["host_environment"] = host_profile
    if llm_json is not None:
        payload["llm_structured"] = llm_json
    if verifications:
        payload["patch_verification"] = [
            {"block_type": v.block_type, "passed": v.passed, "summary": v.summary}
            for v in verifications
        ]
    return payload


def render_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["severity", "domain", "rule_id", "cwe", "owasp", "file_path", "line", "title", "evidence", "recommendation"])
    for f in sort_findings(findings):
        writer.writerow([f.severity, f.domain, f.rule_id, f.cwe, f.owasp, f.file_path, f.line, f.title, f.evidence, f.recommendation])
    return buf.getvalue()


def render_compact(title: str, findings: list[Finding]) -> str:
    sorted_f = sort_findings(findings)
    counts = Counter(f.severity for f in sorted_f)
    posture = compute_security_score(sorted_f)
    lines = [
        f"{title} | SCORE={posture['score']}/100 ({posture['grade']}) | TOTAL={len(sorted_f)} CRIT={counts['CRITICAL']} HIGH={counts['HIGH']} MED={counts['MEDIUM']} LOW={counts['LOW']}"
    ]
    for f in sorted_f:
        lines.append(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} - {f.title} | FIX: {f.recommendation}")
    return "\n".join(lines) + "\n"


def render_html(
    title: str,
    findings: list[Finding],
    rag_citations: list[dict[str, Any]],
    llm_json: dict[str, Any] | None = None,
    host_summary: str = "",
) -> str:
    sorted_f = sort_findings(findings)
    counts = Counter(f.severity for f in sorted_f)
    rows = []
    for f in sorted_f:
        why, verify = _playbook_for(f.rule_id)
        sev_cls = f.severity.lower()
        rows.append(
            f"<tr><td><span class='badge {sev_cls}'>{html.escape(f.severity)}</span></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><code>{html.escape(f.file_path)}:{f.line}</code></td>"
            f"<td>{html.escape(f.title)}<br><small><b>Abuse:</b> {html.escape(why)}<br><b>Fix:</b> {html.escape(f.recommendation)}<br><b>Verify:</b> {html.escape(verify)}</small></td></tr>"
        )
    summary_txt = html.escape(llm_json.get("executive_summary", "")) if llm_json else ""
    cites_li = "".join(
        f"<li><b>[{html.escape(c['citation'])}]</b> {html.escape(c['title'])}</li>"
        for c in rag_citations
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0}}
h1,h2{{color:#38bdf8}} table{{width:100%;border-collapse:collapse;margin:1rem 0}}
th,td{{border:1px solid #334155;padding:0.6rem;text-align:left;vertical-align:top}}
th{{background:#1e293b}} .badge{{padding:2px 8px;border-radius:4px;font-weight:700;font-size:0.8rem}}
.critical{{background:#991b1b;color:#fecaca}} .high{{background:#9a3412;color:#fed7aa}}
.medium{{background:#854d0e;color:#fef08a}} .low{{background:#1e3a8a;color:#bfdbfe}}
code{{background:#1e293b;padding:1px 5px;border-radius:4px}}
</style></head><body>
<h1>{html.escape(title)}</h1>
<p><b>Tool:</b> alpha-cassius/sentinel-sec v{html.escape(__version__)} &bull; <b>Company:</b> {html.escape(__company__)} &bull; <b>Creator:</b> {html.escape(__creator__)}</p>
<p><b>Host:</b> {html.escape(host_summary or 'Air-gapped localhost')}</p>
<p><b>Findings:</b> {len(sorted_f)} (Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, Medium: {counts['MEDIUM']}, Low: {counts['LOW']})</p>
{f'<p><b>Assessment:</b> {summary_txt}</p>' if summary_txt else ''}
<h2>Findings &amp; Remediation</h2>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details</th></tr></thead>
<tbody>{''.join(rows) if rows else '<tr><td colspan="4">No findings detected.</td></tr>'}</tbody></table>
{f'<h2>Grounded References</h2><ul>{cites_li}</ul>' if cites_li else ''}
</body></html>"""


def render_report(
    fmt: str,
    title: str,
    findings: list[Finding],
    rag_citations: list[dict[str, Any]],
    extra_notes: str = "",
    llm_json: dict[str, Any] | None = None,
    verifications: list[Any] | None = None,
    host_profile: dict[str, Any] | None = None,
    host_summary: str = "",
) -> str:
    """Render report in user-selected format: md, json, sarif, yaml, csv, html, or compact."""
    f_norm = fmt.strip().lower()
    if f_norm == "json":
        return json.dumps(
            _build_structured_dict(title, findings, rag_citations, llm_json, verifications, host_profile),
            indent=2,
        )
    if f_norm == "sarif":
        return json.dumps(to_sarif(findings), indent=2)
    if f_norm == "yaml":
        return yaml.safe_dump(
            _build_structured_dict(title, findings, rag_citations, llm_json, verifications, host_profile),
            sort_keys=False,
            allow_unicode=True,
        )
    if f_norm == "csv":
        return render_csv(findings)
    if f_norm == "html":
        return render_html(title, findings, rag_citations, llm_json, host_summary)
    if f_norm == "compact":
        return render_compact(title, findings)
    return render_structured_markdown(title, findings, rag_citations, extra_notes, llm_json, verifications, host_summary)
