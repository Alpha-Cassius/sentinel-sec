"""Infrastructure-as-Code analyzer for Kubernetes, GitHub Actions CI/CD, and Terraform."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from sentinel_sec.analyzers.common import Finding, iter_files, sort_findings

K8S_WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
GHA_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|"
    r"comment\.body|review\.body|head_commit\.message|commits\[\d+\]\.message)\s*\}\}"
)
SHA40_RE = re.compile(r"@[0-9a-f]{40}\b")


def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    kind = str(doc.get("kind", ""))
    if kind == "Pod":
        return doc.get("spec") if isinstance(doc.get("spec"), dict) else None
    if kind in K8S_WORKLOAD_KINDS:
        spec = doc.get("spec") or {}
        if kind == "CronJob":
            spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
        tmpl = spec.get("template") or {}
        pod_spec = tmpl.get("spec")
        return pod_spec if isinstance(pod_spec, dict) else None
    return None


def analyze_kubernetes_yaml(path: Path, text: str | None = None) -> list[Finding]:
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    rel = str(path)
    findings: list[Finding] = []
    try:
        docs = [d for d in yaml.safe_load_all(content) if isinstance(d, dict)]
    except Exception:
        return findings

    for doc in docs:
        kind = str(doc.get("kind", ""))
        if kind in {"Role", "ClusterRole"}:
            for rule in doc.get("rules") or []:
                if not isinstance(rule, dict):
                    continue
                verbs = set(rule.get("verbs") or [])
                resources = set(rule.get("resources") or [])
                if "*" in verbs or "*" in resources:
                    findings.append(Finding(
                        domain="docker",
                        rule_id="K8S-RBAC-WILDCARD",
                        severity="HIGH",
                        title=f"Kubernetes {kind} grants wildcard RBAC permissions (`*`)",
                        file_path=rel,
                        line=1,
                        evidence=f"verbs={sorted(verbs)} resources={sorted(resources)}",
                        recommendation="Scope RBAC verbs and resources to minimal explicit objects (least privilege).",
                        cwe="CWE-250",
                        owasp="A01:2021",
                    ))
            continue

        pod_spec = _extract_pod_spec(doc)
        if not pod_spec:
            continue

        for flag, rid in [("hostNetwork", "K8S-HOST-NET"), ("hostPID", "K8S-HOST-PID"), ("hostIPC", "K8S-HOST-IPC")]:
            if pod_spec.get(flag) is True:
                findings.append(Finding(
                    domain="docker",
                    rule_id=rid,
                    severity="HIGH",
                    title=f"Kubernetes {kind} shares host namespace (`{flag}: true`)",
                    file_path=rel,
                    line=1,
                    evidence=f"{flag}: true",
                    recommendation=f"Remove `{flag}: true` to preserve Pod isolation.",
                    cwe="CWE-668",
                ))

        for vol in pod_spec.get("volumes") or []:
            if isinstance(vol, dict) and "hostPath" in vol:
                findings.append(Finding(
                    domain="docker",
                    rule_id="K8S-HOSTPATH",
                    severity="HIGH",
                    title="Kubernetes Pod mounts `hostPath` node filesystem volume",
                    file_path=rel,
                    line=1,
                    evidence=f"hostPath={vol['hostPath']}",
                    recommendation="Replace `hostPath` with `emptyDir`, `configMap`, or PVC.",
                    cwe="CWE-250",
                ))

        pod_sc = pod_spec.get("securityContext") or {}
        containers = list(pod_spec.get("containers") or []) + list(pod_spec.get("initContainers") or [])
        for c in containers:
            if not isinstance(c, dict):
                continue
            cname = c.get("name", "container")
            sc = c.get("securityContext") or {}
            if sc.get("privileged") is True:
                findings.append(Finding(
                    domain="docker",
                    rule_id="K8S-PRIVILEGED",
                    severity="CRITICAL",
                    title=f"Kubernetes container `{cname}` runs in `privileged: true` mode",
                    file_path=rel,
                    line=1,
                    evidence=f"{cname}.securityContext.privileged=true",
                    recommendation="Remove `privileged: true` and enforce Restricted Pod Security Standards.",
                    cwe="CWE-250",
                ))
            if sc.get("runAsUser") == 0 or (sc.get("runAsNonRoot") is not True and pod_sc.get("runAsNonRoot") is not True):
                findings.append(Finding(
                    domain="docker",
                    rule_id="K8S-ROOT-USER",
                    severity="HIGH",
                    title=f"Kubernetes container `{cname}` may run as root (missing `runAsNonRoot: true`)",
                    file_path=rel,
                    line=1,
                    evidence=f"{cname} runAsNonRoot={sc.get('runAsNonRoot')} runAsUser={sc.get('runAsUser')}",
                    recommendation="Set `runAsNonRoot: true` and non-zero `runAsUser: 10001`.",
                    cwe="CWE-250",
                ))
            if sc.get("allowPrivilegeEscalation") is not False:
                findings.append(Finding(
                    domain="docker",
                    rule_id="K8S-PRIV-ESC",
                    severity="MEDIUM",
                    title=f"Kubernetes container `{cname}` missing `allowPrivilegeEscalation: false`",
                    file_path=rel,
                    line=1,
                    evidence=f"{cname}.securityContext.allowPrivilegeEscalation={sc.get('allowPrivilegeEscalation')}",
                    recommendation="Set `allowPrivilegeEscalation: false` and `capabilities: {drop: [ALL]}`.",
                    cwe="CWE-250",
                ))
            if sc.get("readOnlyRootFilesystem") is not True:
                findings.append(Finding(
                    domain="docker",
                    rule_id="K8S-RO-ROOTFS",
                    severity="LOW",
                    title=f"Kubernetes container `{cname}` missing `readOnlyRootFilesystem: true`",
                    file_path=rel,
                    line=1,
                    evidence=f"{cname}.securityContext.readOnlyRootFilesystem={sc.get('readOnlyRootFilesystem')}",
                    recommendation="Enable `readOnlyRootFilesystem: true` with `emptyDir` for writable paths.",
                    cwe="CWE-732",
                ))

    return sort_findings(findings)


def analyze_github_workflow(path: Path, text: str | None = None) -> list[Finding]:
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    rel = str(path)
    findings: list[Finding] = []
    try:
        doc = yaml.safe_load(content)
    except Exception:
        return findings
    if not isinstance(doc, dict):
        return findings

    on_cfg = doc.get("on") or doc.get(True) or {}
    if isinstance(on_cfg, dict) and "pull_request_target" in on_cfg and "pull_request.head" in content:
        findings.append(Finding(
            domain="owasp",
            rule_id="GHA-PRT-CHECKOUT",
            severity="CRITICAL",
            title="Dangerous `pull_request_target` checks out untrusted PR head code",
            file_path=rel,
            line=1,
            evidence="pull_request_target + pull_request.head",
            recommendation="Use `pull_request` for untrusted code builds or isolate privileged steps from PR checkout.",
            cwe="CWE-94",
            owasp="A08:2021",
        ))

    if doc.get("permissions") == "write-all":
        findings.append(Finding(
            domain="owasp",
            rule_id="GHA-PERMS-WRITEALL",
            severity="HIGH",
            title="GitHub workflow requests `permissions: write-all`",
            file_path=rel,
            line=1,
            evidence="permissions: write-all",
            recommendation="Default `permissions: read-all` or `{ contents: read }` and grant minimal scoped permissions per job.",
            cwe="CWE-250",
        ))

    for idx, raw in enumerate(content.splitlines(), start=1):
        if GHA_UNTRUSTED_EXPR_RE.search(raw):
            findings.append(Finding(
                domain="owasp",
                rule_id="GHA-SCRIPT-INJECTION",
                severity="CRITICAL",
                title="GitHub Actions shell injection via `${{ github.event.* }}` in `run:`",
                file_path=rel,
                line=idx,
                evidence=raw.strip()[:120],
                recommendation="Pass `${{ github.event.* }}` via an intermediate `env:` variable and quote `\"$VAR\"` in shell.",
                cwe="CWE-78",
                owasp="A03:2021",
            ))
        if "uses:" in raw and not raw.strip().startswith("#"):
            ref = raw.split("uses:", 1)[1].strip().strip("'\"")
            if "/" in ref and "@" in ref and not SHA40_RE.search(ref):
                findings.append(Finding(
                    domain="owasp",
                    rule_id="GHA-UNPINNED-ACTION",
                    severity="MEDIUM",
                    title="Third-party GitHub Action not pinned to full 40-char commit SHA",
                    file_path=rel,
                    line=idx,
                    evidence=raw.strip()[:120],
                    recommendation="Pin external actions to an immutable 40-char commit SHA (e.g. `actions/checkout@<sha> # v4`).",
                    cwe="CWE-829",
                    owasp="A08:2021",
                ))

    return sort_findings(findings)


TF_RULES: list[tuple[re.Pattern[str], str, str, str, str, str]] = [
    (
        re.compile(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]'),
        "TF-OPEN-CIDR",
        "HIGH",
        "Terraform security group allows `0.0.0.0/0` unrestricted ingress",
        "Restrict `cidr_blocks` to explicit trusted CIDR ranges or VPN/bastion security groups.",
        "CWE-284",
    ),
    (
        re.compile(r'acl\s*=\s*"public-read(?:-write)?"'),
        "TF-PUBLIC-BUCKET",
        "CRITICAL",
        "Terraform object storage bucket configured with public ACL",
        "Enforce private ACLs and `aws_s3_bucket_public_access_block`.",
        "CWE-732",
    ),
    (
        re.compile(r'encrypted\s*=\s*false|storage_encrypted\s*=\s*false'),
        "TF-UNENCRYPTED",
        "HIGH",
        "Terraform storage/database resource explicitly disables encryption at rest",
        "Set `encrypted = true` / `storage_encrypted = true` with KMS CMK.",
        "CWE-311",
    ),
    (
        re.compile(r'publicly_accessible\s*=\s*true'),
        "TF-PUBLIC-DB",
        "CRITICAL",
        "Terraform database marked `publicly_accessible = true`",
        "Set `publicly_accessible = false` and place DB in private subnets.",
        "CWE-284",
    ),
]


def analyze_terraform(path: Path, text: str | None = None) -> list[Finding]:
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    rel = str(path)
    findings: list[Finding] = []
    for idx, raw in enumerate(content.splitlines(), start=1):
        if raw.strip().startswith(("#", "//")):
            continue
        for pat, rid, sev, title, rec, cwe in TF_RULES:
            if pat.search(raw):
                findings.append(Finding(
                    domain="docker",
                    rule_id=rid,
                    severity=sev,
                    title=title,
                    file_path=rel,
                    line=idx,
                    evidence=raw.strip()[:120],
                    recommendation=rec,
                    cwe=cwe,
                    owasp="A05:2021",
                ))
    return sort_findings(findings)


def analyze_iac_path(target: Path) -> list[Finding]:
    """Auto-detect and audit Kubernetes, GitHub Actions, and Terraform files under `target`."""
    findings: list[Finding] = []
    for fp in iter_files(target, {".yml", ".yaml", ".tf"}):
        suf = fp.suffix.lower()
        norm = fp.as_posix().lower()
        if suf == ".tf":
            findings.extend(analyze_terraform(fp))
        elif "/.github/workflows/" in norm or "\\.github\\workflows\\" in str(fp).lower():
            findings.extend(analyze_github_workflow(fp))
        elif suf in {".yml", ".yaml"}:
            try:
                head = fp.read_text(encoding="utf-8", errors="replace")[:1500]
            except OSError:
                continue
            if "apiVersion:" in head and "kind:" in head:
                findings.extend(analyze_kubernetes_yaml(fp))
            elif "jobs:" in head and ("on:" in head or "runs-on:" in head):
                findings.extend(analyze_github_workflow(fp))
    return sort_findings(findings)
