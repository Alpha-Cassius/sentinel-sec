"""Multi-language OWASP Top 10 deterministic pre-analyzer (AST + regex)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from sentinel_sec.analyzers.bug_finder import analyze_app_bugs
from sentinel_sec.analyzers.common import Finding, iter_files, sort_findings
from sentinel_sec.analyzers.secrets import filter_suppressed_findings, scan_secrets
from sentinel_sec.analyzers.taint import analyze_python_taint

CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php", ".cs", ".sh", ".sql", ".yml", ".yaml", ".env"
}

# (rule_id, severity, owasp, cwe, title, pattern, recommendation)
REGEX_RULES: list[tuple[str, str, str, str, str, re.Pattern[str], str]] = [
    (
        "OWASP-A02-SECRET",
        "CRITICAL",
        "A02:2021",
        "CWE-798",
        "Hardcoded secret, token, or private key material",
        re.compile(
            r"(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"
            r"(?:api[_-]?key|secret[_-]?key|aws[_-]?secret[_-]?access[_-]?key|password|passwd|jwt[_-]?secret|bearer[_-]?token)"
            r"\s*[:=]\s*[\"'][A-Za-z0-9+/=_\-!@#$%^&*]{8,}[\"'])",
            re.IGNORECASE,
        ),
        "Move secrets out of source code into an air-gapped secrets manager or runtime environment variables; rotate any exposed credentials.",
    ),
    (
        "OWASP-A03-SQLI",
        "CRITICAL",
        "A03:2021",
        "CWE-89",
        "Potential SQL injection via string formatting/concatenation",
        re.compile(
            r"(?:execute|query|raw|cursor\.execute)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*[%+]|`[^`]*\$\{)"
            r"|(?:SELECT|INSERT|UPDATE|DELETE)\s+[^;\n]*(?:\+\s*\w+|\{\w+\}|\$\{[^}]+\})",
            re.IGNORECASE,
        ),
        "Use parameterized queries / prepared statements with bind parameters instead of string interpolation.",
    ),
    (
        "OWASP-A03-CMDI",
        "HIGH",
        "A03:2021",
        "CWE-78",
        "OS command execution with shell=True or dynamic command string",
        re.compile(
            r"(?:subprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True|"
            r"os\.system\s*\(|child_process\.exec\s*\(|Runtime\.getRuntime\(\)\.exec\s*\()",
        ),
        "Pass an argument list with shell=False (or execFile) and strictly validate/allowlist any user-controlled arguments.",
    ),
    (
        "OWASP-A03-XSS",
        "HIGH",
        "A03:2021",
        "CWE-79",
        "Unsafe DOM/HTML injection sink (XSS risk)",
        re.compile(
            r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(|v-html\s*=|\|\s*safe\b)"
        ),
        "Use safe text rendering (textContent) or sanitize untrusted HTML with a strict allowlist (e.g. DOMPurify).",
    ),
    (
        "OWASP-A02-WEAKCRYPTO",
        "MEDIUM",
        "A02:2021",
        "CWE-327",
        "Weak or broken cryptographic hash/cipher algorithm",
        re.compile(
            r"(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*[\"'](?:md5|sha1)[\"']|DES|RC4|ECB)"
        ),
        "Use SHA-256/SHA-3 for integrity, Argon2id/scrypt/bcrypt for passwords, and AES-GCM or ChaCha20-Poly1305 for encryption.",
    ),
    (
        "OWASP-A02-TLS",
        "HIGH",
        "A02:2021",
        "CWE-295",
        "TLS certificate verification disabled",
        re.compile(
            r"(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|InsecureSkipVerify\s*:\s*true|ssl\._create_unverified_context)"
        ),
        "Keep TLS certificate verification enabled and pin an internal CA bundle in air-gapped environments.",
    ),
    (
        "OWASP-A05-DEBUG",
        "MEDIUM",
        "A05:2021",
        "CWE-489",
        "Debug mode or permissive wildcard CORS enabled",
        re.compile(
            r"(?:DEBUG\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True|Access-Control-Allow-Origin[\"':\s]+\*|CORS\s*\([^)]*origins\s*=\s*[\"']\*[\"'])"
        ),
        "Disable debug/stacktrace endpoints in production and restrict CORS origins to explicit trusted domains.",
    ),
    (
        "OWASP-A08-DESER",
        "HIGH",
        "A08:2021",
        "CWE-502",
        "Unsafe deserialization (pickle/yaml.load/ObjectInputStream)",
        re.compile(
            r"(?:pickle\.(?:loads|load)\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|marshal\.loads\s*\(|ObjectInputStream)"
        ),
        "Avoid deserializing untrusted binary data; use JSON or yaml.safe_load() with schema validation.",
    ),
    (
        "OWASP-A10-SSRF",
        "HIGH",
        "A10:2021",
        "CWE-918",
        "Outbound HTTP fetch with dynamic URL (check for SSRF)",
        re.compile(
            r"(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|AsyncClient)|urllib\.request\.urlopen|fetch)\s*\(\s*(?:f[\"']|[a-zA-Z_]\w*\s*(?:\+|,|\)))"
        ),
        "Validate URL scheme (https only), resolve DNS and block RFC1918/loopback/link-local (169.254.169.254) IPs, and enforce allowlisted hosts.",
    ),
    (
        "OWASP-A01-PATH",
        "HIGH",
        "A01:2021",
        "CWE-22",
        "Potential path traversal via os.path.join / open on unvalidated input",
        re.compile(
            r"(?:send_from_directory|send_file|os\.path\.join|Path\s*\()\s*\([^)]*(?:request\.|req\.|params|filename|filepath)"
        ),
        "Resolve canonical path with `.resolve()`, enforce `.is_relative_to(base_dir)`, and reject `..` components.",
    ),
    (
        "OWASP-A03-GO-SQLI",
        "CRITICAL",
        "A03:2021",
        "CWE-89",
        "Go SQL query built with fmt.Sprintf / string concatenation",
        re.compile(r"\.(?:Query|Exec|QueryRow)\s*\(\s*fmt\.Sprintf\s*\("),
        "Pass parameterized placeholders (`$1`, `?`) to `db.Query(stmt, arg)` instead of `fmt.Sprintf`.",
    ),
    (
        "OWASP-A03-JS-EVAL",
        "CRITICAL",
        "A03:2021",
        "CWE-95",
        "Dynamic JS/TS code execution (new Function / vm.runInNewContext / eval)",
        re.compile(r"(?:vm\.runIn(?:New)?Context\s*\(|new\s+Function\s*\(|\beval\s*\()"),
        "Avoid evaluating dynamic strings as code; use structured parsers or isolated sandboxed workers.",
    ),
    (
        "OWASP-A05-K8S-PRIV",
        "CRITICAL",
        "A05:2021",
        "CWE-250",
        "Kubernetes manifest grants privileged container, hostNetwork, or root UID 0",
        re.compile(
            r"(?:^\s*privileged\s*:\s*true\b|^\s*allowPrivilegeEscalation\s*:\s*true\b|"
            r"^\s*runAsUser\s*:\s*0\b|^\s*hostNetwork\s*:\s*true\b|^\s*hostPID\s*:\s*true\b)"
        ),
        "Enforce Pod Security Standards (Restricted): `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities: {drop: [ALL]}`.",
    ),
]


def _scan_python_ast(path: Path, text: str) -> list[Finding]:
    """Run Python AST checks for eval/exec, assert-auth, and tar/zip slip risks."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return findings

    rel = str(path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            if func_name in {"eval", "exec"}:
                findings.append(Finding(
                    domain="owasp",
                    rule_id="OWASP-A03-EVAL",
                    severity="CRITICAL",
                    title=f"Dynamic code execution via `{func_name}()`",
                    file_path=rel,
                    line=node.lineno,
                    evidence=f"AST Call `{func_name}(...)`",
                    recommendation="Replace eval/exec with ast.literal_eval or explicit dispatch tables.",
                    cwe="CWE-95",
                    owasp="A03:2021",
                ))
            elif func_name == "extractall":
                findings.append(Finding(
                    domain="owasp",
                    rule_id="OWASP-A01-ZIPSLIP",
                    severity="MEDIUM",
                    title="Archive `extractall()` call (verify ZipSlip path sanitization)",
                    file_path=rel,
                    line=node.lineno,
                    evidence="AST Call `*.extractall(...)`",
                    recommendation="Validate every archive member path resolves inside the target directory before extracting (or use `filter='data'` on Python 3.12+).",
                    cwe="CWE-22",
                    owasp="A01:2021",
                ))
    return findings


def analyze_code_path(target: Path) -> list[Finding]:
    """Scan a file or directory for OWASP Top 10 security anti-patterns."""
    findings: list[Finding] = []
    for file_path in iter_files(target, CODE_EXTENSIONS):
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        rel = str(file_path)
        for idx, line in enumerate(text.splitlines(), start=1):
            for rule_id, sev, owasp, cwe, title, pat, rec in REGEX_RULES:
                if pat.search(line):
                    findings.append(Finding(
                        domain="owasp",
                        rule_id=rule_id,
                        severity=sev,
                        title=title,
                        file_path=rel,
                        line=idx,
                        evidence=line.strip()[:140],
                        recommendation=rec,
                        cwe=cwe,
                        owasp=owasp,
                    ))

        if file_path.suffix.lower() == ".py":
            findings.extend(_scan_python_ast(file_path, text))

    # Merge high-precision provider/entropy secrets
    secret_locs = set()
    for sf in scan_secrets(target):
        secret_locs.add((sf.file_path, sf.line))
        findings.append(sf)
    # Drop generic OWASP-A02-SECRET where a specific provider/entropy finding already matched
    findings = [
        f for f in findings
        if not (f.rule_id == "OWASP-A02-SECRET" and (f.file_path, f.line) in secret_locs)
    ]

    # Merge inter-procedural AST taint findings (deduplicating same file/line/CWE)
    seen = {(f.file_path, f.line, f.cwe) for f in findings if f.cwe}
    for tf in analyze_python_taint(target):
        if (tf.file_path, tf.line, tf.cwe) not in seen:
            findings.append(tf)
            seen.add((tf.file_path, tf.line, tf.cwe))

    # Merge application reliability & logic bug findings
    seen_rules = {(f.file_path, f.line, f.rule_id) for f in findings}
    for bf in analyze_app_bugs(target):
        if (bf.file_path, bf.line, bf.rule_id) not in seen_rules:
            findings.append(bf)
            seen_rules.add((bf.file_path, bf.line, bf.rule_id))

    root = target if target.is_dir() else target.parent
    return sort_findings(filter_suppressed_findings(findings, root))
