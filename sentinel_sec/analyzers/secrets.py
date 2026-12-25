"""High-precision secret detection (provider tokens + Shannon entropy) and suppression filtering."""

from __future__ import annotations

import fnmatch
import math
import re
from pathlib import Path

from sentinel_sec.analyzers.common import Finding, iter_files, sort_findings

IGNORE_MARKER_RE = re.compile(r"(?:#|//)\s*sentinel-sec\s*:\s*ignore\b", re.IGNORECASE)

PROVIDER_PATTERNS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    ("SEC-AWS-KEY", "CRITICAL", "AWS Access Key ID exposed", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Revoke IAM key immediately and use OIDC / IAM roles."),
    ("SEC-GH-PAT", "CRITICAL", "GitHub Personal Access Token exposed", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b"), "Revoke token in GitHub Settings and inject via runtime secret."),
    ("SEC-STRIPE-LIVE", "CRITICAL", "Stripe Live Secret Key exposed", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"), "Roll Stripe key in dashboard and store in environment vault."),
    ("SEC-GOOGLE-API", "HIGH", "Google API Key literal exposed", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "Restrict key by referrer/IP or move to server-side secret."),
    ("SEC-SLACK-TOK", "HIGH", "Slack token exposed", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "Revoke Slack token and rotate bot credentials."),
    ("SEC-PRIVATE-KEY", "CRITICAL", "Private cryptographic key material in file", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "Remove private key from repo, rotate keypair, and store in HSM/vault."),
    ("SEC-JWT", "MEDIUM", "Hardcoded JWT token literal", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "Do not hardcode signed JWTs in source or tests."),
]

ASSIGN_LITERAL_RE = re.compile(
    r"(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|auth[_-]?key|client[_-]?secret)"
    r"\s*[:=]\s*[\"']([A-Za-z0-9+/=_\-!@#$%^&*]{16,})[\"']",
    re.IGNORECASE,
)

PLACEHOLDER_WORDS = ("example", "dummy", "placeholder", "replace_with", "changeme", "your_", "xxxx", "test_only")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) for ch in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def load_sentinelignore(root: Path) -> list[str]:
    ig = root / ".sentinelignore"
    if not ig.exists():
        return []
    return [
        ln.strip()
        for ln in ig.read_text(encoding="utf-8", errors="replace").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]


def is_ignored_path(path: Path, root: Path, patterns: list[str]) -> bool:
    if not patterns:
        return False
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = path.as_posix()
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(path.name, pat) for pat in patterns)


def filter_suppressed_findings(findings: list[Finding], root: Path) -> list[Finding]:
    """Drop findings matching `.sentinelignore` or inline `# sentinel-sec: ignore` comments."""
    patterns = load_sentinelignore(root)
    line_cache: dict[str, list[str]] = {}
    kept: list[Finding] = []

    for f in findings:
        fp = Path(f.file_path)
        if is_ignored_path(fp, root, patterns):
            continue
        if f.line > 0 and fp.exists() and fp.is_file():
            if f.file_path not in line_cache:
                try:
                    line_cache[f.file_path] = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    line_cache[f.file_path] = []
            lines = line_cache[f.file_path]
            if 1 <= f.line <= len(lines) and IGNORE_MARKER_RE.search(lines[f.line - 1]):
                continue
        kept.append(f)
    return kept


def scan_secrets(target: Path) -> list[Finding]:
    """Scan files for provider secret signatures and high-entropy credential literals."""
    findings: list[Finding] = []
    exts = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php", ".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".sh", ".tf"}
    for fp in iter_files(target, exts):
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(fp)
        for idx, raw in enumerate(text.splitlines(), start=1):
            if IGNORE_MARKER_RE.search(raw):
                continue
            matched_provider = False
            for rule_id, sev, title, pat, rec in PROVIDER_PATTERNS:
                if pat.search(raw):
                    matched_provider = True
                    findings.append(Finding(
                        domain="owasp",
                        rule_id=rule_id,
                        severity=sev,
                        title=title,
                        file_path=rel,
                        line=idx,
                        evidence=raw.strip()[:90] + ("..." if len(raw.strip()) > 90 else ""),
                        recommendation=rec,
                        cwe="CWE-798",
                        owasp="A02:2021",
                    ))
            if not matched_provider:
                m = ASSIGN_LITERAL_RE.search(raw)
                if m:
                    val = m.group(1)
                    if any(w in val.lower() for w in PLACEHOLDER_WORDS):
                        continue
                    ent = shannon_entropy(val)
                    if ent >= 3.3:
                        findings.append(Finding(
                            domain="owasp",
                            rule_id="SEC-ENTROPY-SECRET",
                            severity="CRITICAL",
                            title=f"High-entropy credential literal (H={ent:.2f} bits/char)",
                            file_path=rel,
                            line=idx,
                            evidence=f"{raw.split('=', 1)[0].split(':', 1)[0].strip()} = '***' (len={len(val)})",
                            recommendation="Move credential out of source/config into runtime secrets manager.",
                            cwe="CWE-798",
                            owasp="A02:2021",
                        ))
    return sort_findings(findings)
