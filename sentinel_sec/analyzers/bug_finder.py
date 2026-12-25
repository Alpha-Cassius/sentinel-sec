"""Application reliability, logic, and security-hygiene bug finder (AST + config)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from sentinel_sec.analyzers.common import Finding, iter_files, sort_findings

SECRET_VAR_RE = re.compile(r"(?:token|secret|key|otp|nonce|salt|password|session)", re.IGNORECASE)
OPEN_REDIRECT_RE = re.compile(
    r"redirect\s*\(\s*(?:request\.(?:args|form|values)|req\.(?:query|params)|next_url|return_url)",
    re.IGNORECASE,
)


def _scan_python_bugs(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        findings.append(
            Finding(
                domain="owasp",
                rule_id="BUG-SYNTAX",
                severity="HIGH",
                title=f"Python SyntaxError: {exc.msg}",
                file_path=str(path),
                line=exc.lineno or 1,
                evidence=(exc.text or "").strip()[:120],
                recommendation="Fix syntax error before deployment; broken modules fail open or crash workers.",
                cwe="CWE-703",
            )
        )
        return findings

    rel = str(path)

    for node in ast.walk(tree):
        # 1. Mutable default arguments in function definitions
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    findings.append(
                        Finding(
                            domain="owasp",
                            rule_id="BUG-MUTABLE-DEFAULT",
                            severity="MEDIUM",
                            title=f"Mutable default argument in `{node.name}()` (cross-request state leak)",
                            file_path=rel,
                            line=node.lineno,
                            evidence=f"def {node.name}(...) uses mutable default",
                            recommendation="Use `None` as default and initialize inside the function (`arg = [] if arg is None else arg`).",
                            cwe="CWE-662",
                        )
                    )

        # 2. Bare except / silently swallowed exceptions
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                findings.append(
                    Finding(
                        domain="owasp",
                        rule_id="BUG-BARE-EXCEPT",
                        severity="MEDIUM",
                        title="Bare `except:` catches SystemExit/KeyboardInterrupt and masks failures",
                        file_path=rel,
                        line=node.lineno,
                        evidence="except:",
                        recommendation="Catch explicit exception classes (e.g. `except ValueError as exc:`) and log failures.",
                        cwe="CWE-391",
                    )
                )
            elif len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    Finding(
                        domain="owasp",
                        rule_id="BUG-SILENT-EXCEPT",
                        severity="MEDIUM",
                        title="Silently swallowed exception (`except ...: pass`)",
                        file_path=rel,
                        line=node.lineno,
                        evidence="except ...: pass",
                        recommendation="Log or handle the error explicitly; silent failures hide security/auth/IO faults.",
                        cwe="CWE-391",
                    )
                )

        # 3. Security/validation checks via `assert` (stripped when running python -O)
        elif isinstance(node, ast.Assert):
            src_seg = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
            if any(k in src_seg.lower() for k in ("auth", "admin", "role", "perm", "token", "user", "valid", "owner")):
                findings.append(
                    Finding(
                        domain="owasp",
                        rule_id="BUG-ASSERT-AUTH",
                        severity="HIGH",
                        title="Authorization/validation enforced via `assert` (bypassed under `python -O`)",
                        file_path=rel,
                        line=node.lineno,
                        evidence=f"assert {src_seg[:100]}",
                        recommendation="Replace `assert` with an explicit `if not ...: raise PermissionError(...)` or HTTP 403.",
                        cwe="CWE-617",
                        owasp="A01:2021",
                    )
                )

        # 4. Outbound HTTP requests without timeout= (hang / worker DoS)
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in {"requests", "httpx"}
                and node.func.attr in {"get", "post", "put", "delete", "patch", "request"}
            ):
                has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
                if not has_timeout:
                    findings.append(
                        Finding(
                            domain="owasp",
                            rule_id="BUG-HTTP-TIMEOUT",
                            severity="MEDIUM",
                            title=f"`{node.func.value.id}.{node.func.attr}()` called without `timeout=`",
                            file_path=rel,
                            line=node.lineno,
                            evidence=f"{node.func.value.id}.{node.func.attr}(...) missing timeout",
                            recommendation="Always set an explicit `timeout=(3.0, 10.0)` to prevent thread/worker exhaustion.",
                            cwe="CWE-400",
                        )
                    )

            # 5. Weak PRNG (`random.*`) used near security-sensitive variable names
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "random"
                and node.func.attr in {"random", "randint", "choice", "choices", "randrange"}
            ):
                findings.append(
                    Finding(
                        domain="owasp",
                        rule_id="BUG-WEAK-PRNG",
                        severity="MEDIUM",
                        title=f"Non-cryptographic PRNG `random.{node.func.attr}()` detected",
                        file_path=rel,
                        line=node.lineno,
                        evidence=f"random.{node.func.attr}(...)",
                        recommendation="If generating tokens, OTPs, reset links, or IDs, use `secrets.token_urlsafe()` / `secrets.choice()`.",
                        cwe="CWE-338",
                        owasp="A02:2021",
                    )
                )

    # Line-level check for open redirects
    for idx, line in enumerate(text.splitlines(), start=1):
        if OPEN_REDIRECT_RE.search(line):
            findings.append(
                Finding(
                    domain="owasp",
                    rule_id="OWASP-A01-REDIRECT",
                    severity="HIGH",
                    title="Potential Open Redirect using unvalidated request parameter",
                    file_path=rel,
                    line=idx,
                    evidence=line.strip()[:120],
                    recommendation="Validate redirect target against an allowlist of relative paths or trusted hostnames.",
                    cwe="CWE-601",
                    owasp="A01:2021",
                )
            )

    return findings


def analyze_app_bugs(target: Path) -> list[Finding]:
    """Scan Python source and app configuration files for reliability & security bugs."""
    findings: list[Finding] = []
    for fp in iter_files(target, {".py", ".env", ".ini", ".cfg"}):
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if fp.suffix.lower() == ".py":
            findings.extend(_scan_python_bugs(fp, text))
        elif fp.name.lower().startswith(".env") or fp.suffix.lower() in {".ini", ".cfg"}:
            for idx, raw in enumerate(text.splitlines(), start=1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if re.match(r"^(?:DEBUG|FLASK_DEBUG)\s*=\s*(?:1|true|yes)\b", line, re.IGNORECASE):
                    findings.append(
                        Finding(
                            domain="owasp",
                            rule_id="APP-ENV-DEBUG",
                            severity="MEDIUM",
                            title="Debug flag enabled in environment/config file",
                            file_path=str(fp),
                            line=idx,
                            evidence=line[:100],
                            recommendation="Set `DEBUG=false` in production configs to avoid exposing stack traces and debug consoles.",
                            cwe="CWE-489",
                            owasp="A05:2021",
                        )
                    )
                if SECRET_VAR_RE.search(line) and "=" in line and "changeme" in line.lower():
                    findings.append(
                        Finding(
                            domain="owasp",
                            rule_id="APP-DEFAULT-CRED",
                            severity="HIGH",
                            title="Default placeholder credential (`changeme`) in config",
                            file_path=str(fp),
                            line=idx,
                            evidence=line[:100],
                            recommendation="Rotate with a cryptographically random secret injected at runtime.",
                            cwe="CWE-798",
                            owasp="A07:2021",
                        )
                    )

    return sort_findings(findings)
