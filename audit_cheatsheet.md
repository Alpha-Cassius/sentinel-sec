# `cassiusstudio/sentinel-sec` — Air-Gapped SecOps Audit Cheatsheet

> **Cassius Studio (`cassiusstudio.in`, Est. 2026) • Founded by Vaibhav Pandey • 100% Local Loopback (`127.0.0.1`)**

## 1. Core CLI & Autonomous Agent Commands

```powershell
# Autonomous ReAct SecOps Agent (safe dry-run vs verified auto-apply with .sentinel.bak)
python -m sentinel_sec agent . --fast
python -m sentinel_sec agent . --apply --fast --format md

# Full-App Unified Audit (Code + AST Taint + Bugs + Secrets + IaC + Docker + OSV/KEV/EPSS + Kernel)
python -m sentinel_sec audit-app . --no-llm --format md --sarif audit.sarif --out report.md

# Domain-Specific Audits
python -m sentinel_sec audit-code path/to/app.py --no-llm
python -m sentinel_sec audit-docker path/to/Dockerfile --no-llm
python -m sentinel_sec audit-kernel path/to/sysctl.conf --no-llm   # sysctl | .config | cmdline | .service
python -m sentinel_sec triage -f requirements.txt --no-llm         # or package-lock.json / poetry.lock / go.mod / CVE text

# Dynamic Skill Learning (GitHub Repo or Offline Markdown)
python -m sentinel_sec learn https://github.com/org/repo --skill my-skill --domain custom
python -m sentinel_sec learn ./internal-runbook.md --skill soc-runbook --domain triage
python -m sentinel_sec skills list
python -m sentinel_sec ask --skill soc-runbook "How should we isolate a compromised pod?" --fast

# System Awareness, Formats, Seccomp & Git Hook
python -m sentinel_sec env                                         # OS / Arch / RAM / OS-native focus
python -m sentinel_sec config set format json                      # md | json | sarif | yaml | csv | html | compact
python -m sentinel_sec gen-seccomp --out seccomp.json              # Hardened deny-by-default OCI seccomp profile
python -m sentinel_sec install-hook                                # Pre-commit secret & OWASP gate
python -m sentinel_sec shell                                       # Accessible interactive menu
```

---

## 2. Vulnerability Triage Matrix (CISA KEV + FIRST EPSS + OSV)

| Priority | Trigger | SLA / Defensive Action |
|---|---|---|
| **P0 — CRITICAL** | Active **CISA KEV** match or `EPSS >= 50%` or unauthenticated RCE/secret exposure | Patch immediately, rotate exposed credentials, isolate network surface |
| **P1 — HIGH** | `EPSS 10%–49%`, OSV High/Critical advisory, SQLi/CMDi/SSRF/Privileged container | Fix before release; enforce least-privilege & regression test |
| **P2 — MEDIUM** | `EPSS < 10%`, weak sysctl/KSPP, missing HTTP timeouts, mutable defaults | Schedule fix; track via `--save-baseline` / `--baseline` |
| **P3 — LOW** | Defense-in-depth (`HEALTHCHECK`, `readOnlyRootFilesystem`, informational) | Track in backlog |

---

## 3. OWASP Top 10, Bug & Secret Hygiene Checklist

- **Secrets (`SEC-*`):** Zero AWS (`AKIA`), GitHub (`ghp_`), Stripe (`sk_live_`), private keys, or high-entropy literals in source. Suppress intentional test fixtures with `# sentinel-sec: ignore` or `.sentinelignore`.
- **Injection (`CWE-89`, `CWE-78`, `CWE-95`):** Parameterized SQL queries only; `subprocess.run([...], shell=False)`; zero `eval`/`exec` or `render_template_string` on untrusted data.
- **Auth & Reliability (`BUG-*`):** Never enforce auth/validation via `assert` (stripped under `python -O`); set explicit `timeout=(3.0, 10.0)` on HTTP clients; use `secrets` instead of `random`; avoid mutable defaults and bare `except:`.
- **IaC (`K8S-*`, `GHA-*`, `TF-*`):** No `privileged: true`, `hostNetwork`, `hostPath`, or RBAC `*`; pin GitHub Actions to 40-char commit SHAs; block `0.0.0.0/0` & public storage ACLs in Terraform.

---

## 4. Container Sandboxing & OCI Seccomp Baseline

```dockerfile
FROM python:3.12-slim@sha256:<PINNED_DIGEST>
RUN groupadd -g 10001 app && useradd -u 10001 -g app -s /sbin/nologin -M app
WORKDIR /app
COPY --chown=app:app . /app
RUN chmod -R 0750 /app
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=3s CMD ["true"]
CMD ["python", "-m", "app"]
```

Runtime isolation:
```bash
docker run --cap-drop=ALL --security-opt=no-new-privileges:true \
  --security-opt seccomp=seccomp.json --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev <image>
```

---

## 5. Linux Kernel Hardening Baseline (`/etc/sysctl.d/99-sentinel-hardening.conf`)

```ini
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 2
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.kexec_load_disabled = 1
kernel.randomize_va_space = 2
kernel.perf_event_paranoid = 3
kernel.io_uring_disabled = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
vm.mmap_min_addr = 65536
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
```
