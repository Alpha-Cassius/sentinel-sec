"""Dockerfile & docker-compose sandboxing analyzer (CIS Docker + OCI hardening)."""

from __future__ import annotations

import re
from pathlib import Path

from sentinel_sec.analyzers.common import Finding, sort_findings

SECRET_KEY_RE = re.compile(
    r"(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY|AWS_SECRET|DB_PASS)\s*=",
    re.IGNORECASE,
)
PIPE_TO_SHELL_RE = re.compile(r"(?:curl|wget)[^\n|]*\|\s*(?:sh|bash|zsh|ash)", re.IGNORECASE)
CHMOD_WORLD_RE = re.compile(r"chmod\s+(?:-R\s+)?(?:0?777|a\+rwx)", re.IGNORECASE)


def analyze_dockerfile(path: Path, text: str | None = None) -> list[Finding]:
    """Analyze a Dockerfile for container sandboxing, privilege, and supply-chain issues."""
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()
    findings: list[Finding] = []
    rel = str(path)

    has_user = False
    last_user_root = False
    has_healthcheck = False
    from_stages: list[tuple[int, str]] = []

    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()

        if upper.startswith("FROM "):
            image = line.split(None, 1)[1].split(" AS ", 1)[0].split(" as ", 1)[0].strip()
            from_stages.append((idx, image))
            if ":latest" in image or (":" not in image and "@sha256:" not in image and image.lower() != "scratch"):
                findings.append(Finding(
                    domain="docker",
                    rule_id="DOCK-002",
                    severity="MEDIUM",
                    title="Unpinned or :latest base image tag",
                    file_path=rel,
                    line=idx,
                    evidence=line,
                    recommendation="Pin base images to an immutable version tag and SHA256 digest (e.g. python:3.12-slim@sha256:...).",
                    cwe="CWE-1104",
                    owasp="A06:2021",
                ))

        elif upper.startswith("USER "):
            has_user = True
            user_val = line.split(None, 1)[1].strip().split(":")[0]
            last_user_root = user_val in {"0", "root"}

        elif upper.startswith("HEALTHCHECK "):
            has_healthcheck = True

        elif upper.startswith("ADD ") and not line[4:].strip().startswith("http"):
            findings.append(Finding(
                domain="docker",
                rule_id="DOCK-003",
                severity="LOW",
                title="ADD used instead of COPY for local archive/files",
                file_path=rel,
                line=idx,
                evidence=line,
                recommendation="Prefer COPY over ADD to avoid implicit tar auto-extraction and remote URL side effects.",
                cwe="CWE-494",
            ))
        elif upper.startswith("ADD ") and "http" in line.lower():
            findings.append(Finding(
                domain="docker",
                rule_id="DOCK-004",
                severity="HIGH",
                title="ADD fetches remote artifact without checksum verification",
                file_path=rel,
                line=idx,
                evidence=line,
                recommendation="Download with curl/wget and verify SHA256 checksum explicitly, or vendor artifacts offline.",
                cwe="CWE-494",
                owasp="A08:2021",
            ))

        if upper.startswith(("ENV ", "ARG ")) and SECRET_KEY_RE.search(line):
            findings.append(Finding(
                domain="docker",
                rule_id="DOCK-005",
                severity="CRITICAL",
                title="Potential secret embedded in Dockerfile ENV/ARG layer",
                file_path=rel,
                line=idx,
                evidence=line[:120],
                recommendation="Remove secrets from ENV/ARG (persisted in image history); use BuildKit --mount=type=secret or runtime secrets.",
                cwe="CWE-798",
                owasp="A02:2021",
            ))

        if PIPE_TO_SHELL_RE.search(line):
            findings.append(Finding(
                domain="docker",
                rule_id="DOCK-006",
                severity="HIGH",
                title="Unverified pipe-to-shell remote execution during image build",
                file_path=rel,
                line=idx,
                evidence=line[:140],
                recommendation="Download script/binary, verify its SHA256/GPG signature, then execute.",
                cwe="CWE-494",
                owasp="A08:2021",
            ))

        if CHMOD_WORLD_RE.search(line):
            findings.append(Finding(
                domain="docker",
                rule_id="DOCK-007",
                severity="HIGH",
                title="World-writable permissions (chmod 777) in container layer",
                file_path=rel,
                line=idx,
                evidence=line[:120],
                recommendation="Use least-privilege ownership (--chown=app:app) and 0750/0640 permissions.",
                cwe="CWE-732",
                owasp="A01:2021",
            ))

        if "sudo" in line.lower() and upper.startswith("RUN "):
            findings.append(Finding(
                domain="docker",
                rule_id="DOCK-008",
                severity="MEDIUM",
                title="sudo installed or invoked inside container",
                file_path=rel,
                line=idx,
                evidence=line[:120],
                recommendation="Perform root build steps before switching USER, and drop sudo/suid binaries from final image.",
                cwe="CWE-250",
            ))

        if upper.startswith("EXPOSE "):
            ports = re.findall(r"\b(\d+)\b", line)
            for p in ports:
                if p in {"22", "23", "2375", "3389"}:
                    findings.append(Finding(
                        domain="docker",
                        rule_id="DOCK-009",
                        severity="HIGH",
                        title=f"High-risk administrative/unencrypted port {p} exposed",
                        file_path=rel,
                        line=idx,
                        evidence=line,
                        recommendation="Do not expose SSH/Telnet/Docker daemon ports from application containers.",
                        cwe="CWE-284",
                        owasp="A05:2021",
                    ))

    if not has_user or last_user_root:
        findings.append(Finding(
            domain="docker",
            rule_id="DOCK-001",
            severity="HIGH",
            title="Container runs as root (missing non-root USER instruction)",
            file_path=rel,
            line=len(lines) or 1,
            evidence="No non-root USER in final build stage" if not has_user else "Final USER is root/0",
            recommendation="Create a dedicated unprivileged UID/GID (>=10001) and set `USER appuser` before ENTRYPOINT/CMD.",
            cwe="CWE-250",
            owasp="A05:2021",
        ))

    if not has_healthcheck:
        findings.append(Finding(
            domain="docker",
            rule_id="DOCK-010",
            severity="LOW",
            title="Missing HEALTHCHECK instruction",
            file_path=rel,
            line=len(lines) or 1,
            evidence="No HEALTHCHECK directive found",
            recommendation="Add a lightweight HEALTHCHECK so orchestrators detect hung or degraded containers.",
            cwe="CWE-693",
        ))

    return sort_findings(findings)


def generate_hardened_dockerfile(text: str) -> str:
    """Deterministically harden a Dockerfile (secrets, chmod, ADD, rootless USER, HEALTHCHECK)."""
    out: list[str] = []
    has_user = False
    has_healthcheck = False

    for raw in text.splitlines():
        line = raw.strip()
        upper = line.upper()
        if not line:
            out.append(raw)
            continue

        if upper.startswith("FROM "):
            img = line.split(None, 1)[1].split(" AS ", 1)[0].split(" as ", 1)[0].strip()
            if ":latest" in img or (":" not in img and "@sha256:" not in img and img.lower() != "scratch"):
                base = img.split(":", 1)[0]
                out.append(f"# TODO: pin immutable digest e.g. FROM {base}:3.12-slim@sha256:<DIGEST>")
                out.append(f"FROM {base}:3.12-slim")
            else:
                out.append(raw)
            continue

        if upper.startswith(("ENV ", "ARG ")) and SECRET_KEY_RE.search(line):
            out.append(f"# REMOVED INSECURE SECRET LAYER: {line.split('=', 1)[0]}=*** (pass via BuildKit secret or runtime)")
            continue

        if upper.startswith("ADD ") and "http" in line.lower():
            out.append(f"# REMOVED UNVERIFIED REMOTE ADD: {line} (vendor offline or verify SHA256 before COPY)")
            continue

        if upper.startswith("ADD "):
            out.append(re.sub(r"^ADD\b", "COPY", line, flags=re.IGNORECASE))
            continue

        if PIPE_TO_SHELL_RE.search(line):
            out.append("# REMOVED unverified remote pipe-to-shell download")
            remainder = re.sub(r"(?:curl|wget)[^&;]*\|\s*(?:sh|bash|zsh|ash)\s*(?:&&|;)?\s*", "", line[4:], flags=re.IGNORECASE).strip()
            remainder = CHMOD_WORLD_RE.sub("chmod 0750", remainder)
            if remainder:
                out.append(f"RUN {remainder}")
            continue

        if CHMOD_WORLD_RE.search(line):
            out.append(CHMOD_WORLD_RE.sub("chmod 0750", raw))
            continue

        if upper.startswith("EXPOSE "):
            ports = [p for p in re.findall(r"\b(\d+)\b", line) if p not in {"22", "23", "2375", "3389"}]
            if ports:
                out.append(f"EXPOSE {' '.join(ports)}")
            else:
                out.append("# REMOVED high-risk admin EXPOSE ports")
            continue

        if upper.startswith("USER "):
            val = line.split(None, 1)[1].strip().split(":")[0]
            if val in {"0", "root"}:
                continue
            has_user = True
            out.append(raw)
            continue

        if upper.startswith("HEALTHCHECK "):
            has_healthcheck = True
            out.append(raw)
            continue

        if upper.startswith(("CMD ", "ENTRYPOINT ")):
            if not has_user:
                out.append("RUN groupadd -g 10001 app && useradd -u 10001 -g app -s /sbin/nologin -M app")
                out.append("USER 10001:10001")
                has_user = True
            if not has_healthcheck:
                out.append('HEALTHCHECK --interval=30s --timeout=3s CMD ["true"]')
                has_healthcheck = True
            out.append(raw)
            continue

        out.append(raw)

    if not has_user:
        out.append("RUN groupadd -g 10001 app && useradd -u 10001 -g app -s /sbin/nologin -M app")
        out.append("USER 10001:10001")
    if not has_healthcheck:
        out.append('HEALTHCHECK --interval=30s --timeout=3s CMD ["true"]')
    return "\n".join(out)


def generate_seccomp_profile() -> dict:
    """Generate a hardened OCI seccomp-bpf profile (deny-by-default, blocking high-risk kernel syscalls)."""
    safe_syscalls = [
        "accept", "accept4", "access", "arch_prctl", "bind", "brk", "capget", "capset",
        "chdir", "chmod", "chown", "clock_getres", "clock_gettime", "clock_nanosleep",
        "clone", "clone3", "close", "connect", "dup", "dup2", "dup3", "epoll_create",
        "epoll_create1", "epoll_ctl", "epoll_pwait", "epoll_wait", "eventfd", "eventfd2",
        "execve", "exit", "exit_group", "faccessat", "faccessat2", "fadvise64", "fchdir",
        "fchmod", "fchown", "fcntl", "fdatasync", "fstat", "fstatfs", "fsync", "ftruncate",
        "futex", "getcwd", "getdents", "getdents64", "getegid", "geteuid", "getgid",
        "getgroups", "getpeername", "getpgid", "getpgrp", "getpid", "getppid", "getrandom",
        "getrlimit", "getrusage", "getsockname", "getsockopt", "gettid", "gettimeofday",
        "getuid", "ioctl", "kill", "listen", "lseek", "madvise", "memfd_create", "mkdir",
        "mkdirat", "mmap", "mprotect", "mremap", "munmap", "nanosleep", "newfstatat",
        "open", "openat", "openat2", "pipe", "pipe2", "poll", "ppoll", "prctl", "pread64",
        "prlimit64", "pselect6", "pwrite64", "read", "readlink", "readlinkat", "readv",
        "recvfrom", "recvmsg", "rename", "renameat", "renameat2", "restart_syscall",
        "rmdir", "rseq", "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sched_getaffinity",
        "sched_yield", "seccomp", "select", "sendfile", "sendmmsg", "sendmsg", "sendto",
        "set_robust_list", "set_tid_address", "setgid", "setgroups", "setsid", "setsockopt",
        "setuid", "shutdown", "sigaltstack", "socket", "socketpair", "stat", "statfs",
        "statx", "symlink", "symlinkat", "tgkill", "time", "timerfd_create", "timerfd_settime",
        "truncate", "umask", "uname", "unlink", "unlinkat", "utimensat", "wait4", "waitid",
        "write", "writev",
    ]
    blocked_syscalls = [
        "bpf", "kexec_load", "kexec_file_load", "init_module", "finit_module",
        "delete_module", "ptrace", "process_vm_readv", "process_vm_writev",
        "io_uring_setup", "io_uring_enter", "io_uring_register", "userfaultfd",
        "mount", "umount2", "pivot_root", "unshare", "setns", "keyctl",
        "add_key", "request_key", "reboot", "swapon", "swapoff", "syslog",
    ]
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
        "syscalls": [
            {"names": safe_syscalls, "action": "SCMP_ACT_ALLOW"},
            {"names": blocked_syscalls, "action": "SCMP_ACT_ERRNO"},
        ],
    }


COMPOSE_RISKS: list[tuple[re.Pattern[str], str, str, str, str, str]] = [
    (
        re.compile(r"^\s*privileged\s*:\s*true\b", re.IGNORECASE),
        "DOCK-CMP-001",
        "CRITICAL",
        "Container runs in privileged mode (full host kernel/device access)",
        "Remove `privileged: true`; grant only minimal explicit `cap_add` if strictly required.",
        "CWE-250",
    ),
    (
        re.compile(r"/var/run/docker\.sock", re.IGNORECASE),
        "DOCK-CMP-002",
        "CRITICAL",
        "Docker socket mounted inside container (trivial host root escape)",
        "Never mount `/var/run/docker.sock` into untrusted or app containers; use a scoped socket proxy or rootless API.",
        "CWE-250",
    ),
    (
        re.compile(r"^\s*network_mode\s*:\s*[\"']?host\b", re.IGNORECASE),
        "DOCK-CMP-003",
        "HIGH",
        "Host network namespace shared with container",
        "Use isolated bridge/internal Docker networks instead of `network_mode: host`.",
        "CWE-668",
    ),
    (
        re.compile(r"^\s*pid\s*:\s*[\"']?host\b", re.IGNORECASE),
        "DOCK-CMP-004",
        "HIGH",
        "Host PID namespace shared with container",
        "Remove `pid: host` so container cannot inspect or signal host processes.",
        "CWE-668",
    ),
    (
        re.compile(r"cap_add\s*:.*(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)", re.IGNORECASE),
        "DOCK-CMP-005",
        "HIGH",
        "Dangerous Linux capability granted to container",
        "Use `cap_drop: [ALL]` and avoid `SYS_ADMIN`, `SYS_PTRACE`, or `ALL`.",
        "CWE-250",
    ),
]


def analyze_compose(path: Path, text: str | None = None) -> list[Finding]:
    """Analyze a docker-compose YAML file for runtime sandboxing gaps."""
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()
    rel = str(path)
    findings: list[Finding] = []

    for idx, raw in enumerate(lines, start=1):
        if raw.strip().startswith("#"):
            continue
        for pat, rule_id, sev, title, rec, cwe in COMPOSE_RISKS:
            if pat.search(raw):
                findings.append(Finding(
                    domain="docker",
                    rule_id=rule_id,
                    severity=sev,
                    title=title,
                    file_path=rel,
                    line=idx,
                    evidence=raw.strip(),
                    recommendation=rec,
                    cwe=cwe,
                    owasp="A05:2021",
                ))

    lower = content.lower()
    if "no-new-privileges" not in lower:
        findings.append(Finding(
            domain="docker",
            rule_id="DOCK-CMP-006",
            severity="MEDIUM",
            title="Missing security_opt: [no-new-privileges:true]",
            file_path=rel,
            line=1,
            evidence="no-new-privileges:true not present in compose spec",
            recommendation="Add `security_opt: ['no-new-privileges:true']` to block setuid/setgid privilege escalation.",
            cwe="CWE-250",
        ))
    if "cap_drop" not in lower:
        findings.append(Finding(
            domain="docker",
            rule_id="DOCK-CMP-007",
            severity="MEDIUM",
            title="Capabilities not dropped with cap_drop: [ALL]",
            file_path=rel,
            line=1,
            evidence="cap_drop not configured in compose spec",
            recommendation="Set `cap_drop: [ALL]` and add back only minimal required capabilities.",
            cwe="CWE-250",
        ))
    if "read_only" not in lower:
        findings.append(Finding(
            domain="docker",
            rule_id="DOCK-CMP-008",
            severity="LOW",
            title="Root filesystem not mounted read-only (read_only: true)",
            file_path=rel,
            line=1,
            evidence="read_only: true not set",
            recommendation="Enable `read_only: true` with explicit `tmpfs: [/tmp:noexec,nosuid,nodev]` where needed.",
            cwe="CWE-732",
        ))

    return sort_findings(findings)
