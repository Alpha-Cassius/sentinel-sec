"""Linux kernel sysctl, Kconfig, boot cmdline, and systemd sandboxing analyzer (CIS + KSPP)."""

from __future__ import annotations

import re
from pathlib import Path

from sentinel_sec.analyzers.common import Finding, sort_findings

# Baseline: key -> (allowed_values_set, recommended_str, severity, title, rationale)
SYSCTL_BASELINE: dict[str, tuple[set[str], str, str, str, str]] = {
    "kernel.kptr_restrict": (
        {"2"},
        "2",
        "HIGH",
        "Kernel pointers exposed to unprivileged users/logs",
        "Hide kernel addresses in /proc/kallsyms even from CAP_SYSLOG to hinder KASLR bypasses.",
    ),
    "kernel.dmesg_restrict": (
        {"1"},
        "1",
        "MEDIUM",
        "Unprivileged access to kernel dmesg ring buffer",
        "Restrict dmesg to CAP_SYSLOG to prevent leaking kernel memory addresses and fault info.",
    ),
    "kernel.yama.ptrace_scope": (
        {"1", "2", "3"},
        "2",
        "HIGH",
        "Permissive ptrace process attachment scope",
        "Restrict ptrace to admin (2) or parent processes (1) to stop credential/memory scraping.",
    ),
    "kernel.unprivileged_bpf_disabled": (
        {"1", "2"},
        "1",
        "HIGH",
        "Unprivileged eBPF JIT/syscalls enabled",
        "Disable unprivileged bpf() syscall to mitigate large kernel attack surface & Spectre-style leaks.",
    ),
    "net.core.bpf_jit_harden": (
        {"2"},
        "2",
        "MEDIUM",
        "eBPF JIT compiler not hardened for all users",
        "Enable constant blinding and randomization (2) against JIT spraying.",
    ),
    "kernel.kexec_load_disabled": (
        {"1"},
        "1",
        "MEDIUM",
        "kexec_load syscall remains enabled",
        "Prevent loading an unsigned/malicious kernel image at runtime.",
    ),
    "kernel.randomize_va_space": (
        {"2"},
        "2",
        "HIGH",
        "Full ASLR (randomize_va_space=2) not enforced",
        "Ensure full randomization of stack, heap, mmap, and VDSO.",
    ),
    "kernel.sysrq": (
        {"0"},
        "0",
        "LOW",
        "Magic SysRq key enabled",
        "Disable SysRq (0) on hardened headless servers.",
    ),
    "kernel.perf_event_paranoid": (
        {"3", "4"},
        "3",
        "MEDIUM",
        "Unprivileged perf_event profiling allowed",
        "Set perf_event_paranoid=3 to block unprivileged hardware side-channel & kernel profiling.",
    ),
    "kernel.io_uring_disabled": (
        {"1", "2"},
        "2",
        "MEDIUM",
        "io_uring syscalls unrestricted (high kernel exploit surface)",
        "Disable io_uring (2) on hardened hosts unless explicitly required.",
    ),
    "fs.protected_symlinks": (
        {"1"},
        "1",
        "HIGH",
        "Symlink following protection disabled",
        "Prevent TOCTOU symlink attacks in sticky world-writable directories like /tmp.",
    ),
    "fs.protected_hardlinks": (
        {"1"},
        "1",
        "HIGH",
        "Hardlink creation protection disabled",
        "Block unprivileged hardlinks to files the user does not own or cannot read/write.",
    ),
    "fs.protected_fifos": (
        {"2"},
        "2",
        "MEDIUM",
        "FIFO protection in world-writable directories weak",
        "Prevent unintended FIFO writes in sticky directories.",
    ),
    "fs.protected_regular": (
        {"2"},
        "2",
        "MEDIUM",
        "Regular file open protection in sticky dirs weak",
        "Block O_CREAT spoofing in world-writable sticky directories.",
    ),
    "fs.suid_dumpable": (
        {"0"},
        "0",
        "HIGH",
        "Setuid binaries may dump core memory",
        "Disable core dumps for SUID programs to avoid leaking secrets from privileged memory.",
    ),
    "vm.mmap_min_addr": (
        {"65536", "131072"},
        "65536",
        "HIGH",
        "Low virtual address mmap allowed (NULL-deref risk)",
        "Prevent userland mapping at address 0 to block NULL pointer dereference kernel exploits.",
    ),
    "net.ipv4.conf.all.rp_filter": (
        {"1"},
        "1",
        "MEDIUM",
        "Strict reverse path filtering not enabled (all)",
        "Drop spoofed source packets via strict reverse-path validation.",
    ),
    "net.ipv4.conf.default.rp_filter": (
        {"1"},
        "1",
        "MEDIUM",
        "Strict reverse path filtering not enabled (default)",
        "Ensure newly created interfaces inherit strict reverse-path filtering.",
    ),
    "net.ipv4.conf.all.accept_redirects": (
        {"0"},
        "0",
        "MEDIUM",
        "ICMP redirects accepted",
        "Reject ICMP redirects to prevent MITM routing table manipulation.",
    ),
    "net.ipv4.conf.all.send_redirects": (
        {"0"},
        "0",
        "LOW",
        "Host sends ICMP redirects",
        "Disable sending ICMP redirects on non-router hosts.",
    ),
    "net.ipv4.tcp_syncookies": (
        {"1"},
        "1",
        "MEDIUM",
        "TCP SYN cookies disabled",
        "Enable SYN cookies to mitigate SYN flood resource exhaustion.",
    ),
    "net.ipv6.conf.all.accept_redirects": (
        {"0"},
        "0",
        "MEDIUM",
        "IPv6 ICMP redirects accepted",
        "Reject IPv6 redirects to protect routing integrity.",
    ),
}

SYSTEMD_HARDENING_CHECKS: list[tuple[str, str, str, str]] = [
    ("NoNewPrivileges=yes", "KRN-SYSD-01", "HIGH", "Block privilege escalation via setuid/file caps."),
    ("ProtectSystem=strict", "KRN-SYSD-02", "HIGH", "Mount OS filesystem read-only except explicit ReadWritePaths."),
    ("ProtectHome=yes", "KRN-SYSD-03", "MEDIUM", "Hide /home, /root, and /run/user from the service."),
    ("PrivateTmp=yes", "KRN-SYSD-04", "MEDIUM", "Isolate /tmp and /var/tmp in a private namespace."),
    ("PrivateDevices=yes", "KRN-SYSD-05", "MEDIUM", "Deny access to physical /dev nodes."),
    ("CapabilityBoundingSet=", "KRN-SYSD-06", "HIGH", "Drop unnecessary Linux capabilities."),
    ("SystemCallFilter=@system-service", "KRN-SYSD-07", "MEDIUM", "Apply seccomp syscall allowlist."),
    ("RestrictAddressFamilies=", "KRN-SYSD-08", "MEDIUM", "Limit socket families (e.g. AF_INET AF_INET6 AF_UNIX)."),
    ("ProtectKernelTunables=yes", "KRN-SYSD-09", "MEDIUM", "Make /proc/sys, /sys, and /proc/irq read-only."),
    ("ProtectKernelModules=yes", "KRN-SYSD-10", "HIGH", "Deny explicit kernel module loading."),
    ("LockPersonality=yes", "KRN-SYSD-11", "LOW", "Block execution domain personality(2) changes."),
]

# KSPP Linux Kernel Build (.config) & Boot Cmdline Hardening Baselines
KCONFIG_BASELINE: dict[str, tuple[str, str, str]] = {
    "CONFIG_STRICT_KERNEL_RWX": ("y", "HIGH", "Enforce non-executable kernel data and read-only kernel text."),
    "CONFIG_STRICT_MODULE_RWX": ("y", "HIGH", "Enforce W^X memory protections on loadable kernel modules."),
    "CONFIG_RANDOMIZE_BASE": ("y", "HIGH", "Enable Kernel ASLR (KASLR)."),
    "CONFIG_VMAP_STACK": ("y", "HIGH", "Use virtually-mapped kernel stacks with guard pages against stack overflow."),
    "CONFIG_STACKPROTECTOR_STRONG": ("y", "HIGH", "Enable strong stack-smashing canary protections."),
    "CONFIG_HARDENED_USERCOPY": ("y", "HIGH", "Validate object bounds on copy_to_user/copy_from_user."),
    "CONFIG_FORTIFY_SOURCE": ("y", "MEDIUM", "Enable bounds checking for string/memory functions in kernel."),
    "CONFIG_SLAB_FREELIST_HARDENED": ("y", "MEDIUM", "Harden SLAB/SLUB freelist metadata against heap exploitation."),
    "CONFIG_SLAB_FREELIST_RANDOM": ("y", "MEDIUM", "Randomize SLAB/SLUB freelist allocation order."),
    "CONFIG_INIT_ON_ALLOC_DEFAULT_ON": ("y", "MEDIUM", "Zero-initialize heap allocations to mitigate infoleaks/UAF."),
    "CONFIG_ZERO_CALL_USED_REGS": ("y", "MEDIUM", "Zero caller-used registers on function return to cut ROP gadgets."),
    "CONFIG_SECURITY_LOCKDOWN_LSM": ("y", "MEDIUM", "Include Kernel Lockdown LSM to prevent root-to-kernel compromise."),
    "CONFIG_SECURITY_LANDLOCK": ("y", "MEDIUM", "Enable Landlock unprivileged sandboxing LSM."),
    "CONFIG_SECURITY_YAMA": ("y", "HIGH", "Enable Yama LSM for ptrace restrictions."),
    "CONFIG_SECCOMP": ("y", "HIGH", "Enable seccomp syscall filtering."),
    "CONFIG_SECCOMP_FILTER": ("y", "HIGH", "Enable seccomp-bpf syscall filtering."),
    "CONFIG_BPF_JIT_ALWAYS_ON": ("y", "MEDIUM", "Force eBPF JIT with constant blinding/hardening support."),
    "CONFIG_DEVMEM": ("n", "HIGH", "Disable /dev/mem physical memory access from userspace."),
}

CMDLINE_BASELINE: list[tuple[str, str, str]] = [
    ("slab_nomerge", "MEDIUM", "Prevent slab cache merging to isolate heap objects across types."),
    ("init_on_alloc=1", "MEDIUM", "Zero kernel allocations at runtime."),
    ("pti=on", "HIGH", "Enable Kernel Page Table Isolation (Meltdown mitigation)."),
    ("randomize_kstack_offset=on", "MEDIUM", "Randomize kernel stack offset on every syscall."),
    ("iommu=force", "MEDIUM", "Force hardware IOMMU DMA isolation."),
    ("lockdown=confidentiality", "MEDIUM", "Enforce kernel lockdown LSM at boot."),
]


def parse_sysctl(text: str) -> dict[str, tuple[int, str]]:
    """Parse sysctl.conf or `sysctl -a` output into {key: (line_no, value)}."""
    parsed: dict[str, tuple[int, str]] = {}
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        parsed[k.strip()] = (idx, v.strip())
    return parsed


def analyze_sysctl(path: Path, text: str | None = None) -> tuple[list[Finding], str]:
    """Audit sysctl settings against CIS/KSPP baseline and generate hardened drop-in snippet."""
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    rel = str(path)
    present = parse_sysctl(content)
    findings: list[Finding] = []
    patch_lines: list[str] = ["# Hardened Linux kernel drop-in (/etc/sysctl.d/99-sentinel-hardening.conf)"]

    for idx, (key, (allowed, rec_val, sev, title, rationale)) in enumerate(SYSCTL_BASELINE.items(), start=1):
        if key not in present:
            findings.append(Finding(
                domain="kernel",
                rule_id=f"KRN-SYSCTL-{idx:02d}",
                severity=sev,
                title=f"Missing hardening parameter: {key} = {rec_val}",
                file_path=rel,
                line=1,
                evidence=f"{key} not explicitly configured",
                recommendation=f"Set `{key} = {rec_val}`. {rationale}",
                cwe="CWE-16",
            ))
            patch_lines.append(f"{key} = {rec_val}")
        else:
            line_no, current_val = present[key]
            if current_val not in allowed:
                findings.append(Finding(
                    domain="kernel",
                    rule_id=f"KRN-SYSCTL-{idx:02d}",
                    severity=sev,
                    title=f"Weak sysctl setting: {key} = {current_val} (expected {rec_val})",
                    file_path=rel,
                    line=line_no,
                    evidence=f"{key} = {current_val}",
                    recommendation=f"Change `{key}` from `{current_val}` to `{rec_val}`. {rationale}",
                    cwe="CWE-16",
                ))
                patch_lines.append(f"{key} = {rec_val}")

    return sort_findings(findings), "\n".join(patch_lines)


def analyze_kconfig(path: Path, text: str | None = None) -> list[Finding]:
    """Audit a Linux kernel .config file against KSPP hardening options."""
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    rel = str(path)
    cfg: dict[str, str] = {}
    for raw in content.splitlines():
        line = raw.strip()
        if line.startswith("# CONFIG_") and line.endswith("is not set"):
            name = line.split()[1]
            cfg[name] = "n"
        elif line.startswith("CONFIG_") and "=" in line:
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip()

    findings: list[Finding] = []
    for idx, (opt, (expected, sev, desc)) in enumerate(KCONFIG_BASELINE.items(), start=1):
        actual = cfg.get(opt, "unset")
        if actual != expected:
            findings.append(Finding(
                domain="kernel",
                rule_id=f"KRN-KCFG-{idx:02d}",
                severity=sev,
                title=f"Kernel config `{opt}={actual}` (expected `{expected}`)",
                file_path=rel,
                line=1,
                evidence=f"{opt}={actual}",
                recommendation=f"Set `{opt}={expected}` (`# {opt} is not set` if `n`). {desc}",
                cwe="CWE-16",
            ))
    return sort_findings(findings)


def generate_kconfig_fragment(findings: list[Finding]) -> str:
    """Render a minimal KSPP kernel config fragment from Kconfig findings."""
    lines = ["# Hardened KSPP kernel config fragment (merge with scripts/kconfig/merge_config.sh)"]
    for opt, (expected, _, _) in KCONFIG_BASELINE.items():
        if any(opt in f.title for f in findings):
            lines.append(f"# {opt} is not set" if expected == "n" else f"{opt}={expected}")
    return "\n".join(lines)


def analyze_kernel_cmdline(path: Path, text: str | None = None) -> list[Finding]:
    """Audit Linux kernel boot cmdline parameters."""
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    rel = str(path)
    tokens = set(content.strip().split())
    findings: list[Finding] = []
    for idx, (flag, sev, desc) in enumerate(CMDLINE_BASELINE, start=1):
        if flag not in tokens:
            findings.append(Finding(
                domain="kernel",
                rule_id=f"KRN-CMD-{idx:02d}",
                severity=sev,
                title=f"Missing kernel boot hardening flag: `{flag}`",
                file_path=rel,
                line=1,
                evidence=content.strip()[:120],
                recommendation=f"Add `{flag}` to GRUB_CMDLINE_LINUX. {desc}",
                cwe="CWE-16",
            ))
    return sort_findings(findings)


def analyze_systemd_unit(path: Path, text: str | None = None) -> list[Finding]:
    """Audit a systemd .service unit for sandboxing & seccomp controls."""
    content = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
    rel = str(path)
    findings: list[Finding] = []
    lower = content.lower()

    if re.search(r"^\s*User\s*=\s*root\b", content, re.MULTILINE | re.IGNORECASE) or "user=" not in lower:
        findings.append(Finding(
            domain="kernel",
            rule_id="KRN-SYSD-00",
            severity="HIGH",
            title="systemd service lacks non-root User= directive",
            file_path=rel,
            line=1,
            evidence="Service defaults to root or explicitly specifies User=root",
            recommendation="Add `User=svc_app` / `DynamicUser=yes` under [Service].",
            cwe="CWE-250",
        ))

    for directive, rule_id, sev, rec in SYSTEMD_HARDENING_CHECKS:
        key = directive.split("=", 1)[0].lower()
        if key not in lower:
            findings.append(Finding(
                domain="kernel",
                rule_id=rule_id,
                severity=sev,
                title=f"Missing systemd sandboxing directive: {directive}",
                file_path=rel,
                line=1,
                evidence=f"`{key}` not set in [Service]",
                recommendation=f"Add `{directive}` under [Service]. {rec}",
                cwe="CWE-250",
            ))

    return sort_findings(findings)


def generate_systemd_override(findings: list[Finding]) -> str:
    """Generate a drop-in systemd [Service] hardening override from unit findings."""
    lines = ["# /etc/systemd/system/<service>.service.d/99-sentinel-hardening.conf", "[Service]"]
    if any(f.rule_id == "KRN-SYSD-00" for f in findings):
        lines.append("DynamicUser=yes")
    for directive, rule_id, _, _ in SYSTEMD_HARDENING_CHECKS:
        if any(f.rule_id == rule_id for f in findings):
            lines.append(directive if not directive.endswith("=") else f"{directive}CAP_NET_BIND_SERVICE" if "Capability" in directive else f"{directive}AF_INET AF_INET6 AF_UNIX")
    return "\n".join(lines)
