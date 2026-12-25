"""Cross-platform host OS, architecture, runtime, and hardware profiler (air-gapped)."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass
class HostProfile:
    os_family: str          # windows | linux | macos | android | bsd | unknown
    os_detail: str
    arch: str
    is_container: bool
    is_wsl: bool
    is_termux: bool
    cpu_cores: int
    ram_total_gb: float | None
    recommended_model_tier: str  # fast (4B) | standard (7B) | gpu-12b
    shell_hint: str
    hardening_focus: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_prompt_summary(self) -> str:
        ram_str = f"{self.ram_total_gb:.1f} GB" if self.ram_total_gb is not None else "unknown"
        env_tags = []
        if self.is_container:
            env_tags.append("container")
        if self.is_wsl:
            env_tags.append("WSL")
        if self.is_termux:
            env_tags.append("Termux")
        tag_str = f" ({', '.join(env_tags)})" if env_tags else ""
        return (
            f"Host OS: {self.os_family}{tag_str} [{self.os_detail}], Arch: {self.arch}, "
            f"Cores: {self.cpu_cores}, RAM: {ram_str}, Recommended Tier: {self.recommended_model_tier}. "
            f"OS-native focus: {'; '.join(self.hardening_focus[:3])}."
        )


def _detect_ram_gb() -> float | None:
    try:
        import psutil  # type: ignore
        return round(psutil.virtual_memory().total / (1024 ** 3), 2)
    except Exception:
        pass
    try:
        if hasattr(os, "sysconf") and "SC_PAGE_SIZE" in os.sysconf_names and "SC_PHYS_PAGES" in os.sysconf_names:
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            return round((pages * page_size) / (1024 ** 3), 2)
    except Exception:
        pass
    return None


def _linux_distro_label() -> str:
    os_release = Path("/etc/os-release")
    if os_release.exists():
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    return platform.platform()


def detect_host_profile() -> HostProfile:
    """Detect OS (Windows, Linux, macOS, Android/Termux, BSD), container/WSL, and hardware."""
    sys_name = platform.system().lower()
    arch = platform.machine() or platform.processor() or "unknown"
    cores = os.cpu_count() or 1
    ram_gb = _detect_ram_gb()

    is_termux = bool(os.environ.get("TERMUX_VERSION") or os.environ.get("ANDROID_ROOT"))
    is_wsl = bool(os.environ.get("WSL_DISTRO_NAME"))
    if not is_wsl and Path("/proc/version").exists():
        try:
            is_wsl = "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="replace").lower()
        except OSError:
            pass
    is_container = Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()

    if is_termux:
        os_family = "android"
        os_detail = f"Android/Termux ({platform.release()})"
        shell_hint = "bash/zsh (Termux)"
        focus = [
            "Avoid root-only sysctl edits on unrooted Android; audit app permissions, SSH keys, and Termux package integrity",
            "Inspect AndroidManifest/APK/mobile API endpoints for hardcoded keys & cleartext traffic",
            "Prefer `--fast` (4B) or `--no-llm` deterministic+RAG mode on mobile RAM",
        ]
    elif sys_name == "windows":
        os_family = "windows"
        os_detail = f"Windows {platform.release()} ({platform.version()})"
        shell_hint = "PowerShell"
        focus = [
            "Verify Windows Defender Firewall profiles, UAC, BitLocker, and SMB signing",
            "Audit local Docker Desktop / WSL2 Linux containers and Python/Node dependencies",
            "Use PowerShell commands (`Get-NetFirewallProfile`, `icacls`) rather than Linux-only `sysctl` for host checks",
        ]
    elif sys_name == "darwin":
        os_family = "macos"
        os_detail = f"macOS {platform.mac_ver()[0] or platform.release()}"
        shell_hint = "zsh (macOS)"
        focus = [
            "Verify SIP (`csrutil status`), Gatekeeper (`spctl --status`), FileVault (`fdesetup status`), and Application Firewall",
            "Audit `launchd` plists (`~/Library/LaunchAgents`) and Docker/OrbStack container sandboxing",
            "On Apple Silicon (`arm64`), unified memory runs 7B/12B Ollama models efficiently via Metal",
        ]
    elif sys_name == "linux":
        os_family = "linux"
        os_detail = _linux_distro_label()
        shell_hint = "bash/sh"
        focus = [
            "Harden `/etc/sysctl.d/99-sentinel-hardening.conf`, KSPP `.config`, and `systemd` unit sandboxing",
            "Verify AppArmor/SELinux enforcing state, `nftables`/`ufw`, and rootless Docker/Podman with `--cap-drop=ALL`",
            "Check `sshd_config` (`PermitRootLogin no`, `PasswordAuthentication no`) and minimal SUID binaries",
        ]
    elif "bsd" in sys_name:
        os_family = "bsd"
        os_detail = platform.platform()
        shell_hint = "sh/csh"
        focus = [
            "Audit `sysctl` security MIBs, `pf` firewall rules, and jail isolation",
        ]
    else:
        os_family = "unknown"
        os_detail = platform.platform()
        shell_hint = Path(os.environ.get("SHELL", sys.executable)).name
        focus = ["Run platform-neutral OWASP, dependency OSV/EPSS, and container audits"]

    # Recommend model tier based on RAM & CUDA availability
    has_cuda = False
    if shutil.which("nvidia-smi"):
        has_cuda = True
    if has_cuda and (ram_gb is None or ram_gb >= 16):
        tier = "gpu-12b"
    elif ram_gb is not None and ram_gb <= 16.5:
        tier = "fast"
    else:
        tier = "standard"

    return HostProfile(
        os_family=os_family,
        os_detail=os_detail,
        arch=arch,
        is_container=is_container,
        is_wsl=is_wsl,
        is_termux=is_termux,
        cpu_cores=cores,
        ram_total_gb=ram_gb,
        recommended_model_tier=tier,
        shell_hint=shell_hint,
        hardening_focus=focus,
    )
