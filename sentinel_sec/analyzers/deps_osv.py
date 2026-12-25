"""Offline dependency manifest vulnerability scanner backed by OSV + CISA KEV + EPSS."""

from __future__ import annotations

import json
import re
from pathlib import Path

from packaging.version import InvalidVersion, Version

from sentinel_sec.analyzers.common import Finding, sort_findings
from sentinel_sec.config import KB_DB_PATH
from sentinel_sec.rag.store import KnowledgeStore

REQ_PIN_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.*+-]+)?")
GO_REQ_RE = re.compile(r"^\s*([^\s]+)\s+v([0-9][^\s]+)")
CARGO_DEP_RE = re.compile(r'^\s*([A-Za-z0-9_-]+)\s*=\s*["\']([0-9][^"\']+)["\']')


def _parse_ver(v: str) -> Version | None:
    v_clean = v.strip().lstrip("v^~>=< ")
    if not v_clean:
        return None
    try:
        return Version(v_clean)
    except InvalidVersion:
        return None


def _version_in_osv_ranges(pkg_ver: str, ranges: list[dict], versions: list[str]) -> bool:
    """Check whether a pinned package version falls inside OSV affected versions/ranges."""
    if pkg_ver in versions:
        return True
    pv = _parse_ver(pkg_ver)
    if pv is None:
        return False

    for rng in ranges:
        if rng.get("type") not in {"ECOSYSTEM", "SEMVER"}:
            continue
        events = rng.get("events") or []
        introduced: Version | None = None
        for ev in events:
            if "introduced" in ev:
                intro_raw = str(ev["introduced"])
                introduced = Version("0") if intro_raw == "0" else _parse_ver(intro_raw)
            elif "fixed" in ev and introduced is not None:
                fixed = _parse_ver(str(ev["fixed"]))
                if fixed is not None and introduced <= pv < fixed:
                    return True
                introduced = None
            elif "last_affected" in ev and introduced is not None:
                last_aff = _parse_ver(str(ev["last_affected"]))
                if last_aff is not None and introduced <= pv <= last_aff:
                    return True
                introduced = None
        if introduced is not None and pv >= introduced:
            return True
    return False


def parse_dependency_manifest(path: Path) -> list[tuple[str, str, str, int]]:
    """Return list of (ecosystem, package_name, version, line_no) from common manifests."""
    name = path.name.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    deps: list[tuple[str, str, str, int]] = []

    if name.startswith("requirements") and name.endswith(".txt"):
        for idx, raw in enumerate(text.splitlines(), start=1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            m = REQ_PIN_RE.match(line)
            if m and m.group(2):
                deps.append(("PyPI", m.group(1).lower(), m.group(2), idx))

    elif name == "package.json":
        try:
            data = json.loads(text)
            for sec in ("dependencies", "devDependencies"):
                block = data.get(sec) or {}
                if isinstance(block, dict):
                    for pkg, ver in block.items():
                        v_clean = str(ver).lstrip("^~>=< ")
                        if v_clean and v_clean[0].isdigit():
                            deps.append(("npm", pkg.lower(), v_clean, 1))
        except json.JSONDecodeError:
            pass

    elif name == "go.mod":
        for idx, raw in enumerate(text.splitlines(), start=1):
            m = GO_REQ_RE.match(raw)
            if m:
                deps.append(("Go", m.group(1).lower(), m.group(2), idx))

    elif name == "cargo.toml":
        for idx, raw in enumerate(text.splitlines(), start=1):
            m = CARGO_DEP_RE.match(raw)
            if m:
                deps.append(("crates.io", m.group(1).lower(), m.group(2), idx))

    elif name == "package-lock.json":
        try:
            data = json.loads(text)
            packages = data.get("packages") or {}
            if isinstance(packages, dict):
                for pkg_path, info in packages.items():
                    if not pkg_path or not isinstance(info, dict):
                        continue
                    pkg_name = pkg_path.split("node_modules/")[-1].lower()
                    ver = str(info.get("version", "")).strip()
                    if pkg_name and ver:
                        deps.append(("npm", pkg_name, ver, 1))
            elif isinstance(data.get("dependencies"), dict):
                for pkg, info in data["dependencies"].items():
                    if isinstance(info, dict) and info.get("version"):
                        deps.append(("npm", pkg.lower(), str(info["version"]), 1))
        except json.JSONDecodeError:
            pass

    elif name == "poetry.lock":
        cur_name = ""
        for idx, raw in enumerate(text.splitlines(), start=1):
            s = raw.strip()
            if s.startswith("name = "):
                cur_name = s.split("=", 1)[1].strip().strip('"').lower()
            elif s.startswith("version = ") and cur_name:
                ver = s.split("=", 1)[1].strip().strip('"')
                deps.append(("PyPI", cur_name, ver, idx))
                cur_name = ""

    return deps


def scan_dependencies_offline(path: Path, db_path: Path = KB_DB_PATH) -> list[Finding]:
    """Match a dependency manifest offline against OSV advisories, CISA KEV, and EPSS."""
    if not db_path.exists():
        return []
    deps = parse_dependency_manifest(path)
    if not deps:
        return []

    findings: list[Finding] = []
    store = KnowledgeStore(db_path)
    try:
        for eco, pkg, ver, line_no in deps:
            advs = store.lookup_osv_package(eco, pkg)
            for adv in advs:
                if not _version_in_osv_ranges(ver, adv["ranges"], adv["versions"]):
                    continue
                cves = [a for a in adv["aliases"] if a.upper().startswith("CVE-")]
                kev_hit = next((store.lookup_kev(c) for c in cves if store.lookup_kev(c)), None)
                max_epss = 0.0
                for c in cves:
                    ep = store.lookup_epss(c)
                    if ep and ep["epss"] > max_epss:
                        max_epss = ep["epss"]

                if kev_hit or max_epss >= 0.5:
                    sev = "CRITICAL"
                elif adv["severity"].upper() in {"CRITICAL", "HIGH"} or max_epss >= 0.1:
                    sev = "HIGH"
                else:
                    sev = "MEDIUM"

                epss_note = f" | EPSS={max_epss:.2%}" if max_epss > 0 else ""
                kev_note = " | CISA KEV ACTIVE" if kev_hit else ""
                cve_str = ", ".join(cves[:3]) if cves else adv["id"]
                findings.append(
                    Finding(
                        domain="triage",
                        rule_id=f"OSV-{adv['id']}",
                        severity=sev,
                        title=f"Vulnerable dependency `{pkg}=={ver}` ({eco}): {cve_str}{kev_note}",
                        file_path=str(path),
                        line=line_no,
                        evidence=f"{adv['summary'][:110]}{epss_note}",
                        recommendation=f"Upgrade `{pkg}` outside affected range for {adv['id']} ({cve_str}).",
                    )
                )
    finally:
        store.close()
    return sort_findings(findings)
