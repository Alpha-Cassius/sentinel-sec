"""CLI entrypoints for cassiusstudio/sentinel-sec air-gapped security auditing."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from sentinel_sec import __company__, __creator__, __version__
from sentinel_sec.agent import format_agent_result, run_agent
from sentinel_sec.analyzers.common import Finding, iter_files, sort_findings
from sentinel_sec.analyzers.deps_osv import scan_dependencies_offline
from sentinel_sec.analyzers.docker_sandbox import (
    analyze_compose,
    analyze_dockerfile,
    generate_hardened_dockerfile,
    generate_seccomp_profile,
)
from sentinel_sec.analyzers.iac import analyze_iac_path
from sentinel_sec.analyzers.kernel_hardening import (
    analyze_kconfig,
    analyze_kernel_cmdline,
    analyze_sysctl,
    analyze_systemd_unit,
    generate_kconfig_fragment,
    generate_systemd_override,
)
from sentinel_sec.analyzers.owasp import analyze_code_path
from sentinel_sec.analyzers.patch_verifier import verify_llm_response_patches
from sentinel_sec.analyzers.secrets import filter_suppressed_findings
from sentinel_sec.analyzers.vuln_triage import triage_text
from sentinel_sec.baseline import filter_new_regressions, save_baseline
from sentinel_sec.config import KB_DB_PATH, MODEL_NAME, PROJECT_ROOT, get_airgapped_ollama_host
from sentinel_sec.llm import (
    ASK_JSON_SCHEMA,
    build_ask_prompt,
    build_audit_prompt,
    query_ollama,
    query_ollama_structured,
    retrieve_context,
)
from sentinel_sec.rag.ingest import build_knowledge_base
from sentinel_sec.rag.store import KnowledgeStore
from sentinel_sec.reporter import render_report, to_sarif
from sentinel_sec.skills import learn_skill, remove_skill
from sentinel_sec.sysenv import detect_host_profile
from sentinel_sec.user_prefs import VALID_FORMATS, load_prefs, set_pref


def _model_for(args: argparse.Namespace) -> str:
    prefs = load_prefs()
    use_fast = getattr(args, "fast", False) or bool(prefs.get("default_fast", False))
    return f"{MODEL_NAME}:fast" if use_fast else MODEL_NAME


def _format_for(args: argparse.Namespace) -> str:
    if getattr(args, "json", False):
        return "json"
    fmt = getattr(args, "format", None)
    if fmt:
        return fmt.lower()
    return str(load_prefs().get("default_format", "md")).lower()


def _emit_report(
    title: str,
    findings: list[Finding],
    target_snippet: str,
    rag_query: str,
    domain: str | None,
    use_llm: bool,
    fmt: str,
    extra_notes: str = "",
    model_override: str | None = None,
    sarif_path: str | None = None,
    out_path: str | None = None,
    baseline_path: str | None = None,
    save_baseline_path: str | None = None,
    root_dir: Path | None = None,
) -> int:
    if save_baseline_path:
        saved_n = save_baseline(findings, Path(save_baseline_path), root=root_dir)
        extra_notes = f"{extra_notes}\n\n_Baseline saved ({saved_n} fingerprints) -> `{save_baseline_path}`._".strip()

    if baseline_path and Path(baseline_path).exists():
        findings, sup_cnt = filter_new_regressions(findings, Path(baseline_path), root=root_dir)
        extra_notes = (
            f"{extra_notes}\n\n_Baseline diff applied (`{baseline_path}`): suppressed {sup_cnt} known finding(s); showing new regressions only._"
        ).strip()

    chunks = retrieve_context(rag_query, domain=domain, top_k=3)
    rag_cites = [{"citation": c.citation, "title": c.title, "score": round(c.score, 4)} for c in chunks]
    active_model = model_override or MODEL_NAME
    host_prof = detect_host_profile()

    if sarif_path:
        Path(sarif_path).write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")

    llm_json = None
    verifications = None
    if use_llm:
        prompt = build_audit_prompt(title, target_snippet, findings, chunks, extra_notes=extra_notes)
        llm_json = query_ollama_structured(prompt, model=active_model)
        patch_text = llm_json.get("hardened_patch", "")
        lang = llm_json.get("patch_language", "")
        if patch_text:
            verifications = verify_llm_response_patches(f"```{lang}\n{patch_text}\n```")

    rendered = render_report(
        fmt=fmt,
        title=title,
        findings=findings,
        rag_citations=rag_cites,
        extra_notes=extra_notes,
        llm_json=llm_json,
        verifications=verifications,
        host_profile=host_prof.to_dict(),
        host_summary=host_prof.to_prompt_summary(),
    )

    if out_path:
        Path(out_path).write_text(rendered, encoding="utf-8")
    print(rendered, flush=True)
    return 1 if any(f.severity in {"CRITICAL", "HIGH"} for f in findings) else 0


def cmd_build_kb(args: argparse.Namespace) -> int:
    stats = build_knowledge_base(
        embed=not args.no_embed,
        batch_size=args.batch_size,
        resume=args.resume,
        max_embed=args.max_embed,
    )
    print(json.dumps(stats, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    host = get_airgapped_ollama_host()
    prof = detect_host_profile()
    info: dict = {
        "model": MODEL_NAME,
        "version": __version__,
        "company": __company__,
        "creator": __creator__,
        "airgapped_ollama_host": host,
        "host_environment": prof.to_dict(),
        "preferences": load_prefs(),
        "kb_exists": KB_DB_PATH.exists(),
    }
    if KB_DB_PATH.exists():
        store = KnowledgeStore(KB_DB_PATH)
        try:
            info["kb_stats"] = store.stats()
            info["learned_skills"] = store.list_skills()
        finally:
            store.close()
    fmt = _format_for(args)
    if fmt == "yaml":
        print(yaml.safe_dump(info, sort_keys=False))
    elif fmt in {"md", "compact"}:
        print(
            f"# {MODEL_NAME} v{__version__} ({__company__})\n"
            f"- Creator: {__creator__}\n"
            f"- Host: {prof.to_prompt_summary()}\n"
            f"- Ollama: {host}\n"
            f"- Preferences: {json.dumps(info['preferences'])}\n"
            f"- KB Chunks: {info.get('kb_stats', {}).get('chunks', 0)} "
            f"(OSV={info.get('kb_stats', {}).get('osv_entries', 0)}, "
            f"EPSS={info.get('kb_stats', {}).get('epss_entries', 0)}, "
            f"KEV={info.get('kb_stats', {}).get('kev_entries', 0)})"
        )
    else:
        print(json.dumps(info, indent=2))
    return 0


def cmd_env(args: argparse.Namespace) -> int:
    prof = detect_host_profile()
    fmt = _format_for(args)
    if fmt == "json":
        print(json.dumps(prof.to_dict(), indent=2))
    elif fmt == "yaml":
        print(yaml.safe_dump(prof.to_dict(), sort_keys=False))
    elif fmt == "compact":
        print(prof.to_prompt_summary())
    else:
        lines = [
            "# Host Environment Profile",
            f"- **OS:** {prof.os_family} ({prof.os_detail})",
            f"- **Architecture:** {prof.arch} | **CPU Cores:** {prof.cpu_cores} | **RAM:** {prof.ram_total_gb or 'unknown'} GB",
            f"- **Runtime Flags:** container={prof.is_container}, wsl={prof.is_wsl}, termux={prof.is_termux}",
            f"- **Shell:** {prof.shell_hint}",
            f"- **Recommended Ollama Tier:** `{prof.recommended_model_tier}`",
            "",
            "## OS-Native Hardening Focus",
        ]
        lines.extend(f"- {item}" for item in prof.hardening_focus)
        print("\n".join(lines))
    return 0


def cmd_config(args: argparse.Namespace) -> int:
    if args.cfg_action == "show":
        print(json.dumps(load_prefs(), indent=2))
        return 0
    if args.cfg_action == "set":
        updated = set_pref(args.key, args.value)
        print(json.dumps(updated, indent=2))
        return 0
    return 1


def cmd_audit_code(args: argparse.Namespace) -> int:
    target = Path(args.path)
    findings = analyze_code_path(target)
    if target.is_file():
        snippet = target.read_text(encoding="utf-8", errors="replace")
    else:
        snippet = "\n".join(f"[{f.severity}] {f.file_path}:{f.line} {f.rule_id}: {f.evidence}" for f in findings[:40])
    query = "OWASP " + " ".join({f.cwe for f in findings[:5] if f.cwe}) + " " + " ".join(
        {f.title.split("(")[0] for f in findings[:4]}
    )
    return _emit_report(
        f"Code Security & Bug Audit: {target}",
        findings,
        snippet,
        query,
        "owasp",
        not args.no_llm,
        _format_for(args),
        model_override=_model_for(args),
        sarif_path=args.sarif,
        out_path=args.out,
        baseline_path=args.baseline,
        save_baseline_path=args.save_baseline,
        root_dir=target if target.is_dir() else target.parent,
    )


def cmd_audit_app(args: argparse.Namespace) -> int:
    target = Path(args.path)
    findings: list[Finding] = []
    findings.extend(analyze_code_path(target))
    findings.extend(analyze_iac_path(target))

    for fp in iter_files(target):
        lname = fp.name.lower()
        if lname == "dockerfile" or lname.startswith("dockerfile.") or lname.endswith(".dockerfile"):
            findings.extend(analyze_dockerfile(fp))
        elif "compose" in lname and fp.suffix.lower() in {".yml", ".yaml"}:
            findings.extend(analyze_compose(fp))
        elif lname in {"package.json", "package-lock.json", "poetry.lock", "go.mod", "cargo.toml"} or (
            lname.startswith("requirements") and lname.endswith(".txt")
        ):
            findings.extend(scan_dependencies_offline(fp))
        elif fp.suffix.lower() == ".service":
            findings.extend(analyze_systemd_unit(fp))
        elif "sysctl" in lname and fp.suffix.lower() == ".conf":
            s_findings, _ = analyze_sysctl(fp)
            findings.extend(s_findings)

    root = target if target.is_dir() else target.parent
    findings = sort_findings(filter_suppressed_findings(findings, root))
    snippet = "\n".join(f"[{f.severity}] {f.file_path}:{f.line} {f.rule_id}: {f.evidence}" for f in findings[:45])
    query = "application security OWASP container dependency IaC hardening " + " ".join({f.rule_id for f in findings[:6]})
    return _emit_report(
        f"Full-App SecOps & Bug Audit: {target}",
        findings,
        snippet or "No findings.",
        query,
        None,
        not args.no_llm,
        _format_for(args),
        model_override=_model_for(args),
        sarif_path=args.sarif,
        out_path=args.out,
        baseline_path=args.baseline,
        save_baseline_path=args.save_baseline,
        root_dir=root,
    )


def cmd_audit_docker(args: argparse.Namespace) -> int:
    target = Path(args.path)
    text = target.read_text(encoding="utf-8", errors="replace")
    extra = ""
    if target.suffix.lower() in {".yml", ".yaml"} or "compose" in target.name.lower():
        findings = analyze_compose(target, text)
    else:
        findings = analyze_dockerfile(target, text)
        hardened = generate_hardened_dockerfile(text)
        extra = f"## Deterministic Hardened Dockerfile\n```dockerfile\n{hardened}\n```"
    query = "Docker security sandboxing non-root capabilities " + " ".join({f.title for f in findings[:5]})
    return _emit_report(
        f"Dockerfile Sandbox Audit: {target}",
        findings,
        text,
        query,
        "docker",
        not args.no_llm,
        _format_for(args),
        extra,
        model_override=_model_for(args),
        sarif_path=args.sarif,
        out_path=args.out,
    )


def cmd_audit_kernel(args: argparse.Namespace) -> int:
    target = Path(args.path)
    text = target.read_text(encoding="utf-8", errors="replace")
    extra = ""
    first_lines = text.splitlines()[:40]
    if target.suffix.lower() == ".service" or "[service]" in text.lower():
        findings = analyze_systemd_unit(target, text)
        extra = f"## Generated systemd Drop-In\n```ini\n{generate_systemd_override(findings)}\n```"
        query = "systemd sandboxing seccomp NoNewPrivileges ProtectSystem capabilities"
    elif any(ln.strip().startswith(("CONFIG_", "# CONFIG_")) for ln in first_lines):
        findings = analyze_kconfig(target, text)
        extra = f"## Generated KSPP Kernel Config Fragment\n```ini\n{generate_kconfig_fragment(findings)}\n```"
        query = "Linux kernel kconfig self-protection KSPP STRICT_KERNEL_RWX RANDOMIZE_BASE"
    elif "cmdline" in target.name.lower() or (len(text.splitlines()) <= 3 and "." not in text.split("=")[0]):
        findings = analyze_kernel_cmdline(target, text)
        query = "Linux kernel cmdline pti=on slab_nomerge init_on_alloc iommu"
    else:
        findings, patch = analyze_sysctl(target, text)
        extra = f"## Generated Hardened Drop-In\n```ini\n{patch}\n```"
        query = "Linux kernel sysctl hardening kptr_restrict ptrace_scope bpf protected_symlinks"
    return _emit_report(
        f"Linux Kernel Hardening Audit: {target}",
        findings,
        text,
        query,
        "kernel",
        not args.no_llm,
        _format_for(args),
        extra,
        model_override=_model_for(args),
        sarif_path=args.sarif,
        out_path=args.out,
    )


def cmd_triage(args: argparse.Namespace) -> int:
    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
        label = args.file
    else:
        text = " ".join(args.text)
        label = "cli-input"
    findings, meta = triage_text(text, source_label=label)
    notes_parts = []
    if meta["kev_hits"]:
        notes_parts.append("### CISA KEV Matches\n```json\n" + json.dumps(meta["kev_hits"], indent=2) + "\n```")
    if meta["epss_hits"]:
        notes_parts.append("### FIRST EPSS Scores\n```json\n" + json.dumps(meta["epss_hits"], indent=2) + "\n```")
    if meta["cwe_hits"]:
        notes_parts.append("### MITRE CWE Mitigations\n```json\n" + json.dumps(meta["cwe_hits"][:5], indent=2) + "\n```")
    query = "vulnerability triage remediation " + " ".join(meta["cves"] + meta["cwes"]) + " " + text[:200]
    return _emit_report(
        f"Vulnerability Triage: {label}",
        findings,
        text,
        query,
        "triage",
        not args.no_llm,
        _format_for(args),
        "\n\n".join(notes_parts),
        model_override=_model_for(args),
        sarif_path=args.sarif,
        out_path=args.out,
    )


def cmd_ask(args: argparse.Namespace) -> int:
    q = " ".join(args.question)
    fmt = _format_for(args)
    chunks = retrieve_context(q, domain=args.domain, skill_name=args.skill, top_k=5)
    cites = [{"citation": c.citation, "title": c.title, "score": round(c.score, 4)} for c in chunks]

    if args.no_llm:
        if fmt == "json":
            print(json.dumps({"query": q, "citations": cites, "snippets": [c.content for c in chunks]}, indent=2))
        elif fmt == "yaml":
            print(yaml.safe_dump({"query": q, "citations": cites}, sort_keys=False))
        else:
            print(f"# Offline RAG Results for: {q}\n", flush=True)
            for c in chunks:
                print(f"### [{c.citation}] {c.title} (score={c.score:.4f})\n{c.content}\n", flush=True)
        return 0

    images = [Path(args.image)] if getattr(args, "image", None) else None
    active_model = _model_for(args)
    if images and ":fast" not in active_model:
        # Vision capability is provided by the multimodal :fast (Gemma 3 4B) edition
        active_model = f"{MODEL_NAME}:fast"

    prompt = (
        f"Analyze the attached image carefully and answer strictly from what is visible in the image:\n{q}"
        if images
        else build_ask_prompt(q, chunks)
    )
    if fmt == "json":
        ans = query_ollama_structured(prompt, model=active_model, schema=ASK_JSON_SCHEMA, images=images)
        ans["citations"] = cites
        print(json.dumps(ans, indent=2), flush=True)
        return 0
    if fmt == "yaml":
        ans = query_ollama_structured(prompt, model=active_model, schema=ASK_JSON_SCHEMA, images=images)
        ans["citations"] = cites
        print(yaml.safe_dump(ans, sort_keys=False), flush=True)
        return 0

    for token in query_ollama(prompt, model=active_model, stream=True, images=images):
        print(token, end="", flush=True)
    print()
    return 0


def cmd_learn(args: argparse.Namespace) -> int:
    res = learn_skill(
        source=args.source,
        skill_name=args.skill,
        domain=args.domain,
        embed=not args.no_embed,
        max_embed=args.max_embed,
    )
    print(json.dumps(res, indent=2))
    return 0


def cmd_skills(args: argparse.Namespace) -> int:
    if args.skills_action == "list":
        store = KnowledgeStore(KB_DB_PATH)
        try:
            print(json.dumps(store.list_skills(), indent=2))
        finally:
            store.close()
        return 0
    if args.skills_action == "remove":
        deleted = remove_skill(args.name)
        print(json.dumps({"removed_skill": args.name, "chunks_deleted": deleted}, indent=2))
        return 0
    return 1


def cmd_cheatsheet(_: argparse.Namespace) -> int:
    cs = PROJECT_ROOT / "audit_cheatsheet.md"
    print(cs.read_text(encoding="utf-8"))
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    res = run_agent(
        workspace=Path(args.path),
        goal=args.goal,
        model=_model_for(args),
        apply_changes=args.apply,
        max_steps=args.max_steps,
    )
    rendered = format_agent_result(res, fmt=_format_for(args))
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    print(rendered, flush=True)
    return 0


def cmd_shell(_: argparse.Namespace) -> int:
    """Accessible interactive guided console for any OS user."""
    prof = detect_host_profile()
    print(
        f"\n{MODEL_NAME} v{__version__} | {__company__} (Creator: {__creator__})\n"
        f"Host: {prof.os_family} ({prof.arch}) | RAM: {prof.ram_total_gb or '?'} GB | Format: {load_prefs()['default_format']}\n"
        "1) Audit App Folder   2) Audit Code/Bugs   3) Audit Dockerfile\n"
        "4) Audit Kernel/OS    5) Triage CVEs/Deps  6) Learn Skill (GitHub/MD)\n"
        "7) Ask Question       8) Change Format     9) Autonomous Agent   0) Exit\n"
    )
    while True:
        try:
            choice = input("sentinel-sec> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice in {"0", "q", "quit", "exit"}:
            return 0
        try:
            if choice == "1":
                p = input("Folder path [.]: ").strip() or "."
                main(["audit-app", p, "--no-llm"])
            elif choice == "2":
                p = input("File or folder path: ").strip()
                main(["audit-code", p, "--no-llm"])
            elif choice == "3":
                p = input("Dockerfile or compose path: ").strip()
                main(["audit-docker", p, "--no-llm"])
            elif choice == "4":
                p = input("sysctl/.config/.service path: ").strip()
                main(["audit-kernel", p, "--no-llm"])
            elif choice == "5":
                p = input("CVE ID or manifest path: ").strip()
                if Path(p).exists():
                    main(["triage", "-f", p, "--no-llm"])
                else:
                    main(["triage", p, "--no-llm"])
            elif choice == "6":
                src = input("GitHub URL or local Markdown path: ").strip()
                name = input("Skill name: ").strip()
                main(["learn", src, "--skill", name, "--no-embed"])
            elif choice == "7":
                q = input("Question: ").strip()
                main(["ask", q, "--fast"])
            elif choice == "8":
                fmt = input(f"Default format ({'/'.join(VALID_FORMATS)}): ").strip()
                main(["config", "set", "format", fmt])
            elif choice == "9":
                p = input("Workspace path [.]: ").strip() or "."
                g = input("Goal [Audit and harden workspace]: ").strip() or "Audit and harden workspace"
                main(["agent", p, "--goal", g, "--fast"])
            else:
                print("Choose 0-9.")
        except Exception as exc:
            print(f"Error: {exc}")


def cmd_gen_seccomp(args: argparse.Namespace) -> int:
    profile = json.dumps(generate_seccomp_profile(), indent=2)
    if args.out:
        Path(args.out).write_text(profile + "\n", encoding="utf-8")
        print(json.dumps({"seccomp_profile_written": args.out}, indent=2))
    else:
        print(profile)
    return 0


def cmd_install_hook(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    hooks_dir = repo / ".git" / "hooks"
    if not hooks_dir.parent.exists():
        raise FileNotFoundError(f"Not a git repository: {repo}")
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    hook_script = (
        "#!/usr/bin/env sh\n"
        "# Installed by cassiusstudio/sentinel-sec (Cassius Studio)\n"
        "set -e\n"
        'STAGED=$(git diff --cached --name-only --diff-filter=ACM)\n'
        '[ -z "$STAGED" ] && exit 0\n'
        'for f in $STAGED; do\n'
        '  [ -f "$f" ] && python -m sentinel_sec audit-code "$f" --no-llm --format compact || exit 1\n'
        "done\n"
    )
    hook_path.write_text(hook_script, encoding="utf-8")
    print(json.dumps({"installed_pre_commit_hook": str(hook_path)}, indent=2))
    return 0


def _add_audit_flags(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--no-llm", action="store_true", help="Run deterministic + RAG checks without Ollama synthesis")
    sp.add_argument("--fast", action="store_true", help="Use fast 4B local model variant")
    sp.add_argument("-F", "--format", choices=list(VALID_FORMATS), default=None, help="Output format")
    sp.add_argument("--json", action="store_true", help="Shorthand for --format json")
    sp.add_argument("--sarif", default=None, help="Write SARIF v2.1.0 report to path")
    sp.add_argument("--out", default=None, help="Write rendered report to path")
    sp.add_argument("--baseline", default=None, help="Compare against baseline JSON and show new regressions only")
    sp.add_argument("--save-baseline", default=None, help="Save current findings fingerprints as baseline JSON")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel-sec", description="Air-gapped SecOps RAG, bug finder & hardening CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    kb = sub.add_parser("build-kb", help="Build offline SQLite FTS5 + embedding knowledge base")
    kb.add_argument("--no-embed", action="store_true", help="Skip nomic-embed-text vectorization")
    kb.add_argument("--batch-size", type=int, default=32)
    kb.add_argument("--resume", action="store_true", help="Embed remaining NULL chunks without wiping DB")
    kb.add_argument("--max-embed", type=int, default=None, help="Maximum chunks to vectorize in this pass")
    kb.set_defaults(func=cmd_build_kb)

    st = sub.add_parser("status", help="Show model, creator, host environment, preferences, and KB status")
    st.add_argument("-F", "--format", choices=["json", "yaml", "md", "compact"], default="json")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_status)

    ev = sub.add_parser("env", help="Detect host OS (Windows/Linux/macOS/Android Termux), arch, RAM, and hardening focus")
    ev.add_argument("-F", "--format", choices=["md", "json", "yaml", "compact"], default=None)
    ev.add_argument("--json", action="store_true")
    ev.set_defaults(func=cmd_env)

    cfg = sub.add_parser("config", help="View or update persistent user preferences (format, fast, plain)")
    cfg_sub = cfg.add_subparsers(dest="cfg_action", required=True)
    cfg_sub.add_parser("show", help="Show current preferences")
    cfg_set = cfg_sub.add_parser("set", help="Set preference key and value")
    cfg_set.add_argument("key", help="format | fast | plain")
    cfg_set.add_argument("value", help="Value (e.g. json, md, sarif, yaml, csv, html, compact, true, false)")
    cfg.set_defaults(func=cmd_config)

    for name, fn, help_txt in [
        ("audit-app", cmd_audit_app, "Full-app scan (code bugs + OWASP + taint + Docker + deps + kernel)"),
        ("audit-code", cmd_audit_code, "Scan file/directory for OWASP Top 10, taint & app bugs"),
        ("audit-docker", cmd_audit_docker, "Analyze Dockerfile or docker-compose.yml sandboxing"),
        ("audit-kernel", cmd_audit_kernel, "Audit Linux sysctl, kernel .config, cmdline, or systemd unit"),
    ]:
        sp = sub.add_parser(name, help=help_txt)
        sp.add_argument("path", help="Target file or directory")
        _add_audit_flags(sp)
        sp.set_defaults(func=fn)

    tr = sub.add_parser("triage", help="Triage CVEs, CWEs, or dependency manifests offline")
    tr.add_argument("text", nargs="*", help="CVE IDs or vulnerability description")
    tr.add_argument("-f", "--file", help="Path to requirements.txt/package.json/go.mod/CVE report")
    _add_audit_flags(tr)
    tr.set_defaults(func=cmd_triage)

    ak = sub.add_parser("ask", help="Ask sentinel-sec a grounded air-gapped SecOps question")
    ak.add_argument("question", nargs="+")
    ak.add_argument("--domain", choices=["owasp", "docker", "kernel", "triage", "custom"], default=None)
    ak.add_argument("--skill", default=None, help="Restrict retrieval to a user-learned skill name")
    ak.add_argument("--fast", action="store_true", help="Use fast 4B multimodal local model variant")
    ak.add_argument("--image", default=None, help="Attach screenshot/image for offline vision security analysis")
    ak.add_argument("--no-llm", action="store_true", help="Print retrieved RAG evidence only")
    ak.add_argument("-F", "--format", choices=["md", "json", "yaml"], default=None)
    ak.add_argument("--json", action="store_true")
    ak.set_defaults(func=cmd_ask)

    lr = sub.add_parser("learn", help="Learn a new skill from a GitHub repo or offline Markdown/doc path")
    lr.add_argument("source", help="GitHub URL (https://github.com/org/repo), org/repo, or local file/dir path")
    lr.add_argument("--skill", required=True, help="Skill identifier (e.g. ebpf-hardening, aws-iam)")
    lr.add_argument("--domain", choices=["owasp", "docker", "kernel", "triage", "custom"], default="custom")
    lr.add_argument("--no-embed", action="store_true", help="Index in FTS5 immediately without vectorizing")
    lr.add_argument("--max-embed", type=int, default=200, help="Max chunks to vectorize with nomic-embed-text")
    lr.set_defaults(func=cmd_learn)

    sk = sub.add_parser("skills", help="List or remove user-learned skills")
    sk_sub = sk.add_subparsers(dest="skills_action", required=True)
    sk_sub.add_parser("list", help="List all learned skills")
    sk_rm = sk_sub.add_parser("remove", help="Remove a learned skill")
    sk_rm.add_argument("name", help="Skill name to remove")
    sk.set_defaults(func=cmd_skills)

    sh = sub.add_parser("shell", help="Launch accessible interactive SecOps menu")
    sh.set_defaults(func=cmd_shell)

    ag = sub.add_parser("agent", help="Run autonomous air-gapped ReAct SecOps agent on a workspace")
    ag.add_argument("path", nargs="?", default=".", help="Workspace directory to inspect/harden")
    ag.add_argument(
        "--goal",
        default="Audit workspace for vulnerabilities, bugs, container & kernel risks, stage/verify fixes, and summarize.",
        help="Agent mission goal",
    )
    ag.add_argument("--apply", action="store_true", help="Apply verified patches in workspace (creates .sentinel.bak)")
    ag.add_argument("--max-steps", type=int, default=8, help="Max ReAct reasoning steps")
    ag.add_argument("--fast", action="store_true", help="Use fast 4B local model variant")
    ag.add_argument("-F", "--format", choices=["md", "json", "yaml", "compact"], default=None)
    ag.add_argument("--json", action="store_true")
    ag.add_argument("--out", default=None, help="Write agent report to path")
    ag.set_defaults(func=cmd_agent)

    cs = sub.add_parser("cheatsheet", help="Print the SecOps Audit Cheatsheet")
    cs.set_defaults(func=cmd_cheatsheet)

    sc = sub.add_parser("gen-seccomp", help="Generate hardened deny-by-default OCI seccomp.json profile")
    sc.add_argument("--out", default=None, help="Write seccomp JSON profile to file")
    sc.set_defaults(func=cmd_gen_seccomp)

    hk = sub.add_parser("install-hook", help="Install air-gapped git pre-commit security hook")
    hk.add_argument("--repo", default=".", help="Git repository root")
    hk.set_defaults(func=cmd_install_hook)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
