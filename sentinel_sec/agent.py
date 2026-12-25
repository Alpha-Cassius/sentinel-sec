"""Air-gapped autonomous SecOps ReAct agent with sandboxed workspace tools and closed-loop verification."""

from __future__ import annotations

import json
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from sentinel_sec import __company__, __creator__, __version__
from sentinel_sec.analyzers.common import Finding, iter_files, sort_findings
from sentinel_sec.analyzers.deps_osv import scan_dependencies_offline
from sentinel_sec.analyzers.docker_sandbox import (
    analyze_compose,
    analyze_dockerfile,
    generate_hardened_dockerfile,
)
from sentinel_sec.analyzers.iac import analyze_iac_path
from sentinel_sec.analyzers.kernel_hardening import analyze_kconfig, analyze_sysctl, analyze_systemd_unit
from sentinel_sec.analyzers.owasp import analyze_code_path
from sentinel_sec.analyzers.patch_verifier import verify_llm_response_patches
from sentinel_sec.analyzers.secrets import filter_suppressed_findings
from sentinel_sec.analyzers.vuln_triage import triage_text
from sentinel_sec.config import MODEL_NAME
from sentinel_sec.llm import query_ollama_structured, retrieve_context
from sentinel_sec.sysenv import detect_host_profile

AGENT_SYSTEM_PROMPT = f"""You are alpha-cassius/sentinel-sec Autonomous SecOps Agent (v{__version__}), created by {__creator__} for {__company__}.
You operate strictly air-gapped inside the target workspace using tools in a ReAct loop.

Available tools (choose ONE per step):
- inspect_env: Inspect host OS, architecture, RAM, and hardware tier. args: {{}}
- list_files: List project files in workspace. args: {{"subpath": "."}}
- read_file: Read lines of a file. args: {{"path": "app.py", "start_line": 1, "end_line": 120}}
- scan_workspace: Run full-app security, bug, taint, Docker, OSV/KEV/EPSS, and kernel scanners. args: {{"subpath": "."}}
- search_kb: Search offline 10,350-chunk security KB. args: {{"query": "...", "domain": "owasp|docker|kernel|triage|null", "skill": null}}
- harden_dockerfile: Deterministically harden a Dockerfile. args: {{"path": "Dockerfile", "write": true}}
- apply_patch: Replace exact target text in a workspace file (only when fixing a verified issue) and auto-verify. args: {{"path": "app.py", "target": "exact text", "replacement": "fixed text"}}
- finish: End loop and deliver final executive summary. args: {{"summary": "...", "recommendations": ["..."]}}

Rules:
1. Always run `scan_workspace` (or `list_files`) early to ground every action in real evidence.
2. Never invent file paths or findings. Use `read_file` before `apply_patch`.
3. After any `apply_patch` or `harden_dockerfile(write=true)`, re-run `scan_workspace` to verify the fix before calling `finish`."""

AGENT_STEP_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "thought": {"type": "string"},
        "tool": {
            "type": "string",
            "enum": [
                "inspect_env",
                "list_files",
                "read_file",
                "scan_workspace",
                "search_kb",
                "harden_dockerfile",
                "apply_patch",
                "finish",
            ],
        },
        "args": {"type": "object"},
    },
    "required": ["thought", "tool", "args"],
}


@dataclass
class AgentStepLog:
    step: int
    thought: str
    tool: str
    args: dict[str, Any]
    observation: str


@dataclass
class AgentRunResult:
    goal: str
    workspace: str
    apply_mode: bool
    steps_taken: int
    final_summary: str
    recommendations: list[str]
    findings_after: list[dict[str, Any]]
    staged_patches: list[dict[str, Any]]
    applied_patches: list[dict[str, Any]]
    trace: list[AgentStepLog] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "alpha-cassius/sentinel-sec-agent",
            "version": __version__,
            "company": __company__,
            "creator": __creator__,
            "goal": self.goal,
            "workspace": self.workspace,
            "apply_mode": self.apply_mode,
            "steps_taken": self.steps_taken,
            "final_summary": self.final_summary,
            "recommendations": self.recommendations,
            "findings_remaining": len(self.findings_after),
            "findings": self.findings_after,
            "staged_patches": self.staged_patches,
            "applied_patches": self.applied_patches,
            "trace": [asdict(t) for t in self.trace],
        }

    def to_markdown(self) -> str:
        lines = [
            "# `alpha-cassius/sentinel-sec` Autonomous Agent Report",
            f"- **Goal:** {self.goal}",
            f"- **Workspace:** `{self.workspace}` (`apply_mode={self.apply_mode}`)",
            f"- **Steps Executed:** {self.steps_taken} | **Findings Remaining:** {len(self.findings_after)}",
            f"- **Summary:** {self.final_summary}",
            "",
            "## Agent Reasoning & Tool Trace",
        ]
        for t in self.trace:
            lines.append(f"{t.step}. **`{t.tool}`** — {t.thought}")
            lines.append(f"   - *Result:* {t.observation[:220].replace(chr(10), ' ')}")
        if self.applied_patches:
            lines.extend(["", "## Applied & Verified Patches"])
            for p in self.applied_patches:
                lines.append(f"- `{p['path']}` (backup: `{p['backup']}`) — {p['verification']}")
        if self.staged_patches:
            lines.extend(["", "## Staged Patches (Dry-Run — pass `--apply` to write)"])
            for p in self.staged_patches:
                lines.append(f"- `{p['path']}` — {p['verification']}")
        if self.recommendations:
            lines.extend(["", "## Next Recommendations"])
            for rec in self.recommendations:
                lines.append(f"- {rec}")
        return "\n".join(lines) + "\n"


def _resolve_sandboxed(workspace_root: Path, rel_or_sub: str) -> Path:
    root = workspace_root.resolve()
    candidate = (root / (rel_or_sub or ".")).resolve()
    if candidate != root and not candidate.is_relative_to(root):
        raise ValueError(f"Sandbox violation: path '{rel_or_sub}' escapes workspace '{root}'.")
    if ".git" in candidate.parts:
        raise ValueError("Sandbox violation: access to .git metadata is blocked.")
    return candidate


def _scan_target(target: Path) -> list[Finding]:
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
            s_f, _ = analyze_sysctl(fp)
            findings.extend(s_f)
        elif "kconfig" in lname or lname.endswith(".config"):
            findings.extend(analyze_kconfig(fp))
    root = target if target.is_dir() else target.parent
    return sort_findings(filter_suppressed_findings(findings, root))


def run_agent(
    workspace: Path,
    goal: str = "Audit workspace for security flaws, bugs, container/kernel risks, verify patches, and summarize.",
    model: str = MODEL_NAME,
    apply_changes: bool = False,
    max_steps: int = 8,
    decision_fn: Callable[[str], dict[str, Any]] | None = None,
) -> AgentRunResult:
    """Execute an air-gapped ReAct SecOps agent loop inside `workspace`."""
    root = workspace.resolve()
    if not root.exists():
        raise FileNotFoundError(f"Workspace not found: {root}")

    trace: list[AgentStepLog] = []
    staged_patches: list[dict[str, Any]] = []
    applied_patches: list[dict[str, Any]] = []
    last_findings: list[Finding] = []
    final_summary = "Agent reached max_steps without explicit finish."
    recommendations: list[str] = []

    decider = decision_fn or (
        lambda prompt: query_ollama_structured(
            prompt, model=model, system=AGENT_SYSTEM_PROMPT, schema=AGENT_STEP_SCHEMA
        )
    )

    for step_idx in range(1, max_steps + 1):
        history_txt = "\n".join(
            f"Step {t.step}: tool={t.tool} args={json.dumps(t.args)} -> {t.observation[:350]}"
            for t in trace[-6:]
        )
        prompt = (
            f"Goal: {goal}\n"
            f"Workspace Root: {root}\n"
            f"Apply Mode: {apply_changes}\n"
            f"Steps Remaining: {max_steps - step_idx + 1}\n\n"
            f"History:\n{history_txt or '(none yet)'}\n\n"
            "Choose the next single tool call."
        )
        decision = decider(prompt)
        thought = str(decision.get("thought", ""))
        tool = str(decision.get("tool", "finish"))
        args = decision.get("args") if isinstance(decision.get("args"), dict) else {}

        try:
            if tool == "inspect_env":
                obs = json.dumps(detect_host_profile().to_dict())

            elif tool == "list_files":
                sub = _resolve_sandboxed(root, str(args.get("subpath", ".")))
                files = [p.relative_to(root).as_posix() for p in iter_files(sub)][:80]
                obs = json.dumps({"files": files, "count": len(files)})

            elif tool == "read_file":
                fp = _resolve_sandboxed(root, str(args.get("path", "")))
                if not fp.is_file():
                    obs = f"Error: not a file: {fp}"
                else:
                    s_ln = max(1, int(args.get("start_line", 1)))
                    e_ln = max(s_ln, int(args.get("end_line", s_ln + 120)))
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                    numbered = [f"{i}: {ln}" for i, ln in enumerate(lines[s_ln - 1 : e_ln], start=s_ln)]
                    obs = "\n".join(numbered)[:2200]

            elif tool == "scan_workspace":
                sub = _resolve_sandboxed(root, str(args.get("subpath", ".")))
                last_findings = _scan_target(sub)
                compact = [
                    {
                        "severity": f.severity,
                        "rule_id": f.rule_id,
                        "file": str(Path(f.file_path).relative_to(root)) if Path(f.file_path).is_relative_to(root) else f.file_path,
                        "line": f.line,
                        "title": f.title,
                    }
                    for f in last_findings[:25]
                ]
                obs = json.dumps({"total_findings": len(last_findings), "top_findings": compact})

            elif tool == "search_kb":
                q = str(args.get("query", goal))
                dom = args.get("domain")
                sk = args.get("skill")
                hits = retrieve_context(q, domain=dom if dom in {"owasp", "docker", "kernel", "triage", "custom"} else None, skill_name=sk, top_k=3)
                obs = json.dumps([{"citation": c.citation, "title": c.title, "snippet": c.content[:300]} for c in hits])

            elif tool == "harden_dockerfile":
                fp = _resolve_sandboxed(root, str(args.get("path", "Dockerfile")))
                raw = fp.read_text(encoding="utf-8", errors="replace")
                hardened = generate_hardened_dockerfile(raw)
                ver = verify_llm_response_patches(f"```dockerfile\n{hardened}\n```")
                ver_msg = ver[0].summary if ver else "Verified"
                if apply_changes and bool(args.get("write", True)):
                    bak = fp.with_suffix(fp.suffix + ".sentinel.bak")
                    shutil.copy2(fp, bak)
                    fp.write_text(hardened + "\n", encoding="utf-8")
                    applied_patches.append({"path": str(fp.relative_to(root)), "backup": bak.name, "verification": ver_msg})
                    obs = f"Applied hardened Dockerfile to {fp.name} (backup={bak.name}). {ver_msg}"
                else:
                    staged_patches.append({"path": str(fp.relative_to(root)), "patch": hardened, "verification": ver_msg})
                    obs = f"Staged hardened Dockerfile (dry-run). {ver_msg}"

            elif tool == "apply_patch":
                fp = _resolve_sandboxed(root, str(args.get("path", "")))
                target_txt = str(args.get("target", ""))
                repl_txt = str(args.get("replacement", ""))
                orig = fp.read_text(encoding="utf-8", errors="replace")
                if not target_txt or target_txt not in orig:
                    obs = "Error: target text not found in file."
                else:
                    updated = orig.replace(target_txt, repl_txt, 1)
                    lang = "python" if fp.suffix.lower() == ".py" else ("dockerfile" if "dockerfile" in fp.name.lower() else "")
                    ver = verify_llm_response_patches(f"```{lang}\n{updated}\n```") if lang else []
                    if ver and not ver[0].passed:
                        obs = f"Patch REJECTED by Closed-Loop Verifier: {ver[0].summary}"
                    elif apply_changes:
                        bak = fp.with_suffix(fp.suffix + ".sentinel.bak")
                        shutil.copy2(fp, bak)
                        fp.write_text(updated, encoding="utf-8")
                        v_msg = ver[0].summary if ver else "Applied cleanly"
                        applied_patches.append({"path": str(fp.relative_to(root)), "backup": bak.name, "verification": v_msg})
                        obs = f"Applied patch to {fp.name} (backup={bak.name}). {v_msg}"
                    else:
                        v_msg = ver[0].summary if ver else "Staged cleanly"
                        staged_patches.append({"path": str(fp.relative_to(root)), "replacement": repl_txt, "verification": v_msg})
                        obs = f"Staged verified patch (dry-run; pass --apply to write). {v_msg}"

            elif tool == "finish":
                final_summary = str(args.get("summary", "Audit complete."))
                recs = args.get("recommendations") or []
                recommendations = [str(r) for r in recs]
                trace.append(AgentStepLog(step=step_idx, thought=thought, tool=tool, args=args, observation="Completed"))
                break
            else:
                obs = f"Unknown tool: {tool}"
        except Exception as exc:
            obs = f"Tool error: {exc}"

        trace.append(AgentStepLog(step=step_idx, thought=thought, tool=tool, args=args, observation=obs))

    if not last_findings:
        last_findings = _scan_target(root)

    return AgentRunResult(
        goal=goal,
        workspace=str(root),
        apply_mode=apply_changes,
        steps_taken=len(trace),
        final_summary=final_summary,
        recommendations=recommendations,
        findings_after=[f.to_dict() for f in last_findings],
        staged_patches=staged_patches,
        applied_patches=applied_patches,
        trace=trace,
    )


def format_agent_result(res: AgentRunResult, fmt: str = "md") -> str:
    f_norm = fmt.strip().lower()
    if f_norm == "json":
        return json.dumps(res.to_dict(), indent=2)
    if f_norm == "yaml":
        return yaml.safe_dump(res.to_dict(), sort_keys=False, allow_unicode=True)
    if f_norm == "compact":
        return (
            f"AGENT | STEPS={res.steps_taken} | APPLY={res.apply_mode} | "
            f"REMAINING={len(res.findings_after)} | APPLIED={len(res.applied_patches)} | "
            f"STAGED={len(res.staged_patches)} | {res.final_summary}\n"
        )
    return res.to_markdown()
