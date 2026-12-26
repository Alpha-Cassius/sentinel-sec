"""Air-gapped Ollama inference & structured JSON RAG audit synthesizer."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Iterator

import requests

from sentinel_sec.analyzers.common import Finding, format_findings_markdown
from sentinel_sec.config import KB_DB_PATH, MODEL_NAME, get_airgapped_ollama_host
from sentinel_sec.rag.store import KnowledgeStore, RetrievedChunk
from sentinel_sec.sysenv import detect_host_profile

SYSTEM_AUDIT_PROMPT = """You are cassiusstudio/sentinel-sec, created by Vaibhav Pandey (Founder & Director of Cassius Studio, creative technologist and distributed systems architect) and built under Cassius Studio (https://cassiusstudio.in — a boutique digital laboratory est. 2026 specializing in Deterministic AI Architecture, 3D spatial web platforms, autonomous AI models/RAG, and native desktop/Android engineering).
Rules:
1. Be concise, forensic, and structured. Never write conversational filler or long prose.
2. Never invent CVE IDs, file paths, line numbers, or sysctl keys not present in the provided context or deterministic findings.
3. Adapt remediation & verification commands to the user's detected host OS (Linux, macOS/Apple, Android/Termux, Windows, or container) unless auditing a target artifact for another OS.
4. Evaluate risks defensively through Hacker, Cracker (tamper/client-trust), Programmer, Vibe Coder (AI shortcuts), and Common Man (plain-world impact) perspectives, providing minimal verified patches and safe regression checks."""

AUDIT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "executive_summary": {"type": "string"},
        "top_actions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "priority": {"type": "string"},
                    "target": {"type": "string"},
                    "fix": {"type": "string"},
                    "verify_cmd": {"type": "string"},
                },
                "required": ["priority", "target", "fix", "verify_cmd"],
            },
        },
        "patch_language": {"type": "string"},
        "hardened_patch": {"type": "string"},
    },
    "required": ["executive_summary", "top_actions", "patch_language", "hardened_patch"],
}

ASK_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "findings_or_risks": {"type": "array", "items": {"type": "string"}},
        "commands_or_fixes": {"type": "array", "items": {"type": "string"}},
        "verification": {"type": "string"},
    },
    "required": ["summary", "findings_or_risks", "commands_or_fixes", "verification"],
}


def retrieve_context(
    query: str,
    domain: str | None = None,
    skill_name: str | None = None,
    top_k: int = 6,
) -> list[RetrievedChunk]:
    if not KB_DB_PATH.exists():
        return []
    store = KnowledgeStore(KB_DB_PATH)
    try:
        return store.search(query, domain=domain, skill_name=skill_name, top_k=top_k)
    finally:
        store.close()


def format_rag_context(chunks: list[RetrievedChunk], max_chars_per_chunk: int = 650) -> str:
    if not chunks:
        return "No offline RAG chunks retrieved (run `python -m sentinel_sec build-kb` first)."
    blocks = []
    for c in chunks:
        blocks.append(f"### [{c.citation}] {c.title}\n{c.content[:max_chars_per_chunk]}")
    return "\n\n".join(blocks)


def build_audit_prompt(
    task_label: str,
    target_content: str,
    findings: list[Finding],
    chunks: list[RetrievedChunk],
    extra_notes: str = "",
) -> str:
    findings_md = format_findings_markdown(findings[:25])
    rag_md = format_rag_context(chunks)
    host_summary = detect_host_profile().to_prompt_summary()
    parts = [
        f"## Audit Domain: {task_label}",
        f"## Runtime Host Environment\n{host_summary}",
        "## Deterministic Pre-Analyzer Findings",
        findings_md,
    ]
    if extra_notes:
        parts.extend(["## Additional Offline Enrichment", extra_notes[:1800]])
    parts.extend([
        "## Retrieved Air-Gapped Security Knowledge",
        rag_md,
        "## Target Artifact Content",
        f"```\n{target_content[:3500]}\n```",
        "Summarize risk concisely, prioritize fixes with OS-appropriate verification commands, and output complete valid runnable code in `hardened_patch` matching `patch_language` (e.g. `#` comments for Python, never `//`).",
    ])
    return "\n\n".join(parts)


CLI_COMMAND_REFERENCE = """- `sentinel-sec agent [dir] [--goal "..."] [--apply]` (autonomous air-gapped ReAct auditing & verified patching)
- `sentinel-sec audit-app <dir>` (full-app scan: code bugs + OWASP + taint + Docker + OSV/KEV/EPSS deps + kernel)
- `sentinel-sec audit-code <path>` | `audit-docker <Dockerfile|compose>` | `audit-kernel <sysctl|.config|cmdline|.service>`
- `sentinel-sec triage -f <requirements.txt|package.json|go.mod|Cargo.toml|advisory>`
- `sentinel-sec learn <github_url_or_md_path> --skill <name>` | `skills list` | `skills remove <name>`
- `sentinel-sec env` | `status` | `config set format <md|json|sarif|yaml|csv|html|compact>` | `shell` | `gen-seccomp` | `install-hook`
- Global flags: `--format (-F) md|json|sarif|yaml|csv|html|compact`, `--fast`, `--no-llm`, `--skill <name>`, `--baseline <file>`, `--save-baseline <file>`, `--out <file>`, `--sarif <file>`."""


def build_ask_prompt(question: str, chunks: list[RetrievedChunk]) -> str:
    """Build a direct, grounded SecOps/CLI/OS-aware prompt for `sentinel-sec ask`."""
    host_summary = detect_host_profile().to_prompt_summary()
    rag_md = format_rag_context(chunks, max_chars_per_chunk=500)
    return (
        f"## Runtime Host Environment\n{host_summary}\n\n"
        f"## Sentinel-Sec CLI Reference\n{CLI_COMMAND_REFERENCE}\n\n"
        f"## Retrieved Air-Gapped Knowledge (use only if relevant to the question)\n{rag_md}\n\n"
        f"## User Question\n{question}\n\n"
        "Answer the user's question directly and concisely. If asked about sentinel-sec commands, formats, "
        "creator/company, or the host OS, answer strictly from Runtime Host Environment and Sentinel-Sec CLI Reference."
    )


def query_ollama(
    prompt: str,
    model: str = MODEL_NAME,
    system: str = SYSTEM_AUDIT_PROMPT,
    stream: bool = False,
    timeout: int = 300,
    images: list[Path] | None = None,
) -> str | Iterator[str]:
    """Send a chat request strictly to the local loopback Ollama daemon."""
    host = get_airgapped_ollama_host()
    user_msg: dict[str, Any] = {"role": "user", "content": prompt}
    if images:
        user_msg["images"] = [
            base64.b64encode(Path(img).read_bytes()).decode("ascii")
            for img in images
        ]
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            user_msg,
        ],
        "stream": stream,
        "options": {"temperature": 0.15, "repeat_penalty": 1.1, "num_predict": 768},
    }
    resp = requests.post(f"{host}/api/chat", json=payload, stream=stream, timeout=timeout)
    resp.raise_for_status()
    if not stream:
        return resp.json()["message"]["content"]

    def _iter() -> Iterator[str]:
        for line in resp.iter_lines(decode_unicode=True):
            if not line:
                continue
            data = json.loads(line)
            chunk = data.get("message", {}).get("content", "")
            if chunk:
                yield chunk
            if data.get("done"):
                break

    return _iter()


def query_ollama_structured(
    prompt: str,
    model: str = MODEL_NAME,
    system: str = SYSTEM_AUDIT_PROMPT,
    schema: dict[str, Any] = AUDIT_JSON_SCHEMA,
    timeout: int = 300,
    images: list[Path] | None = None,
) -> dict[str, Any]:
    """Request schema-enforced JSON output from local Ollama (no rambling prose)."""
    host = get_airgapped_ollama_host()
    user_msg: dict[str, Any] = {"role": "user", "content": prompt}
    if images:
        user_msg["images"] = [
            base64.b64encode(Path(img).read_bytes()).decode("ascii")
            for img in images
        ]
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            user_msg,
        ],
        "format": schema,
        "stream": False,
        "options": {"temperature": 0.1, "repeat_penalty": 1.1, "num_predict": 1536},
    }
    resp = requests.post(f"{host}/api/chat", json=payload, timeout=timeout)
    resp.raise_for_status()
    raw = resp.json()["message"]["content"]
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {
            "executive_summary": raw.strip()[:500],
            "top_actions": [],
            "patch_language": "",
            "hardened_patch": "",
        }
