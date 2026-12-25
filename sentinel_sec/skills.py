"""Dynamic user skill learning from GitHub repositories or offline Markdown/doc files."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from sentinel_sec.config import DATA_DIR, KB_DB_PATH, PROJECT_ROOT
from sentinel_sec.rag.ingest import _split_markdown_sections
from sentinel_sec.rag.store import KnowledgeStore, embed_texts_local

SKILLS_DIR = DATA_DIR / "skills"
LEARNED_SFT_PATH = PROJECT_ROOT / "train" / "learned_skills_sft.jsonl"
SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
GITHUB_URL_RE = re.compile(r"^(?:https://github\.com/|git@github\.com:)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
GITHUB_SHORTHAND_RE = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")

SUPPORTED_DOC_EXTS = {".md", ".mdx", ".rst", ".txt", ".yaml", ".yml", ".rego", ".conf"}
SKIP_SKILL_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}


def validate_skill_name(name: str) -> str:
    norm = name.strip().lower()
    if not SKILL_NAME_RE.match(norm):
        raise ValueError(
            f"Invalid skill name '{name}'. Use 1-49 lowercase chars [a-z0-9_-] starting with letter/digit."
        )
    return norm


def _resolve_source(source: str, skill_name: str) -> tuple[Path, str, str]:
    """Resolve a GitHub URL/shorthand or local path into (local_dir_or_file, source_label, source_type)."""
    p = Path(source)
    if p.exists():
        return p.resolve(), str(p.resolve()), "local_file" if p.is_file() else "local_dir"

    gh_url = None
    if GITHUB_URL_RE.match(source.strip()):
        slug = GITHUB_URL_RE.match(source.strip()).group(1)  # type: ignore[union-attr]
        gh_url = f"https://github.com/{slug}.git"
    elif GITHUB_SHORTHAND_RE.match(source.strip()) and not source.startswith(("/", "\\", ".")):
        gh_url = f"https://github.com/{source.strip()}.git"

    if gh_url:
        target = SKILLS_DIR / skill_name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            shutil.rmtree(target)
        subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch", gh_url, str(target)],
            check=True,
        )
        return target, gh_url, "github_repo"

    raise FileNotFoundError(f"Skill source not found locally and not a valid GitHub repo: {source}")


def _collect_skill_chunks(
    resolved_path: Path,
    skill_name: str,
    domain: str,
    max_chunks: int = 1200,
) -> list[tuple[str, str, str, str, str, str]]:
    """Parse Markdown/RST/text/YAML docs into chunks tagged with `skill_name`."""
    files: list[Path] = []
    if resolved_path.is_file():
        files = [resolved_path]
    else:
        for fp in sorted(resolved_path.rglob("*")):
            if not fp.is_file():
                continue
            if any(part in SKIP_SKILL_DIRS for part in fp.parts):
                continue
            if fp.suffix.lower() in SUPPORTED_DOC_EXTS and fp.stat().st_size <= 512_000:
                files.append(fp)

    records: list[tuple[str, str, str, str, str, str]] = []
    for fp in files:
        text = fp.read_text(encoding="utf-8", errors="replace")
        rel = fp.name if resolved_path.is_file() else fp.relative_to(resolved_path).as_posix()
        base_title = fp.stem.replace("_", " ").replace("-", " ")
        sections = _split_markdown_sections(text, base_title)
        if not sections and len(text.strip()) >= 40:
            sections = [(base_title, text.strip()[:1400])]

        for heading, body in sections:
            citation = f"Skill:{skill_name}/{rel}#{heading[:50]}"
            records.append(
                (
                    domain,
                    f"skill:{skill_name}/{rel}",
                    f"[{skill_name}] {base_title} — {heading}",
                    citation,
                    body,
                    skill_name,
                )
            )
            if len(records) >= max_chunks:
                return records
    return records


def _append_skill_sft(records: list[tuple[str, str, str, str, str, str]], skill_name: str) -> int:
    """Export learned skill chunks to train/learned_skills_sft.jsonl for future fine-tuning."""
    LEARNED_SFT_PATH.parent.mkdir(parents=True, exist_ok=True)
    system_prompt = (
        "You are cassiusstudio/sentinel-sec, an air-gapped SecOps assistant. "
        "Cite exact skill references when answering."
    )
    existing: list[str] = []
    if LEARNED_SFT_PATH.exists():
        marker = f'"[{skill_name}]'
        existing = [
            ln for ln in LEARNED_SFT_PATH.read_text(encoding="utf-8").splitlines()
            if marker not in ln
        ]

    new_lines: list[str] = []
    for _, _, title, citation, body, _ in records[:300]:
        rec = {
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Apply skill `{skill_name}` guidance for: {title}"},
                {"role": "assistant", "content": f"Reference: **[{citation}]**\n\n{body}"},
            ]
        }
        new_lines.append(json.dumps(rec, ensure_ascii=False))

    LEARNED_SFT_PATH.write_text("\n".join(existing + new_lines) + ("\n" if (existing or new_lines) else ""), encoding="utf-8")
    return len(new_lines)


def learn_skill(
    source: str,
    skill_name: str,
    domain: str = "custom",
    embed: bool = True,
    max_embed: int = 200,
    db_path: Path = KB_DB_PATH,
) -> dict:
    """Learn a new skill from a GitHub repo URL or offline Markdown/directory into sentinel_kb.db."""
    norm_name = validate_skill_name(skill_name)
    resolved_path, source_label, source_type = _resolve_source(source, norm_name)
    records = _collect_skill_chunks(resolved_path, norm_name, domain)
    if not records:
        raise ValueError(f"No readable Markdown/doc chunks found in {source}")

    store = KnowledgeStore(db_path)
    try:
        # Remove previous version of this skill cleanly before re-indexing
        remove_skill(norm_name, db_path=db_path, _conn=store.conn)

        store.conn.executemany(
            "INSERT INTO chunks (domain, source, title, citation, content, skill_name) VALUES (?, ?, ?, ?, ?, ?)",
            records,
        )
        now = datetime.now(timezone.utc).isoformat()
        store.conn.execute(
            """
            INSERT OR REPLACE INTO skills (name, source, source_type, domain, chunk_count, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (norm_name, source_label, source_type, domain, len(records), now),
        )
        store.conn.commit()

        embedded = 0
        if embed:
            rows = store.conn.execute(
                "SELECT id, title, content FROM chunks WHERE skill_name = ? ORDER BY id LIMIT ?",
                (norm_name, max_embed),
            ).fetchall()
            for start in range(0, len(rows), 32):
                batch = rows[start : start + 32]
                texts = [f"{r['title']}\n{r['content'][:1200]}" for r in batch]
                vecs = embed_texts_local(texts)
                store.conn.executemany(
                    "UPDATE chunks SET embedding = ? WHERE id = ?",
                    [(vecs[i].tobytes(), batch[i]["id"]) for i in range(len(batch))],
                )
                store.conn.commit()
                embedded += len(batch)

        sft_exported = _append_skill_sft(records, norm_name)
        return {
            "skill": norm_name,
            "source": source_label,
            "source_type": source_type,
            "domain": domain,
            "chunks_indexed": len(records),
            "chunks_embedded": embedded,
            "sft_pairs_exported": sft_exported,
        }
    finally:
        store.close()


def remove_skill(skill_name: str, db_path: Path = KB_DB_PATH, _conn=None) -> int:
    """Delete a learned skill and its chunks from sentinel_kb.db + FTS5 index."""
    norm_name = validate_skill_name(skill_name)
    own_store = None
    conn = _conn
    if conn is None:
        own_store = KnowledgeStore(db_path)
        conn = own_store.conn
    try:
        ids = [r[0] for r in conn.execute("SELECT id FROM chunks WHERE skill_name = ?", (norm_name,)).fetchall()]
        if ids:
            placeholders = ",".join("?" for _ in ids)
            # Keep FTS5 external-content table synchronized on delete
            conn.execute(
                f"INSERT INTO chunks_fts(chunks_fts, rowid, title, citation, content) "
                f"SELECT 'delete', id, title, citation, content FROM chunks WHERE id IN ({placeholders})",
                ids,
            )
            conn.execute(f"DELETE FROM chunks WHERE id IN ({placeholders})", ids)
        conn.execute("DELETE FROM skills WHERE name = ?", (norm_name,))
        if own_store is not None:
            conn.commit()
        return len(ids)
    finally:
        if own_store is not None:
            own_store.close()
