"""SQLite FTS5 + dense vector hybrid search and global offline KEV/EPSS/CWE/CAPEC/OSV store."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import requests

from sentinel_sec.config import EMBED_MODEL, KB_DB_PATH, get_airgapped_ollama_host


@dataclass
class RetrievedChunk:
    chunk_id: int
    domain: str
    source: str
    title: str
    citation: str
    content: str
    score: float


def embed_texts_local(texts: list[str], model: str = EMBED_MODEL, timeout: int = 120) -> np.ndarray:
    """Call local-only Ollama /api/embed endpoint to vectorize texts."""
    host = get_airgapped_ollama_host()
    resp = requests.post(
        f"{host}/api/embed",
        json={"model": model, "input": texts, "keep_alive": "30s"},
        timeout=timeout,
    )
    resp.raise_for_status()
    vecs = np.asarray(resp.json()["embeddings"], dtype=np.float32)
    norms = np.linalg.norm(vecs, axis=1, keepdims=True)
    norms = np.where(norms == 0, 1.0, norms)
    return vecs / norms


class KnowledgeStore:
    """Offline SQLite KB storing RAG chunks, KEV, EPSS, CWE, CAPEC, and OSV advisories."""

    def __init__(self, db_path: Path = KB_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            PRAGMA journal_mode=WAL;

            CREATE TABLE IF NOT EXISTS chunks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                citation TEXT NOT NULL,
                content TEXT NOT NULL,
                skill_name TEXT NOT NULL DEFAULT '',
                embedding BLOB
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
                title,
                citation,
                content,
                content='chunks',
                content_rowid='id'
            );

            CREATE TRIGGER IF NOT EXISTS chunks_ai AFTER INSERT ON chunks BEGIN
                INSERT INTO chunks_fts(rowid, title, citation, content)
                VALUES (new.id, new.title, new.citation, new.content);
            END;

            CREATE TABLE IF NOT EXISTS kev_catalog (
                cve_id TEXT PRIMARY KEY,
                vendor TEXT,
                product TEXT,
                vulnerability_name TEXT,
                date_added TEXT,
                due_date TEXT,
                ransomware_use TEXT,
                short_description TEXT,
                required_action TEXT,
                cwes_json TEXT
            );

            CREATE TABLE IF NOT EXISTS epss_scores (
                cve_id TEXT PRIMARY KEY,
                epss REAL NOT NULL,
                percentile REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cwe_catalog (
                cwe_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                abstraction TEXT,
                description TEXT,
                mitigations TEXT
            );

            CREATE TABLE IF NOT EXISTS capec_catalog (
                capec_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                severity TEXT,
                likelihood TEXT,
                description TEXT,
                mitigations TEXT
            );

            CREATE TABLE IF NOT EXISTS osv_advisories (
                id TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package_name TEXT NOT NULL,
                aliases_json TEXT,
                severity TEXT,
                summary TEXT,
                ranges_json TEXT,
                versions_json TEXT,
                PRIMARY KEY (id, ecosystem, package_name)
            );

            CREATE INDEX IF NOT EXISTS idx_osv_pkg ON osv_advisories (ecosystem, package_name);

            CREATE TABLE IF NOT EXISTS skills (
                name TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                source_type TEXT NOT NULL,
                domain TEXT NOT NULL,
                chunk_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            """
        )
        # Safe migration for existing DBs created prior to skill_name column
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(chunks)")}
        if "skill_name" not in cols:
            self.conn.execute("ALTER TABLE chunks ADD COLUMN skill_name TEXT NOT NULL DEFAULT ''")
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def stats(self) -> dict[str, Any]:
        chunk_count = self.conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]
        vec_count = self.conn.execute("SELECT COUNT(*) FROM chunks WHERE embedding IS NOT NULL").fetchone()[0]
        kev_count = self.conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0]
        epss_count = self.conn.execute("SELECT COUNT(*) FROM epss_scores").fetchone()[0]
        cwe_count = self.conn.execute("SELECT COUNT(*) FROM cwe_catalog").fetchone()[0]
        capec_count = self.conn.execute("SELECT COUNT(*) FROM capec_catalog").fetchone()[0]
        osv_count = self.conn.execute("SELECT COUNT(*) FROM osv_advisories").fetchone()[0]
        domains = {
            row["domain"]: row["cnt"]
            for row in self.conn.execute("SELECT domain, COUNT(*) AS cnt FROM chunks GROUP BY domain")
        }
        return {
            "db_path": str(self.db_path),
            "chunks": chunk_count,
            "embedded_chunks": vec_count,
            "kev_entries": kev_count,
            "epss_entries": epss_count,
            "cwe_entries": cwe_count,
            "capec_entries": capec_count,
            "osv_entries": osv_count,
            "domains": domains,
        }

    def lookup_kev(self, cve_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM kev_catalog WHERE cve_id = ?",
            (cve_id.strip().upper(),),
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["cwes"] = json.loads(d.pop("cwes_json") or "[]")
        return d

    def lookup_epss(self, cve_id: str) -> dict[str, float] | None:
        row = self.conn.execute(
            "SELECT epss, percentile FROM epss_scores WHERE cve_id = ?",
            (cve_id.strip().upper(),),
        ).fetchone()
        if not row:
            return None
        return {"epss": float(row["epss"]), "percentile": float(row["percentile"])}

    def lookup_cwe(self, cwe_id: str) -> dict[str, Any] | None:
        norm = cwe_id.strip().upper()
        if not norm.startswith("CWE-"):
            norm = f"CWE-{norm}"
        row = self.conn.execute("SELECT * FROM cwe_catalog WHERE cwe_id = ?", (norm,)).fetchone()
        return dict(row) if row else None

    def lookup_osv_package(self, ecosystem: str, package_name: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM osv_advisories WHERE ecosystem = ? AND package_name = ?",
            (ecosystem, package_name.lower()),
        ).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["aliases"] = json.loads(d.pop("aliases_json") or "[]")
            d["ranges"] = json.loads(d.pop("ranges_json") or "[]")
            d["versions"] = json.loads(d.pop("versions_json") or "[]")
            results.append(d)
        return results

    def list_skills(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM skills ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def search(
        self,
        query: str,
        domain: str | None = None,
        skill_name: str | None = None,
        top_k: int = 6,
    ) -> list[RetrievedChunk]:
        """Hybrid search combining SQLite FTS5 BM25 and dense cosine similarity via RRF."""
        fts_ranks: dict[int, int] = {}
        vec_ranks: dict[int, int] = {}

        tokens = [t for t in "".join(ch if ch.isalnum() or ch in "-_" else " " for ch in query).split() if len(t) > 1]
        if tokens:
            fts_query = " OR ".join(f'"{t}"' for t in tokens[:14])
            sql = (
                "SELECT c.id FROM chunks_fts f JOIN chunks c ON f.rowid = c.id "
                "WHERE chunks_fts MATCH ? "
            )
            params: list[Any] = [fts_query]
            if domain:
                sql += "AND c.domain = ? "
                params.append(domain)
            if skill_name:
                sql += "AND c.skill_name = ? "
                params.append(skill_name)
            sql += "ORDER BY bm25(chunks_fts) LIMIT 50"
            try:
                for rank, row in enumerate(self.conn.execute(sql, params), start=1):
                    fts_ranks[row["id"]] = rank
            except sqlite3.OperationalError:
                pass

        try:
            q_vec = embed_texts_local([query])[0]
            sql = "SELECT id, embedding FROM chunks WHERE embedding IS NOT NULL"
            params_v: list[Any] = []
            if domain:
                sql += " AND domain = ?"
                params_v.append(domain)
            if skill_name:
                sql += " AND skill_name = ?"
                params_v.append(skill_name)
            rows = self.conn.execute(sql, params_v).fetchall()
            if rows:
                ids = [r["id"] for r in rows]
                mat = np.vstack([np.frombuffer(r["embedding"], dtype=np.float32) for r in rows])
                sims = mat @ q_vec
                top_idx = np.argsort(-sims)[:40]
                for rank, idx in enumerate(top_idx, start=1):
                    vec_ranks[ids[int(idx)]] = rank
        except Exception:
            pass

        candidate_ids = set(fts_ranks) | set(vec_ranks)
        if not candidate_ids:
            return []

        rrf_scores: list[tuple[int, float]] = []
        for cid in candidate_ids:
            score = 0.0
            if cid in fts_ranks:
                score += 1.0 / (60.0 + fts_ranks[cid])
            if cid in vec_ranks:
                score += 1.2 / (60.0 + vec_ranks[cid])
            rrf_scores.append((cid, score))

        rrf_scores.sort(key=lambda item: item[1], reverse=True)
        top = rrf_scores[:top_k]

        placeholders = ",".join("?" for _ in top)
        rows_by_id = {
            r["id"]: r
            for r in self.conn.execute(
                f"SELECT id, domain, source, title, citation, content FROM chunks WHERE id IN ({placeholders})",
                [cid for cid, _ in top],
            )
        }
        results: list[RetrievedChunk] = []
        for cid, score in top:
            row = rows_by_id.get(cid)
            if row:
                results.append(
                    RetrievedChunk(
                        chunk_id=row["id"],
                        domain=row["domain"],
                        source=row["source"],
                        title=row["title"],
                        citation=row["citation"],
                        content=row["content"],
                        score=score,
                    )
                )
        return results
