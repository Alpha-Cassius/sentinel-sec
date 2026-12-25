"""Air-gapped Hybrid RAG store (SQLite FTS5 BM25 + local Ollama dense embeddings)."""

from sentinel_sec.rag.store import KnowledgeStore, RetrievedChunk

__all__ = ["KnowledgeStore", "RetrievedChunk"]
