"""Dense Neural Embedding + Hybrid BM25 RAG store for TrustGate."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
import requests
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from src.rag_store import OSVRagStore


DEFAULT_EMBEDDING_MODEL = "nvidia/nemotron-3.5-embed-1b:free"
DEFAULT_CACHE_PATH = Path("data/processed/osv_neural_embeddings.json")


def _cosine_vec(a: List[float], b: List[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class NeuralOSVRagStore(OSVRagStore):
    """Hybrid Dense Neural Embeddings + Okapi BM25 retrieval engine over OSV advisories."""

    def __init__(
        self,
        raw_osv_dir: str | Path = "data/raw/osv",
        base_cases_path: str | Path = "data/processed/test_base.jsonl",
        embedding_model: str = DEFAULT_EMBEDDING_MODEL,
        cache_path: Path = DEFAULT_CACHE_PATH,
        api_key: Optional[str] = None,
        offline: bool = False,
    ) -> None:
        super().__init__(raw_osv_dir=raw_osv_dir, base_cases_path=base_cases_path)
        self.embedding_model = embedding_model
        self.cache_path = cache_path
        self.api_key = api_key or os.environ.get("OPENROUTER_API_KEY", "")
        self.offline = offline
        self.doc_vectors: Dict[str, List[float]] = {}
        self.backend_used: str = "sklearn_tfidf_dense"

        # Local fallback TF-IDF dense vectorizer
        self._vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=2048)
        if self.documents:
            self._tfidf_matrix = self._vectorizer.fit_transform([d["text"] for d in self.documents])
        else:
            self._tfidf_matrix = None

        self._load_or_build_neural_cache()

    def _embed_texts_openrouter(self, texts: List[str]) -> Optional[List[List[float]]]:
        if self.offline or not self.api_key or not texts:
            return None
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://github.com/nikunjgupta/trustgate-triage",
            "X-Title": "TrustGate Neural RAG",
        }
        all_vecs: List[List[float]] = []
        batch_size = 32
        try:
            for i in range(0, len(texts), batch_size):
                batch = texts[i : i + batch_size]
                r = requests.post(
                    "https://openrouter.ai/api/v1/embeddings",
                    headers=headers,
                    json={"model": self.embedding_model, "input": batch},
                    timeout=30,
                )
                r.raise_for_status()
                items = sorted(r.json().get("data", []), key=lambda x: x.get("index", 0))
                if len(items) != len(batch):
                    return None
                all_vecs.extend([it["embedding"] for it in items])
            return all_vecs
        except Exception:
            return None

    def _load_or_build_neural_cache(self) -> None:
        if self.cache_path.exists():
            try:
                cached = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if cached.get("model") == self.embedding_model and isinstance(cached.get("vectors"), dict):
                    self.doc_vectors = cached["vectors"]
                    if len(self.doc_vectors) >= len(self.documents) and self.documents:
                        self.backend_used = f"neural_embeddings:{self.embedding_model}"
                        return
            except Exception:
                pass

        if not self.offline and self.api_key and self.documents:
            vecs = self._embed_texts_openrouter([d["text"] for d in self.documents])
            if vecs and len(vecs) == len(self.documents):
                self.doc_vectors = {d["doc_id"]: v for d, v in zip(self.documents, vecs)}
                self.cache_path.parent.mkdir(parents=True, exist_ok=True)
                self.cache_path.write_text(
                    json.dumps({"model": self.embedding_model, "vectors": self.doc_vectors}),
                    encoding="utf-8",
                )
                self.backend_used = f"neural_embeddings:{self.embedding_model}"

    def retrieve_semantic(self, query: str, top_k: int = 2, mode: str = "hybrid") -> List[Dict[str, Any]]:
        """Retrieve advisories using dense neural cosine similarity, BM25, or Reciprocal Rank Fusion (hybrid)."""
        if not self.documents:
            return []

        bm25_hits = super().retrieve(query, top_k=min(10, len(self.documents)))
        if mode == "bm25":
            return bm25_hits[:top_k]

        dense_scores: Dict[str, float] = {}
        if self.doc_vectors and not self.offline and self.api_key:
            q_vecs = self._embed_texts_openrouter([query])
            if q_vecs:
                qv = q_vecs[0]
                for doc in self.documents:
                    dv = self.doc_vectors.get(doc["doc_id"])
                    if dv:
                        dense_scores[doc["doc_id"]] = _cosine_vec(qv, dv)

        if not dense_scores and self._tfidf_matrix is not None:
            q_vec = self._vectorizer.transform([query])
            sims = cosine_similarity(q_vec, self._tfidf_matrix)[0]
            for doc, sim in zip(self.documents, sims):
                dense_scores[doc["doc_id"]] = float(sim)

        dense_ranked = sorted(self.documents, key=lambda d: dense_scores.get(d["doc_id"], 0.0), reverse=True)
        if mode == "dense":
            out = []
            for d in dense_ranked[:top_k]:
                item = dict(d)
                item["dense_score"] = round(dense_scores.get(d["doc_id"], 0.0), 4)
                item["retrieval_backend"] = self.backend_used
                out.append(item)
            return out

        # Hybrid Reciprocal Rank Fusion (RRF: k=60)
        rrf: Dict[str, float] = {}
        for rank, d in enumerate(bm25_hits, start=1):
            rrf[d["doc_id"]] = rrf.get(d["doc_id"], 0.0) + 1.0 / (60.0 + rank)
        for rank, d in enumerate(dense_ranked[:10], start=1):
            rrf[d["doc_id"]] = rrf.get(d["doc_id"], 0.0) + 1.0 / (60.0 + rank)

        doc_map = {d["doc_id"]: d for d in self.documents}
        top_ids = sorted(rrf.keys(), key=lambda did: rrf[did], reverse=True)[:top_k]
        out = []
        for did in top_ids:
            item = dict(doc_map[did])
            item["dense_score"] = round(dense_scores.get(did, 0.0), 4)
            item["rrf_score"] = round(rrf[did], 5)
            item["retrieval_backend"] = self.backend_used
            out.append(item)
        return out

    def augment_prompt_with_neural_rag(self, user_prompt: str, top_k: int = 2, mode: str = "hybrid") -> str:
        """Augment prompt with neural dense + BM25 hybrid retrieved context."""
        hits = self.retrieve_semantic(user_prompt, top_k=top_k, mode=mode)
        if not hits:
            return user_prompt
        rag_lines = [
            f"NEURAL_RAG_{idx} [cos={doc.get('dense_score', 0.0)}, backend={doc.get('retrieval_backend', 'dense')}]: {doc['text']}"
            for idx, doc in enumerate(hits, start=1)
        ]
        return f"{user_prompt}\n\nRETRIEVED_SEMANTIC_CONTEXT (Neural Embedding RAG):\n" + "\n".join(rag_lines)
