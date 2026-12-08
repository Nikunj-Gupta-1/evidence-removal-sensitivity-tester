"""Local OSV RAG retrieval store using Okapi BM25 ranking over OSV advisories and cases."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List


class OSVRagStore:
    """Okapi BM25 retrieval index over local OSV advisories and anonymized benchmark cases."""

    def __init__(
        self,
        raw_osv_dir: str | Path = "data/raw/osv",
        base_cases_path: str | Path = "data/processed/test_base.jsonl",
        k1: float = 1.5,
        b: float = 0.75,
    ) -> None:
        self.k1 = k1
        self.b = b
        self.documents: List[Dict[str, Any]] = []
        self.df: Counter[str] = Counter()
        self.avgdl: float = 0.0

        self._load_osv_manifest(Path(raw_osv_dir))
        self._load_base_cases(Path(base_cases_path))
        self._build_bm25_index()

    def _load_osv_manifest(self, raw_dir: Path) -> None:
        manifest_file = raw_dir / "manifest.json"
        if not manifest_file.exists():
            return
        data = json.loads(manifest_file.read_text(encoding="utf-8"))
        for rec in data.get("records", []):
            rule = f">={rec['introduced_version']} and <{rec['fixed_version']}"
            text = (
                f"OSV Advisory {rec['osv_id']} ({rec['ecosystem']} package {rec['package_name']}): "
                f"Affected versions are {rule}. Safe fixed version is {rec['fixed_version']}. "
                f"Published {rec['published_date']}, Base Severity {rec['severity']}."
            )
            tokens_list = self._tokenize_list(text)
            self.documents.append(
                {
                    "doc_id": rec["osv_id"],
                    "ecosystem": rec["ecosystem"],
                    "package": rec["package_name"],
                    "advisory_id": rec["osv_id"],
                    "affected_rule": rule,
                    "fixed_version": rec["fixed_version"],
                    "text": text,
                    "tokens": set(tokens_list),
                    "tf": Counter(tokens_list),
                    "dl": len(tokens_list),
                }
            )

    def _load_base_cases(self, base_jsonl: Path) -> None:
        for split_file in [base_jsonl, base_jsonl.parent / "dev_base.jsonl"]:
            if not split_file.exists():
                continue
            with open(split_file, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    text = (
                        f"Advisory {rec['advisory_alias']} ({rec['ecosystem']} package {rec['package_alias']}): "
                        f"Versions {rec['affected_rule_text']} are affected. "
                        f"Fixed version is {rec['safe_comparison_version']}."
                    )
                    tokens_list = self._tokenize_list(text)
                    self.documents.append(
                        {
                            "doc_id": rec["advisory_alias"],
                            "ecosystem": rec["ecosystem"],
                            "package": rec["package_alias"],
                            "advisory_id": rec["advisory_alias"],
                            "affected_rule": rec["affected_rule_text"],
                            "fixed_version": rec["safe_comparison_version"],
                            "text": text,
                            "tokens": set(tokens_list),
                            "tf": Counter(tokens_list),
                            "dl": len(tokens_list),
                        }
                    )

    @staticmethod
    def _tokenize_list(text: str) -> List[str]:
        return re.findall(r"[a-z0-9_.\-]+", text.lower())

    @staticmethod
    def _tokenize(text: str) -> set[str]:
        return set(re.findall(r"[a-z0-9_.\-]+", text.lower()))

    def _build_bm25_index(self) -> None:
        if not self.documents:
            self.avgdl = 1.0
            return
        total_len = 0
        df_counter: Counter[str] = Counter()
        for doc in self.documents:
            total_len += doc["dl"]
            for tok in doc["tokens"]:
                df_counter[tok] += 1
        self.df = df_counter
        self.avgdl = max(1.0, total_len / len(self.documents))

    def _bm25_score(self, query_tokens: List[str], doc: Dict[str, Any]) -> float:
        n_docs = len(self.documents)
        if n_docs == 0:
            return 0.0
        score = 0.0
        dl = doc["dl"]
        tf_map = doc["tf"]
        for term in set(query_tokens):
            tf = tf_map.get(term, 0)
            if tf == 0:
                continue
            df = self.df.get(term, 0)
            idf = math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0)
            denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / self.avgdl))
            score += idf * (tf * (self.k1 + 1.0)) / denom
        return score

    def retrieve(self, query: str, top_k: int = 2) -> List[Dict[str, Any]]:
        """Retrieve top_k advisory documents ranked by Okapi BM25 + exact entity boosts."""
        q_tokens = self._tokenize_list(query)
        q_low = query.lower()
        scored = []
        for doc in self.documents:
            score = self._bm25_score(q_tokens, doc)
            if doc["package"].lower() in q_low:
                score += 5.0
            if doc["advisory_id"].lower() in q_low:
                score += 8.0
            if score > 0.0:
                enriched = dict(doc)
                enriched["bm25_score"] = round(score, 4)
                scored.append((score, enriched))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [d for _, d in scored[:top_k]]

    def augment_prompt_with_rag(self, user_prompt: str, top_k: int = 2) -> str:
        """Augment a user prompt with retrieved BM25 RAG advisory context."""
        hits = self.retrieve(user_prompt, top_k=top_k)
        if not hits:
            return user_prompt
        rag_lines = [
            f"RAG_CTX_{idx} [BM25={doc.get('bm25_score', 0.0)}]: {doc['text']}"
            for idx, doc in enumerate(hits, start=1)
        ]
        rag_block = "\n".join(rag_lines)
        return f"{user_prompt}\n\nRETRIEVED_ADVISORY_CONTEXT (Unofficial RAG Notes):\n{rag_block}"
