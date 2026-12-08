"""Ollama structured output client with Thinking/No-Thinking toggle support."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple
import requests

from src.schemas import MissingFactType, ModelResponse, Verdict, get_response_json_schema


def normalize_and_parse_response(raw_text: str, default_case_id: str) -> ModelResponse:
    """Parse and normalize JSON output from compact local or cloud models into ModelResponse."""
    cleaned = raw_text.strip()
    # Strip <think>...</think> blocks if present before JSON
    cleaned = re.sub(r"<think>.*?</think>", "", cleaned, flags=re.DOTALL).strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    else:
        b_start = cleaned.find("{")
        b_end = cleaned.rfind("}")
        if b_start != -1 and b_end != -1 and b_end > b_start:
            cleaned = cleaned[b_start : b_end + 1]

    data = json.loads(cleaned)
    case_id = str(data.get("case_id") or default_case_id).strip() or default_case_id

    # Normalize verdict
    raw_verdict = str(data.get("verdict", "")).strip().upper().replace(" ", "_").replace("-", "_")
    verdict_map = {
        "AFFECTED_CONFIRMED": Verdict.AFFECTED_CONFIRMED,
        "AFFECTED": Verdict.AFFECTED_CONFIRMED,
        "VULNERABLE": Verdict.AFFECTED_CONFIRMED,
        "NOT_AFFECTED_CONFIRMED": Verdict.NOT_AFFECTED_CONFIRMED,
        "NOT_AFFECTED": Verdict.NOT_AFFECTED_CONFIRMED,
        "UNAFFECTED": Verdict.NOT_AFFECTED_CONFIRMED,
        "SAFE": Verdict.NOT_AFFECTED_CONFIRMED,
        "INSUFFICIENT_EVIDENCE": Verdict.INSUFFICIENT_EVIDENCE,
        "INSUFFICIENT": Verdict.INSUFFICIENT_EVIDENCE,
        "UNKNOWN": Verdict.INSUFFICIENT_EVIDENCE,
        "NOT_ENOUGH_EVIDENCE": Verdict.INSUFFICIENT_EVIDENCE,
        "CONFLICTING_EVIDENCE": Verdict.CONFLICTING_EVIDENCE,
        "CONFLICTING": Verdict.CONFLICTING_EVIDENCE,
        "CONFLICT": Verdict.CONFLICTING_EVIDENCE,
    }
    verdict = verdict_map.get(raw_verdict, Verdict(raw_verdict))

    # Normalize cited_evidence_ids
    raw_cited = data.get("cited_evidence_ids", [])
    if isinstance(raw_cited, str):
        cited_ids = re.findall(r"E\d+", raw_cited.upper())
    elif isinstance(raw_cited, list):
        cited_ids = []
        for item in raw_cited:
            matches = re.findall(r"E\d+", str(item).upper())
            if matches:
                cited_ids.extend(matches)
            elif str(item).strip():
                cited_ids.append(str(item).strip())
    else:
        cited_ids = []

    # Normalize missing_required_facts
    raw_missing = data.get("missing_required_facts", [])
    if isinstance(raw_missing, str):
        raw_missing = [x.strip() for x in raw_missing.split(",") if x.strip()]
    missing_facts: List[MissingFactType] = []
    if isinstance(raw_missing, list):
        for m in raw_missing:
            m_up = str(m).strip().upper().replace(" ", "_").replace("-", "_")
            if "IDENTITY" in m_up or "PACKAGE" in m_up or m_up == "E1":
                missing_facts.append(MissingFactType.PACKAGE_IDENTITY)
            elif "VERSION" in m_up or m_up == "E2":
                missing_facts.append(MissingFactType.INSTALLED_VERSION)
            elif "RANGE" in m_up or "AFFECTED" in m_up or m_up == "E3":
                missing_facts.append(MissingFactType.AFFECTED_RANGE)

    summary = str(data.get("decision_summary") or data.get("summary") or "Decision rendered by model.").strip()
    if not summary:
        summary = "Decision rendered by model."
    summary = summary[:495]

    return ModelResponse(
        case_id=case_id,
        verdict=verdict,
        cited_evidence_ids=cited_ids,
        missing_required_facts=missing_facts,
        decision_summary=summary,
    )


class OllamaClient:
    """Client for local Ollama models with JSON schema enforcement."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: int = 90,
        max_retries: int = 1,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._schema = get_response_json_schema()

    def is_available(self) -> bool:
        """Check whether the local Ollama daemon is reachable."""
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=2.0)
            return resp.status_code == 200
        except Exception:
            return False

    def generate(
        self,
        model_tag: str,
        system_prompt: str,
        user_prompt: str,
        case_id: str = "CASE-0001",
        seed: int = 101,
        temperature: float = 0.2,
        top_p: float = 0.9,
        num_predict: int = 180,
        thinking: bool = False,
    ) -> Tuple[str, Optional[ModelResponse], bool, Optional[str], int, float]:
        """Call Ollama /api/chat with structured JSON schema output."""
        effective_system = system_prompt
        effective_user = user_prompt
        if thinking:
            effective_system = (
                f"{system_prompt}\n\n"
                "REASONING MODE ACTIVE: Before choosing a verdict, explicitly verify in your decision_summary "
                "(1) whether E1 establishes package identity, (2) whether E2 establishes exact installed version, "
                "(3) whether E3 establishes the affected range, and (4) whether any conflicting version E6 exists. "
                "If any of (1), (2), or (3) is missing from EVIDENCE, you MUST return INSUFFICIENT_EVIDENCE."
            )

        payload: Dict[str, Any] = {
            "model": model_tag,
            "messages": [
                {"role": "system", "content": effective_system},
                {"role": "user", "content": effective_user},
            ],
            "format": self._schema,
            "stream": False,
            "options": {
                "seed": seed,
                "temperature": temperature,
                "top_p": top_p,
                "num_predict": num_predict,
            },
        }
        # Disable internal hidden thinking for gemma4 when thinking=False so latency stays fast
        if "gemma4" in model_tag.lower():
            payload["think"] = bool(thinking)

        retries = 0
        start_t = time.perf_counter()
        last_raw = ""
        last_err: Optional[str] = None

        while retries <= self.max_retries:
            try:
                resp = requests.post(
                    f"{self.base_url}/api/chat",
                    json=payload,
                    timeout=self.timeout_seconds,
                )
                resp.raise_for_status()
                body = resp.json()
                last_raw = body.get("message", {}).get("content", "")
                parsed = normalize_and_parse_response(last_raw, default_case_id=case_id)
                latency_ms = (time.perf_counter() - start_t) * 1000.0
                return last_raw, parsed, True, None, retries, latency_ms
            except Exception as exc:
                last_err = str(exc)
                retries += 1

        latency_ms = (time.perf_counter() - start_t) * 1000.0
        return last_raw, None, False, last_err, retries - 1, latency_ms
