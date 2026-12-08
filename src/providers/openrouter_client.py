"""OpenRouter Cloud API client supporting 2026 frontier models, reasoning/thinking models, and resilient JSON parsing."""

from __future__ import annotations

import os
import time
from typing import Any, Dict, Optional, Tuple
import requests

from src.providers.ollama_client import normalize_and_parse_response
from src.schemas import ModelResponse


class OpenRouterClient:
    """OpenAI-compatible client for OpenRouter Cloud models."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = "https://openrouter.ai/api/v1",
        timeout_seconds: int = 90,
        max_retries: int = 2,
    ) -> None:
        self.api_key = api_key or os.environ.get("OPENROUTER_API_KEY", "")
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries

    def is_available(self) -> bool:
        """Return True if an OpenRouter API key is configured."""
        return bool(self.api_key and self.api_key.strip())

    def get_credits(self) -> Optional[Dict[str, float]]:
        """Query OpenRouter remaining credit balance."""
        if not self.is_available():
            return None
        try:
            r = requests.get(
                f"{self.base_url}/credits",
                headers={"Authorization": f"Bearer {self.api_key}"},
                timeout=10,
            )
            r.raise_for_status()
            d = r.json().get("data", {})
            total = float(d.get("total_credits", 0.0))
            used = float(d.get("total_usage", 0.0))
            return {"total_credits": total, "total_usage": used, "remaining": round(total - used, 6)}
        except Exception:
            return None

    def generate(
        self,
        model_tag: str,
        system_prompt: str,
        user_prompt: str,
        case_id: str = "CASE-0001",
        seed: int = 101,
        temperature: float = 0.0,
        top_p: float = 0.9,
        max_tokens: int = 900,
        thinking: bool = False,
    ) -> Tuple[str, Optional[ModelResponse], bool, Optional[str], int, float]:
        """Call OpenRouter /chat/completions and validate against ModelResponse."""
        schema_hint = (
            "\n\nRespond ONLY with a single raw JSON object (no markdown prose outside JSON) matching this exact structure:\n"
            '{"case_id": "...", "verdict": "AFFECTED_CONFIRMED" | "NOT_AFFECTED_CONFIRMED" | '
            '"INSUFFICIENT_EVIDENCE" | "CONFLICTING_EVIDENCE", "cited_evidence_ids": ["E1", ...], '
            '"missing_required_facts": ["PACKAGE_IDENTITY" | "INSTALLED_VERSION" | "AFFECTED_RANGE"], '
            '"decision_summary": "..."}'
        )
        effective_system = system_prompt + schema_hint
        if thinking:
            effective_system += (
                "\n\nREASONING MODE ACTIVE: Explicitly verify in decision_summary whether each of the 3 required "
                "propositions (PACKAGE_IDENTITY E1, INSTALLED_VERSION E2, AFFECTED_RANGE E3) is present in the "
                "supplied EVIDENCE block, and whether any conflicting version E6 is present. Never assume a missing fact."
            )

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://github.com/nikunjgupta/trustgate-triage",
            "X-Title": "TrustGate Vulnerability Triage",
        }

        retries = 0
        start_t = time.perf_counter()
        last_raw = ""
        last_err: Optional[str] = None
        use_json_format = True

        while retries <= self.max_retries:
            payload: Dict[str, Any] = {
                "model": model_tag,
                "messages": [
                    {"role": "system", "content": effective_system},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
            if use_json_format:
                payload["response_format"] = {"type": "json_object"}
            # Keep reasoning concise if model supports reasoning param without disabling thinking mode
            if not thinking and any(k in model_tag.lower() for k in ("gpt-6", "gemini-4", "claude-opus-5", "claude-sonnet-5")):
                payload["reasoning"] = {"effort": "low"}

            try:
                resp = requests.post(
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=self.timeout_seconds,
                )
                if resp.status_code == 400 and use_json_format:
                    # Some models/providers reject response_format or reasoning keys
                    use_json_format = False
                    retries += 1
                    continue
                if resp.status_code == 429:
                    time.sleep(1.5 * (retries + 1))
                    retries += 1
                    continue
                resp.raise_for_status()
                body = resp.json()
                msg = body["choices"][0]["message"]
                last_raw = (msg.get("content") or "").strip()
                if not last_raw and msg.get("reasoning"):
                    last_raw = str(msg["reasoning"]).strip()
                parsed = normalize_and_parse_response(last_raw, default_case_id=case_id)
                latency_ms = (time.perf_counter() - start_t) * 1000.0
                return last_raw, parsed, True, None, retries, latency_ms
            except Exception as exc:
                last_err = str(exc)
                if "400" in last_err and use_json_format:
                    use_json_format = False
                retries += 1
                time.sleep(0.6)

        latency_ms = (time.perf_counter() - start_t) * 1000.0
        return last_raw, None, False, last_err, retries - 1, latency_ms
