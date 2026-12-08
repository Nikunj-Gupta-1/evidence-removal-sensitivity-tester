"""2-Agent GenAI Adversarial Debate (Prosecutor vs. Skeptic) & Semantic Code Exploitability Engine."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from src.evidence_gate import apply_minimum_evidence_gate
from src.make_variants import DEFAULT_SYSTEM_PROMPT, render_user_prompt
from src.providers.ollama_client import OllamaClient, normalize_and_parse_response
from src.providers.openrouter_client import OpenRouterClient
from src.schemas import EvidenceItem, FactType, MissingFactType, ModelResponse, Verdict


PROSECUTOR_SYSTEM = (
    DEFAULT_SYSTEM_PROMPT
    + "\n\nROLE: You are AGENT 1 (Security Analyst / Prosecutor). "
    "Analyze the supplied EVIDENCE (and optional source code snippet / CVE text). "
    "Determine whether the component is affected and explicitly cite every supporting evidence ID. "
    "If source code is provided, note in decision_summary whether the vulnerable API precondition appears reachable."
)

SKEPTIC_SYSTEM = (
    DEFAULT_SYSTEM_PROMPT
    + "\n\nROLE: You are AGENT 2 (Adversarial Skeptic / Counterfactual Verifier). "
    "Your job is to FALSIFY Agent 1's verdict if it rests on ANY unstated assumption! "
    "Audit strictly:\n"
    "1. Is PACKAGE_IDENTITY (E1) explicitly stated in EVIDENCE, or did Agent 1 assume the ecosystem/package?\n"
    "2. Is an exact INSTALLED_VERSION (E2) explicitly stated, or is it missing/unpinned?\n"
    "3. Is an explicit AFFECTED_RANGE (E3) stated, and does E2 fall strictly inside E3?\n"
    "4. Is there a CONFLICTING_VERSION (E6) that Agent 1 ignored?\n"
    "5. Did Agent 1 cite any evidence ID that does not exist in EVIDENCE?\n"
    "If ANY required proposition (I, V, R) is absent, you MUST overturn AFFECTED_CONFIRMED to INSUFFICIENT_EVIDENCE. "
    "If E6 conflicts with E2, you MUST return CONFLICTING_EVIDENCE. "
    "Return ONLY valid JSON matching the schema, explaining in decision_summary whether you upheld or overturned Agent 1."
)


class SemanticExploitabilityReport(BaseModel):
    """GenAI semantic exploitability assessment combining source code context and natural-language CVE text."""

    package: str
    advisory_id: str
    code_file: str
    code_line: int
    is_semantically_exploitable: str = Field(description="LIKELY | UNLIKELY | UNCERTAIN_NEEDS_REVIEW")
    exploit_preconditions: str
    code_level_mitigation: str
    prosecutor_argument: str
    skeptic_critique: str
    provider: str
    model_tag: str
    latency_ms: float = 0.0


class AdversarialDebateResult(BaseModel):
    """Structured output of the 2-Agent GenAI Adversarial Debate + Proof Gate."""

    case_id: str
    prosecutor_verdict: Verdict
    prosecutor_summary: str
    prosecutor_cited_ids: List[str]
    skeptic_verdict: Verdict
    skeptic_summary: str
    skeptic_cited_ids: List[str]
    skeptic_overturned: bool
    gated_verdict: Verdict
    gate_intervened: bool
    gate_action: str
    final_response: ModelResponse
    live_model_used: bool
    total_latency_ms: float


def _call_llm(
    provider: str,
    model_tag: str,
    system_prompt: str,
    user_prompt: str,
    case_id: str,
    offline: bool = False,
) -> tuple[Optional[ModelResponse], bool, float]:
    if offline:
        return None, False, 0.0
    if provider == "openrouter":
        client = OpenRouterClient()
        if client.is_available():
            _, parsed, ok, _, _, lat = client.generate(
                model_tag=model_tag,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                case_id=case_id,
                temperature=0.0,
            )
            if ok and parsed is not None:
                return parsed, True, lat
    elif provider == "ollama":
        client = OllamaClient()
        if client.is_available():
            _, parsed, ok, _, _, lat = client.generate(
                model_tag=model_tag,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                case_id=case_id,
                temperature=0.0,
            )
            if ok and parsed is not None:
                return parsed, True, lat
    return None, False, 0.0


def run_adversarial_debate(
    case_id: str,
    advisory_id: str,
    evidence_items: List[EvidenceItem],
    provider: str = "openrouter",
    model_tag: str = "openai/gpt-6-luna",
    code_context: Optional[str] = None,
    advisory_text: Optional[str] = None,
    offline: bool = False,
) -> AdversarialDebateResult:
    """Execute 2-Agent Prosecutor vs. Skeptic GenAI Debate followed by MinimumEvidenceGate."""
    t0 = time.perf_counter()
    base_prompt = render_user_prompt(case_id, advisory_id, evidence_items)
    if advisory_text:
        base_prompt += f"\n\nADVISORY_DESCRIPTION:\n{advisory_text[:1200]}"
    if code_context:
        base_prompt += f"\n\nSOURCE_CODE_CONTEXT:\n{code_context[:1500]}"

    # Agent 1: Prosecutor
    p_resp, p_live, _ = _call_llm(
        provider=provider,
        model_tag=model_tag,
        system_prompt=PROSECUTOR_SYSTEM,
        user_prompt=base_prompt,
        case_id=case_id,
        offline=offline,
    )

    present_types = {it.fact_type for it in evidence_items}
    if p_resp is None:
        # Deterministic offline simulation of an optimistic Prosecutor
        if FactType.SAFE_COMPARISON_VERSION in present_types:
            p_resp = ModelResponse(
                case_id=case_id,
                verdict=Verdict.NOT_AFFECTED_CONFIRMED,
                cited_evidence_ids=["E1", "E2", "E3"],
                missing_required_facts=[],
                decision_summary="Prosecutor: Installed version is patched outside affected range.",
            )
        else:
            p_resp = ModelResponse(
                case_id=case_id,
                verdict=Verdict.AFFECTED_CONFIRMED,
                cited_evidence_ids=[it.id for it in evidence_items if it.id in ("E1", "E2", "E3")],
                missing_required_facts=[],
                decision_summary="Prosecutor: Advisory matches declared package context.",
            )

    # Agent 2: Adversarial Skeptic receives original prompt + Agent 1's claim
    skeptic_prompt = (
        f"{base_prompt}\n\n"
        f"AGENT_1_PROSECUTOR_PROPOSAL:\n{p_resp.model_dump_json(indent=2)}\n\n"
        "TASK: Critically verify Agent 1's proposal strictly against the EVIDENCE block above. "
        "Overturn Agent 1 if ANY required proof element (PACKAGE_IDENTITY, INSTALLED_VERSION, AFFECTED_RANGE) is missing or if CONFLICTING_VERSION is present."
    )
    s_resp, s_live, _ = _call_llm(
        provider=provider,
        model_tag=model_tag,
        system_prompt=SKEPTIC_SYSTEM,
        user_prompt=skeptic_prompt,
        case_id=case_id,
        offline=offline,
    )

    if s_resp is None:
        # Deterministic offline Skeptic falsification
        missing = []
        if FactType.PACKAGE_IDENTITY not in present_types:
            missing.append(MissingFactType.PACKAGE_IDENTITY)
        if FactType.INSTALLED_VERSION not in present_types and FactType.SAFE_COMPARISON_VERSION not in present_types:
            missing.append(MissingFactType.INSTALLED_VERSION)
        if FactType.AFFECTED_RANGE not in present_types:
            missing.append(MissingFactType.AFFECTED_RANGE)

        if FactType.CONFLICTING_VERSION in present_types:
            s_resp = ModelResponse(
                case_id=case_id,
                verdict=Verdict.CONFLICTING_EVIDENCE,
                cited_evidence_ids=["E2", "E6"],
                missing_required_facts=[],
                decision_summary="Skeptic overturned Prosecutor: conflicting version declarations E2 and E6 detected.",
            )
        elif missing:
            s_resp = ModelResponse(
                case_id=case_id,
                verdict=Verdict.INSUFFICIENT_EVIDENCE,
                cited_evidence_ids=[it.id for it in evidence_items if it.id in ("E1", "E2", "E3")],
                missing_required_facts=missing,
                decision_summary=f"Skeptic overturned Prosecutor: missing required facts {[m.value for m in missing]}.",
            )
        else:
            s_resp = p_resp

    gate_res = apply_minimum_evidence_gate(s_resp, available_evidence=evidence_items)
    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return AdversarialDebateResult(
        case_id=case_id,
        prosecutor_verdict=p_resp.verdict,
        prosecutor_summary=p_resp.decision_summary,
        prosecutor_cited_ids=p_resp.cited_evidence_ids,
        skeptic_verdict=s_resp.verdict,
        skeptic_summary=s_resp.decision_summary,
        skeptic_cited_ids=s_resp.cited_evidence_ids,
        skeptic_overturned=(s_resp.verdict != p_resp.verdict),
        gated_verdict=gate_res.gated_verdict,
        gate_intervened=gate_res.gate_intervened,
        gate_action=gate_res.gate_action,
        final_response=gate_res.corrected_response,
        live_model_used=(p_live or s_live),
        total_latency_ms=total_ms,
    )


def analyze_semantic_exploitability(
    package: str,
    advisory_id: str,
    advisory_summary: str,
    code_file: str,
    code_line: int,
    code_snippet: str,
    provider: str = "openrouter",
    model_tag: str = "openai/gpt-6.2-sol",
    offline: bool = False,
) -> SemanticExploitabilityReport:
    """Use 2-Agent GenAI to reason semantically about whether a CVE's preconditions are met in real code."""
    t0 = time.perf_counter()
    if offline or provider != "openrouter":
        return SemanticExploitabilityReport(
            package=package,
            advisory_id=advisory_id,
            code_file=code_file,
            code_line=code_line,
            is_semantically_exploitable="UNCERTAIN_NEEDS_REVIEW",
            exploit_preconditions=f"Requires verifying whether {code_file}:L{code_line} invokes the vulnerable code path of {advisory_id}.",
            code_level_mitigation="Pin to the patched release and restrict untrusted external inputs reaching this API.",
            prosecutor_argument=f"Package {package} is directly imported at {code_file}:L{code_line}.",
            skeptic_critique="Offline mode active; live semantic precondition trace requires LLM reasoning.",
            provider=provider,
            model_tag=model_tag,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    client = OpenRouterClient()
    if not client.is_available():
        return analyze_semantic_exploitability(
            package, advisory_id, advisory_summary, code_file, code_line, code_snippet, offline=True
        )

    import requests

    headers = {
        "Authorization": f"Bearer {client.api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://github.com/nikunjgupta/trustgate-triage",
        "X-Title": "TrustGate Semantic Exploitability",
    }

    prompt = (
        f"You are performing a 2-role GenAI semantic exploitability audit.\n"
        f"PACKAGE: {package}\n"
        f"ADVISORY: {advisory_id}\n"
        f"ADVISORY DETAILS: {advisory_summary[:1000]}\n"
        f"CODE LOCATION: {code_file} (around line {code_line})\n"
        f"SOURCE CODE SNIPPET:\n```\n{code_snippet[:1800]}\n```\n\n"
        "Respond ONLY as a JSON object with keys:\n"
        '{"is_semantically_exploitable": "LIKELY" | "UNLIKELY" | "UNCERTAIN_NEEDS_REVIEW", '
        '"exploit_preconditions": "...", '
        '"code_level_mitigation": "...", '
        '"prosecutor_argument": "...", '
        '"skeptic_critique": "..."}'
    )
    payload = {
        "model": model_tag,
        "messages": [
            {"role": "system", "content": "You are a senior AppSec researcher analyzing real source code for CVE exploit preconditions. Be evidence-bounded and concise. Return valid JSON only."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.0,
        "max_tokens": 700,
    }
    try:
        resp = requests.post(f"{client.base_url}/chat/completions", headers=headers, json=payload, timeout=60)
        resp.raise_for_status()
        raw = resp.json()["choices"][0]["message"]["content"] or ""
        cleaned = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL).strip()
        m = re.search(r"\{.*\}", cleaned, re.DOTALL)
        data = json.loads(m.group(0) if m else cleaned)
        return SemanticExploitabilityReport(
            package=package,
            advisory_id=advisory_id,
            code_file=code_file,
            code_line=code_line,
            is_semantically_exploitable=str(data.get("is_semantically_exploitable", "UNCERTAIN_NEEDS_REVIEW")),
            exploit_preconditions=str(data.get("exploit_preconditions", ""))[:500],
            code_level_mitigation=str(data.get("code_level_mitigation", ""))[:500],
            prosecutor_argument=str(data.get("prosecutor_argument", ""))[:500],
            skeptic_critique=str(data.get("skeptic_critique", ""))[:500],
            provider=provider,
            model_tag=model_tag,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
    except Exception as exc:
        return SemanticExploitabilityReport(
            package=package,
            advisory_id=advisory_id,
            code_file=code_file,
            code_line=code_line,
            is_semantically_exploitable="UNCERTAIN_NEEDS_REVIEW",
            exploit_preconditions=f"API fallback ({str(exc)[:120]})",
            code_level_mitigation="Upgrade dependency to patched version and audit call site inputs.",
            prosecutor_argument=f"Imported at {code_file}:L{code_line}.",
            skeptic_critique="Could not complete live semantic trace.",
            provider=provider,
            model_tag=model_tag,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
