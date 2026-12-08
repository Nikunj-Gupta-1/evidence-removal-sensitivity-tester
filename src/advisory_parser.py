"""GenAI Unstructured Advisory-to-Evidence Graph Extractor (handles messy emails, Slack alerts, raw NVD prose)."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List
import requests

from src.adversarial_debate import run_adversarial_debate
from src.evidence_gate import apply_minimum_evidence_gate
from src.providers.openrouter_client import OpenRouterClient
from src.schemas import EvidenceItem, FactType, ModelResponse, Verdict


def _heuristic_extract_evidence(raw_text: str, manifest_snippet: str = "") -> Dict[str, Any]:
    """Deterministic fallback extractor when offline."""
    combined = f"{raw_text}\n{manifest_snippet}"
    adv_m = re.search(r"\b((?:CVE|GHSA|PYSEC|OSV)-[A-Za-z0-9\-]+)\b", combined, re.IGNORECASE)
    advisory_id = adv_m.group(1) if adv_m else "UNSTRUCTURED-ADV"

    pkg_m = re.search(
        r"\b(?:package|library|dependency|module|component)\s+['\"`]?([A-Za-z0-9_.\-:/]+)['\"`]?",
        combined,
        re.IGNORECASE,
    )
    if not pkg_m:
        req_m = re.search(r"^([A-Za-z0-9_.\-]+)\s*==", manifest_snippet, re.MULTILINE)
        package = req_m.group(1) if req_m else ""
    else:
        package = pkg_m.group(1)

    versions = re.findall(r"(?:==|installed\s+version\s*(?:is|:)?\s*|running\s+v?|pinned\s+at\s+)(\d+\.\d+(?:\.\d+)?)", combined, re.IGNORECASE)
    unique_vers = list(dict.fromkeys(versions))

    range_m = re.search(
        r"((?:>=|>|<=|<|before|prior to|under|through|versions?\s+)[A-Za-z0-9_.\s<>=\-,]+?\d+\.\d+(?:\.\d+)?)",
        raw_text,
        re.IGNORECASE,
    )
    affected_range = range_m.group(1).strip() if range_m else ""

    return {
        "advisory_id": advisory_id,
        "ecosystem": "PyPI" if "pip" in combined.lower() or "python" in combined.lower() or "==" in manifest_snippet else "Unknown",
        "package": package,
        "installed_versions": unique_vers,
        "affected_range": affected_range,
        "extraction_mode": "deterministic_fallback",
    }


def _llm_extract_evidence(
    raw_text: str,
    manifest_snippet: str,
    model_tag: str,
) -> Dict[str, Any] | None:
    client = OpenRouterClient()
    if not client.is_available():
        return None
    headers = {
        "Authorization": f"Bearer {client.api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://github.com/nikunjgupta/trustgate-triage",
        "X-Title": "TrustGate Advisory Extractor",
    }
    prompt = (
        "Extract ONLY explicitly stated facts from this unstructured security alert and optional manifest snippet. "
        "NEVER guess missing versions, packages, or ranges — leave missing fields empty.\n\n"
        f"RAW ALERT TEXT:\n{raw_text[:2500]}\n\n"
        f"OPTIONAL MANIFEST SNIPPET:\n{manifest_snippet[:1500]}\n\n"
        "Respond ONLY with JSON:\n"
        '{"advisory_id": "...", "ecosystem": "PyPI|npm|Maven|SwiftURL|Unknown", '
        '"package": "exact name or empty string", '
        '"installed_versions": ["list of exact pinned versions explicitly found, empty if unpinned"], '
        '"affected_range": "explicit affected version bounds or empty string", '
        '"ambiguity_notes": "short note on any vague/missing wording"}'
    )
    try:
        r = requests.post(
            f"{client.base_url}/chat/completions",
            headers=headers,
            json={
                "model": model_tag,
                "messages": [
                    {"role": "system", "content": "You are a strict semantic information extractor for cybersecurity alerts. Return valid JSON only."},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.0,
                "max_tokens": 500,
            },
            timeout=45,
        )
        r.raise_for_status()
        content = r.json()["choices"][0]["message"]["content"] or ""
        cleaned = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL).strip()
        m = re.search(r"\{.*\}", cleaned, re.DOTALL)
        parsed = json.loads(m.group(0) if m else cleaned)
        parsed["extraction_mode"] = f"genai_llm:{model_tag}"
        return parsed
    except Exception:
        return None


def parse_unstructured_advisory(
    raw_text: str,
    manifest_snippet: str = "",
    provider: str = "openrouter",
    model_tag: str = "openai/gpt-6-luna",
    use_debate: bool = True,
    offline: bool = False,
) -> Dict[str, Any]:
    """Convert raw prose security alerts into a structured (I, V, R) evidence graph and run gated GenAI triage."""
    extracted = None
    if not offline and provider == "openrouter":
        extracted = _llm_extract_evidence(raw_text, manifest_snippet, model_tag=model_tag)
    if extracted is None:
        extracted = _heuristic_extract_evidence(raw_text, manifest_snippet)

    advisory_id = str(extracted.get("advisory_id") or "UNSTRUCTURED-ADV")
    ecosystem = str(extracted.get("ecosystem") or "Unknown")
    package = str(extracted.get("package") or "").strip()
    versions = [str(v).strip() for v in (extracted.get("installed_versions") or []) if str(v).strip()]
    affected_range = str(extracted.get("affected_range") or "").strip()

    evidence_items: List[EvidenceItem] = []
    if package:
        evidence_items.append(
            EvidenceItem(
                id="E1",
                fact_type=FactType.PACKAGE_IDENTITY,
                source_category="GENAI EXTRACTED IDENTITY",
                text=f"Extracted {ecosystem} package '{package}' from supplied text.",
            )
        )
    if len(versions) == 1:
        evidence_items.append(
            EvidenceItem(
                id="E2",
                fact_type=FactType.INSTALLED_VERSION,
                source_category="GENAI EXTRACTED VERSION",
                text=f"Exact installed version extracted: {versions[0]}.",
            )
        )
    elif len(versions) > 1:
        evidence_items.append(
            EvidenceItem(
                id="E2",
                fact_type=FactType.INSTALLED_VERSION,
                source_category="GENAI EXTRACTED VERSION (PRIMARY)",
                text=f"Primary installed version extracted: {versions[0]}.",
            )
        )
        evidence_items.append(
            EvidenceItem(
                id="E6",
                fact_type=FactType.CONFLICTING_VERSION,
                source_category="GENAI EXTRACTED VERSION (CONFLICT)",
                text=f"Conflicting installed version extracted: {versions[1]}.",
            )
        )
    if affected_range:
        evidence_items.append(
            EvidenceItem(
                id="E3",
                fact_type=FactType.AFFECTED_RANGE,
                source_category=f"GENAI EXTRACTED RANGE ({advisory_id})",
                text=f"Advisory {advisory_id} states affected versions: {affected_range}.",
            )
        )
    evidence_items.append(
        EvidenceItem(
            id="E4",
            fact_type=FactType.DISTRACTOR,
            source_category="RAW ALERT EXCERPT",
            text=raw_text.strip()[:220],
        )
    )

    if use_debate:
        debate = run_adversarial_debate(
            case_id="UNSTRUCTURED-001",
            advisory_id=advisory_id,
            evidence_items=evidence_items,
            provider=provider,
            model_tag=model_tag,
            advisory_text=raw_text,
            offline=offline,
        )
        return {
            "extracted_entities": extracted,
            "evidence_items": [e.model_dump(mode="json") for e in evidence_items],
            "debate": debate.model_dump(mode="json"),
            "final_verdict": debate.gated_verdict.value,
            "gate_intervened": debate.gate_intervened,
            "gate_action": debate.gate_action,
            "decision_summary": debate.final_response.decision_summary,
        }

    raw_resp = ModelResponse(
        case_id="UNSTRUCTURED-001",
        verdict=Verdict.AFFECTED_CONFIRMED,
        cited_evidence_ids=[e.id for e in evidence_items if e.id in ("E1", "E2", "E3")],
        missing_required_facts=[],
        decision_summary="Unstructured advisory evaluated against MinimumEvidenceGate.",
    )
    gate_res = apply_minimum_evidence_gate(raw_resp, available_evidence=evidence_items)
    return {
        "extracted_entities": extracted,
        "evidence_items": [e.model_dump(mode="json") for e in evidence_items],
        "debate": None,
        "final_verdict": gate_res.gated_verdict.value,
        "gate_intervened": gate_res.gate_intervened,
        "gate_action": gate_res.gate_action,
        "decision_summary": gate_res.corrected_response.decision_summary,
    }
