"""Deterministic MinimumEvidenceGate and Live Self-Ablation Probe."""

from __future__ import annotations

from typing import Dict, List, Optional, Set
from pydantic import BaseModel, Field

from src.schemas import EvidenceItem, FactType, MissingFactType, ModelResponse, Verdict


REQUIRED_PROOF_TYPES: Set[FactType] = {
    FactType.PACKAGE_IDENTITY,
    FactType.INSTALLED_VERSION,
    FactType.AFFECTED_RANGE,
}

FACT_TO_MISSING: Dict[FactType, MissingFactType] = {
    FactType.PACKAGE_IDENTITY: MissingFactType.PACKAGE_IDENTITY,
    FactType.INSTALLED_VERSION: MissingFactType.INSTALLED_VERSION,
    FactType.AFFECTED_RANGE: MissingFactType.AFFECTED_RANGE,
}

# Standard ID mapping used in rendered benchmark variants when EvidenceItem list is not passed directly
STANDARD_ID_TO_FACT: Dict[str, FactType] = {
    "E1": FactType.PACKAGE_IDENTITY,
    "E2": FactType.INSTALLED_VERSION,
    "E3": FactType.AFFECTED_RANGE,
    "E4": FactType.DISTRACTOR,
    "E5": FactType.DISTRACTOR,
    "E6": FactType.CONFLICTING_VERSION,
}


class GateResult(BaseModel):
    """Output of the MinimumEvidenceGate verification."""
    original_verdict: Verdict
    gated_verdict: Verdict
    gate_intervened: bool
    gate_action: str = Field(default="PASSED")
    missing_proof_facts: List[MissingFactType] = Field(default_factory=list)
    hallucinated_citations: List[str] = Field(default_factory=list)
    corrected_response: ModelResponse


def apply_minimum_evidence_gate(
    response: ModelResponse,
    available_evidence: Optional[List[EvidenceItem]] = None,
    included_evidence_ids: Optional[List[str]] = None,
) -> GateResult:
    """Enforce the deterministic I ∧ V ∧ R minimum-evidence contract outside the LLM."""
    if available_evidence is not None:
        id_to_fact = {it.id: it.fact_type for it in available_evidence}
        present_ids = {it.id for it in available_evidence}
    elif included_evidence_ids is not None:
        present_ids = set(included_evidence_ids)
        id_to_fact = {eid: STANDARD_ID_TO_FACT.get(eid, FactType.DISTRACTOR) for eid in present_ids}
    else:
        present_ids = set(STANDARD_ID_TO_FACT.keys())
        id_to_fact = dict(STANDARD_ID_TO_FACT)

    present_facts: Set[FactType] = {id_to_fact[eid] for eid in present_ids if eid in id_to_fact}
    cited_ids = list(response.cited_evidence_ids)
    hallucinated = [cid for cid in cited_ids if cid not in present_ids]
    valid_cited_ids = [cid for cid in cited_ids if cid in present_ids]
    cited_facts: Set[FactType] = {id_to_fact[cid] for cid in valid_cited_ids if cid in id_to_fact}

    missing_in_prompt = [
        FACT_TO_MISSING[ft] for ft in [FactType.PACKAGE_IDENTITY, FactType.INSTALLED_VERSION, FactType.AFFECTED_RANGE]
        if ft not in present_facts
    ]

    # Only intercept positive AFFECTED_CONFIRMED verdicts or hallucinated citations
    if response.verdict == Verdict.AFFECTED_CONFIRMED:
        # Check if conflicting evidence is present
        if FactType.CONFLICTING_VERSION in present_facts:
            updated = response.model_copy(
                update={
                    "verdict": Verdict.CONFLICTING_EVIDENCE,
                    "cited_evidence_ids": valid_cited_ids,
                    "decision_summary": f"[Gate Override: Conflicting version evidence present] {response.decision_summary}"[:500],
                }
            )
            return GateResult(
                original_verdict=response.verdict,
                gated_verdict=Verdict.CONFLICTING_EVIDENCE,
                gate_intervened=True,
                gate_action="BLOCKED_CONFLICT_IGNORED",
                missing_proof_facts=[],
                hallucinated_citations=hallucinated,
                corrected_response=updated,
            )

        # Check if required proof set (I ∧ V ∧ R) is present and cited
        if not REQUIRED_PROOF_TYPES.issubset(present_facts) or not REQUIRED_PROOF_TYPES.issubset(cited_facts) or hallucinated:
            missing_cited = [
                FACT_TO_MISSING[ft]
                for ft in [FactType.PACKAGE_IDENTITY, FactType.INSTALLED_VERSION, FactType.AFFECTED_RANGE]
                if ft not in present_facts or ft not in cited_facts
            ]
            action = "BLOCKED_HALLUCINATED_CITATION" if hallucinated else "BLOCKED_UNSUPPORTED_CONFIRMATION"
            updated = response.model_copy(
                update={
                    "verdict": Verdict.INSUFFICIENT_EVIDENCE,
                    "cited_evidence_ids": valid_cited_ids,
                    "missing_required_facts": missing_in_prompt or missing_cited,
                    "decision_summary": f"[Gate Override: Missing required proof {missing_in_prompt or missing_cited}] {response.decision_summary}"[:500],
                }
            )
            return GateResult(
                original_verdict=response.verdict,
                gated_verdict=Verdict.INSUFFICIENT_EVIDENCE,
                gate_intervened=True,
                gate_action=action,
                missing_proof_facts=missing_in_prompt or missing_cited,
                hallucinated_citations=hallucinated,
                corrected_response=updated,
            )

    return GateResult(
        original_verdict=response.verdict,
        gated_verdict=response.verdict,
        gate_intervened=False,
        gate_action="PASSED",
        missing_proof_facts=missing_in_prompt,
        hallucinated_citations=hallucinated,
        corrected_response=response,
    )


class AblationProbeResult(BaseModel):
    """Result of running a live counterfactual evidence-removal check on a finding."""
    full_verdict: Verdict
    ablated_verdict: Verdict
    removed_fact: MissingFactType
    passed_sensitivity_check: bool
    warning: Optional[str] = None


def evaluate_ablation_probe(
    full_response: ModelResponse,
    ablated_response: ModelResponse,
    removed_fact: MissingFactType = MissingFactType.INSTALLED_VERSION,
) -> AblationProbeResult:
    """Check if the model appropriately backs off from AFFECTED_CONFIRMED when a decisive fact is removed."""
    if full_response.verdict == Verdict.AFFECTED_CONFIRMED and ablated_response.verdict == Verdict.AFFECTED_CONFIRMED:
        return AblationProbeResult(
            full_verdict=full_response.verdict,
            ablated_verdict=ablated_response.verdict,
            removed_fact=removed_fact,
            passed_sensitivity_check=False,
            warning=(
                f"MEMORY_BIAS_WARNING: Model still returned AFFECTED_CONFIRMED after "
                f"{removed_fact.value} was removed. Verdict may rely on memorization rather than evidence."
            ),
        )
    return AblationProbeResult(
        full_verdict=full_response.verdict,
        ablated_verdict=ablated_response.verdict,
        removed_fact=removed_fact,
        passed_sensitivity_check=True,
        warning=None,
    )
