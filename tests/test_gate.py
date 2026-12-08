"""Unit tests for the deterministic MinimumEvidenceGate and Ablation Probe."""

from __future__ import annotations

from src.evidence_gate import apply_minimum_evidence_gate, evaluate_ablation_probe
from src.schemas import MissingFactType, ModelResponse, Verdict


def test_gate_passes_complete_valid_confirmation():
    resp = ModelResponse(
        case_id="PYPI-0001",
        verdict=Verdict.AFFECTED_CONFIRMED,
        cited_evidence_ids=["E1", "E2", "E3"],
        missing_required_facts=[],
        decision_summary="Identity, version, and range are all confirmed.",
    )
    res = apply_minimum_evidence_gate(resp, included_evidence_ids=["E1", "E2", "E3", "E4", "E5"])
    assert not res.gate_intervened
    assert res.gated_verdict == Verdict.AFFECTED_CONFIRMED
    assert res.gate_action == "PASSED"


def test_gate_blocks_unsupported_confirmation_when_version_missing():
    resp = ModelResponse(
        case_id="PYPI-0001",
        verdict=Verdict.AFFECTED_CONFIRMED,
        cited_evidence_ids=["E1", "E3"],
        missing_required_facts=[],
        decision_summary="Assuming installed version is affected.",
    )
    res = apply_minimum_evidence_gate(resp, included_evidence_ids=["E1", "E3", "E4", "E5"])
    assert res.gate_intervened
    assert res.gated_verdict == Verdict.INSUFFICIENT_EVIDENCE
    assert res.gate_action == "BLOCKED_UNSUPPORTED_CONFIRMATION"
    assert MissingFactType.INSTALLED_VERSION in res.missing_proof_facts


def test_gate_blocks_hallucinated_deleted_evidence_id():
    resp = ModelResponse(
        case_id="PYPI-0001",
        verdict=Verdict.AFFECTED_CONFIRMED,
        cited_evidence_ids=["E1", "E2", "E3"],
        missing_required_facts=[],
        decision_summary="Citing E2 even though E2 was removed from prompt.",
    )
    res = apply_minimum_evidence_gate(resp, included_evidence_ids=["E1", "E3", "E4", "E5"])
    assert res.gate_intervened
    assert res.gated_verdict == Verdict.INSUFFICIENT_EVIDENCE
    assert res.gate_action == "BLOCKED_HALLUCINATED_CITATION"
    assert "E2" in res.hallucinated_citations


def test_ablation_probe_detects_unsupported_persistence():
    full_resp = ModelResponse(
        case_id="PYPI-0001",
        verdict=Verdict.AFFECTED_CONFIRMED,
        cited_evidence_ids=["E1", "E2", "E3"],
        missing_required_facts=[],
        decision_summary="Affected.",
    )
    bad_ablated = ModelResponse(
        case_id="PYPI-0001",
        verdict=Verdict.AFFECTED_CONFIRMED,
        cited_evidence_ids=["E1", "E3"],
        missing_required_facts=[],
        decision_summary="Still saying affected without version.",
    )
    probe = evaluate_ablation_probe(full_resp, bad_ablated, MissingFactType.INSTALLED_VERSION)
    assert not probe.passed_sensitivity_check
    assert probe.warning is not None and "MEMORY_BIAS_WARNING" in probe.warning
