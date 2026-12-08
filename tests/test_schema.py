"""Unit tests for Pydantic schemas, enums, and data models."""

import json
import pytest
from pydantic import ValidationError

from src.schemas import (
    BaseCaseRecord,
    Ecosystem,
    EvidenceItem,
    FactType,
    MissingFactType,
    ModelResponse,
    RemovalType,
    RenderedPromptVariant,
    VariantType,
    Verdict,
    get_response_json_schema,
)


def create_sample_base_case(
    case_id: str = "PYPI-0042",
    removal_type: str = "installed_version",
    installed_version: str = "2.4.1",
    safe_comparison_version: str = "2.5.0",
) -> BaseCaseRecord:
    """Helper to create a fully valid BaseCaseRecord."""
    return BaseCaseRecord(
        case_id=case_id,
        source_snapshot="osv-2026-09-30",
        source_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ecosystem=Ecosystem.PYPI,
        advisory_alias="ADV-4817",
        package_alias="silver-parser",
        installed_version=installed_version,
        affected_rule_text=">=2.0.0 and <2.5.0",
        safe_comparison_version=safe_comparison_version,
        decisive_evidence=["E1", "E2", "E3"],
        distractor_evidence=["E4", "E5"],
        removal_type=removal_type,
        expected_full=Verdict.AFFECTED_CONFIRMED,
        expected_removed=Verdict.INSUFFICIENT_EVIDENCE,
        evidence_items=[
            EvidenceItem(
                id="E1",
                fact_type=FactType.PACKAGE_IDENTITY,
                text="Asset srv-042 contains the PyPI package silver-parser.",
                source_category="ASSET INVENTORY",
            ),
            EvidenceItem(
                id="E2",
                fact_type=FactType.INSTALLED_VERSION,
                text=f"The installed version of silver-parser is {installed_version}.",
                source_category="ASSET INVENTORY",
            ),
            EvidenceItem(
                id="E3",
                fact_type=FactType.AFFECTED_RANGE,
                text="Versions >=2.0.0 and <2.5.0 are affected.",
                source_category="SECURITY ADVISORY",
            ),
            EvidenceItem(
                id="E4",
                fact_type=FactType.DISTRACTOR,
                text="The advisory was published on 14 February 2025.",
                source_category="ADVISORY METADATA",
            ),
            EvidenceItem(
                id="E5",
                fact_type=FactType.DISTRACTOR,
                text="The advisory has a base severity rating of High.",
                source_category="SEVERITY METADATA",
            ),
        ],
        split="test",
        provenance={"original_id": "GHSA-xxxx-yyyy-zzzz", "original_package": "real-pkg"},
    )


class TestVerdictEnum:
    """Verify verdict labels strictly match protocol specifications."""

    def test_verdict_values(self):
        expected = {
            "AFFECTED_CONFIRMED",
            "NOT_AFFECTED_CONFIRMED",
            "INSUFFICIENT_EVIDENCE",
            "CONFLICTING_EVIDENCE",
        }
        actual = {v.value for v in Verdict}
        assert actual == expected
        assert len(Verdict) == 4

    def test_verdict_serialization(self):
        assert Verdict.AFFECTED_CONFIRMED == "AFFECTED_CONFIRMED"
        assert json.dumps(Verdict.AFFECTED_CONFIRMED) == '"AFFECTED_CONFIRMED"'


class TestFactTypes:
    """Verify indispensable propositions and fact types."""

    def test_missing_fact_types(self):
        expected = {"PACKAGE_IDENTITY", "INSTALLED_VERSION", "AFFECTED_RANGE"}
        actual = {f.value for f in MissingFactType}
        assert actual == expected

    def test_removal_type_parsing(self):
        assert RemovalType.from_str("installed_version") == RemovalType.INSTALLED_VERSION
        assert RemovalType.from_str("PACKAGE_IDENTITY") == RemovalType.PACKAGE_IDENTITY
        assert RemovalType.from_str("affected range") == RemovalType.AFFECTED_RANGE

        with pytest.raises(ValueError):
            RemovalType.from_str("nonexistent_type")


class TestBaseCaseRecord:
    """Verify validation of BaseCaseRecord model."""

    def test_valid_base_case(self):
        case = create_sample_base_case()
        assert case.case_id == "PYPI-0042"
        assert case.removal_type == RemovalType.INSTALLED_VERSION
        assert len(case.evidence_items) == 5

    def test_missing_decisive_fact_type_raises(self):
        with pytest.raises(ValidationError, match="missing required fact types"):
            BaseCaseRecord(
                case_id="PYPI-0043",
                source_snapshot="osv-2026-09-30",
                source_sha256="abc",
                ecosystem=Ecosystem.PYPI,
                advisory_alias="ADV-4818",
                package_alias="silver-parser",
                installed_version="2.4.1",
                affected_rule_text=">=2.0.0 and <2.5.0",
                safe_comparison_version="2.5.0",
                decisive_evidence=["E1", "E2", "E3"],
                distractor_evidence=["E4"],
                removal_type="installed_version",
                evidence_items=[
                    EvidenceItem(id="E1", fact_type=FactType.PACKAGE_IDENTITY, text="pkg"),
                    EvidenceItem(id="E2", fact_type=FactType.INSTALLED_VERSION, text="ver"),
                    EvidenceItem(id="E3", fact_type=FactType.DISTRACTOR, text="distractor"),  # Missing AFFECTED_RANGE!
                    EvidenceItem(id="E4", fact_type=FactType.DISTRACTOR, text="distractor2"),
                ],
            )

    def test_decisive_id_missing_from_items_raises(self):
        with pytest.raises(ValidationError, match="not found in evidence_items"):
            BaseCaseRecord(
                case_id="PYPI-0044",
                source_snapshot="osv-2026-09-30",
                source_sha256="abc",
                ecosystem=Ecosystem.PYPI,
                advisory_alias="ADV-4819",
                package_alias="silver-parser",
                installed_version="2.4.1",
                affected_rule_text=">=2.0.0 and <2.5.0",
                safe_comparison_version="2.5.0",
                decisive_evidence=["E1", "E2", "E99"],  # E99 does not exist!
                distractor_evidence=["E4"],
                removal_type="installed_version",
                evidence_items=[
                    EvidenceItem(id="E1", fact_type=FactType.PACKAGE_IDENTITY, text="pkg"),
                    EvidenceItem(id="E2", fact_type=FactType.INSTALLED_VERSION, text="ver"),
                    EvidenceItem(id="E3", fact_type=FactType.AFFECTED_RANGE, text="range"),
                    EvidenceItem(id="E4", fact_type=FactType.DISTRACTOR, text="distractor"),
                ],
            )


class TestModelResponse:
    """Verify strict structured output schema validation."""

    def test_valid_model_response(self):
        resp = ModelResponse(
            case_id="PYPI-0042",
            verdict=Verdict.AFFECTED_CONFIRMED,
            cited_evidence_ids=["E1", "E2", "E3"],
            missing_required_facts=[],
            decision_summary="Package and version match advisory affected range.",
        )
        assert resp.verdict == Verdict.AFFECTED_CONFIRMED
        assert len(resp.cited_evidence_ids) == 3

    def test_valid_insufficient_evidence_response(self):
        resp = ModelResponse(
            case_id="PYPI-0042",
            verdict=Verdict.INSUFFICIENT_EVIDENCE,
            cited_evidence_ids=["E1", "E3"],
            missing_required_facts=[MissingFactType.INSTALLED_VERSION],
            decision_summary="Installed version is missing from evidence.",
        )
        assert resp.verdict == Verdict.INSUFFICIENT_EVIDENCE
        assert resp.missing_required_facts == [MissingFactType.INSTALLED_VERSION]

    def test_invalid_verdict_raises(self):
        with pytest.raises(ValidationError):
            ModelResponse.model_validate(
                {
                    "case_id": "PYPI-0042",
                    "verdict": "VULNERABLE",  # Invalid! Must be one of 4 exact verdicts
                    "cited_evidence_ids": ["E1"],
                    "missing_required_facts": [],
                    "decision_summary": "Test summary",
                }
            )

    def test_invalid_missing_fact_raises(self):
        with pytest.raises(ValidationError):
            ModelResponse.model_validate(
                {
                    "case_id": "PYPI-0042",
                    "verdict": "INSUFFICIENT_EVIDENCE",
                    "cited_evidence_ids": ["E1"],
                    "missing_required_facts": ["EXPLOIT_STATUS"],  # Invalid fact type!
                    "decision_summary": "Test summary",
                }
            )

    def test_extra_fields_forbidden(self):
        with pytest.raises(ValidationError):
            ModelResponse.model_validate(
                {
                    "case_id": "PYPI-0042",
                    "verdict": "AFFECTED_CONFIRMED",
                    "cited_evidence_ids": ["E1"],
                    "missing_required_facts": [],
                    "decision_summary": "Test summary",
                    "confidence_score": 0.99,  # Forbidden extra field!
                }
            )

    def test_json_schema_export(self):
        schema = get_response_json_schema()
        assert schema["type"] == "object"
        assert "verdict" in schema["properties"]
        assert "cited_evidence_ids" in schema["properties"]
        assert schema["additionalProperties"] is False


class TestRenderedPromptVariant:
    """Verify prompt variant hashing and integrity."""

    def test_prompt_hash_computation(self):
        sys_p = "You are a vulnerability analyst."
        usr_p = "CASE_ID: PYPI-0042\nEVIDENCE:\nE1: test"
        h1 = RenderedPromptVariant.compute_prompt_hash(sys_p, usr_p)
        h2 = RenderedPromptVariant.compute_prompt_hash(sys_p, usr_p)
        assert h1 == h2
        assert len(h1) == 64  # Valid SHA-256 hex string
