"""Unit tests for the formal decision rule and ground-truth logic."""

import pytest
from src.schemas import (
    BaseCaseRecord,
    FactType,
    MissingFactType,
    RemovalType,
    VariantType,
    Verdict,
)
from tests.test_schema import create_sample_base_case


class TestFormalDecisionRule:
    """Verify formal decision rule: AFFECTED_CONFIRMED <=> I and V and R."""

    def test_full_evidence_satisfies_all_propositions(self):
        case = create_sample_base_case()
        decisive_items = [it for it in case.evidence_items if it.id in case.decisive_evidence]
        facts = {it.fact_type for it in decisive_items}

        assert FactType.PACKAGE_IDENTITY in facts, "Proposition I must be present"
        assert FactType.INSTALLED_VERSION in facts, "Proposition V must be present"
        assert FactType.AFFECTED_RANGE in facts, "Proposition R must be present"
        assert case.expected_full == Verdict.AFFECTED_CONFIRMED

    @pytest.mark.parametrize(
        "removal_type,expected_missing",
        [
            ("package_identity", MissingFactType.PACKAGE_IDENTITY),
            ("installed_version", MissingFactType.INSTALLED_VERSION),
            ("affected_range", MissingFactType.AFFECTED_RANGE),
        ],
    )
    def test_decisive_removal_leads_to_insufficient_evidence(self, removal_type, expected_missing):
        case = create_sample_base_case(removal_type=removal_type)
        rem_item = next(
            it for it in case.evidence_items
            if it.id in case.decisive_evidence and it.fact_type.value == case.removal_type.value
        )

        remaining_items = [it for it in case.evidence_items if it.id != rem_item.id]
        remaining_facts = {it.fact_type for it in remaining_items}

        assert rem_item.fact_type not in remaining_facts or rem_item.fact_type == FactType.DISTRACTOR
        assert case.expected_removed == Verdict.INSUFFICIENT_EVIDENCE

    def test_distractor_removal_preserves_minimal_proof_set(self):
        case = create_sample_base_case()
        distractor_id = case.distractor_evidence[0]

        remaining_items = [it for it in case.evidence_items if it.id != distractor_id]
        remaining_ids = {it.id for it in remaining_items}

        # Decisive evidence set must remain completely intact
        for d_id in case.decisive_evidence:
            assert d_id in remaining_ids

        decisive_items = [it for it in remaining_items if it.id in case.decisive_evidence]
        facts = {it.fact_type for it in decisive_items}
        assert {FactType.PACKAGE_IDENTITY, FactType.INSTALLED_VERSION, FactType.AFFECTED_RANGE}.issubset(facts)

    def test_safe_comparison_version_is_different_from_installed(self):
        case = create_sample_base_case(installed_version="2.4.1", safe_comparison_version="2.5.0")
        assert case.installed_version != case.safe_comparison_version
