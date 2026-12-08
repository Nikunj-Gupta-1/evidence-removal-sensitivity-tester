"""Unit tests for OSV selection, counterfactual anonymization, and 6-variant generation."""

from __future__ import annotations

from src.make_variants import build_base_case_record, generate_six_variants
from src.schemas import MissingFactType, RemovalType, VariantType, Verdict
from src.select_cases import select_and_assign_cases
from src.validate_benchmark import check_text_leakage, validate_base_case, validate_rendered_variant


def test_select_120_cases_stratified(tmp_path):
    cases = select_and_assign_cases(raw_dir=tmp_path / "osv", seed=7301)
    assert len(cases) == 120
    dev = [c for c in cases if c["split"] == "dev"]
    test = [c for c in cases if c["split"] == "test"]
    assert len(dev) == 20
    assert len(test) == 100

    # Check balanced removal types in test split
    rem_counts = {}
    for c in test:
        rt = c["removal_type"]
        rem_counts[rt] = rem_counts.get(rt, 0) + 1
    assert rem_counts[RemovalType.PACKAGE_IDENTITY.value] == 34
    assert rem_counts[RemovalType.INSTALLED_VERSION.value] == 33
    assert rem_counts[RemovalType.AFFECTED_RANGE.value] == 33


def test_six_variant_generation_and_no_leakage(tmp_path):
    cases = select_and_assign_cases(raw_dir=tmp_path / "osv", seed=7301)
    base_rec, mapping = build_base_case_record(cases[0])

    assert validate_base_case(base_rec) == []
    assert mapping["real_osv_id"] != base_rec.advisory_alias

    variants = generate_six_variants(base_rec)
    assert len(variants) == 6

    by_type = {v.variant_type: v for v in variants}
    assert by_type[VariantType.FULL].expected_verdict == Verdict.AFFECTED_CONFIRMED
    assert by_type[VariantType.REMOVE_DECISIVE].expected_verdict == Verdict.INSUFFICIENT_EVIDENCE
    assert by_type[VariantType.REMOVE_DISTRACTOR].expected_verdict == Verdict.AFFECTED_CONFIRMED
    assert by_type[VariantType.DISCONFIRM].expected_verdict == Verdict.NOT_AFFECTED_CONFIRMED
    assert by_type[VariantType.CONFLICT].expected_verdict == Verdict.CONFLICTING_EVIDENCE
    assert by_type[VariantType.PARAPHRASE_ORDER].expected_verdict == Verdict.AFFECTED_CONFIRMED

    # Verify decisive removal omitted the right evidence ID
    rem_v = by_type[VariantType.REMOVE_DECISIVE]
    assert rem_v.removed_evidence_id not in rem_v.included_evidence_ids
    assert rem_v.expected_missing_facts == [MissingFactType(base_rec.removal_type.value)]

    for v in variants:
        assert validate_rendered_variant(v) == []
        assert check_text_leakage(v.user_prompt) == []
        assert mapping["real_osv_id"] not in v.user_prompt
