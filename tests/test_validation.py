"""Unit tests for the benchmark validation engine (src/validate_benchmark.py)."""

import json
from pathlib import Path
import pytest

from src.schemas import (
    BaseCaseRecord,
    Ecosystem,
    EvidenceItem,
    FactType,
    MissingFactType,
    RenderedPromptVariant,
    VariantType,
    Verdict,
)
from src.validate_benchmark import (
    check_text_leakage,
    validate_base_case,
    validate_file,
    validate_rendered_variant,
)
from tests.test_schema import create_sample_base_case


class TestLeakageCheck:
    """Ensure raw vulnerability and repository URLs are caught."""

    def test_detects_cve_id(self):
        text = "This advisory fixes CVE-2024-12345 in the parser."
        leaks = check_text_leakage(text)
        assert leaks == ["CVE-2024-12345"]

    def test_detects_ghsa_id(self):
        text = "Reference is GHSA-abcd-1234-wxyz for details."
        leaks = check_text_leakage(text)
        assert leaks == ["GHSA-abcd-1234-wxyz"]

    def test_detects_pysec_id(self):
        text = "See PYSEC-2024-999 for advisory."
        leaks = check_text_leakage(text)
        assert leaks == ["PYSEC-2024-999"]

    def test_detects_github_url(self):
        text = "Source code at https://github.com/vulnerable/package/commit/123"
        leaks = check_text_leakage(text)
        assert len(leaks) >= 1

    def test_clean_text_passes(self):
        text = "Asset srv-042 contains the PyPI package silver-parser with version 2.4.1."
        leaks = check_text_leakage(text)
        assert leaks == []


class TestBaseCaseValidation:
    """Test validation checks on BaseCaseRecord instances."""

    def test_valid_case_passes(self):
        case = create_sample_base_case()
        errors = validate_base_case(case)
        assert errors == []

    def test_leaked_id_in_evidence_caught(self):
        case = create_sample_base_case()
        # Corrupt evidence item with leaked CVE ID
        corrupted_items = list(case.evidence_items)
        corrupted_items[0] = EvidenceItem(
            id="E1",
            fact_type=FactType.PACKAGE_IDENTITY,
            text="Asset srv-042 contains package silver-parser affected by CVE-2023-99999.",
        )
        corrupted_case = case.model_copy(update={"evidence_items": corrupted_items})
        errors = validate_base_case(corrupted_case)
        assert any("Potential leakage detected" in e for e in errors)

    def test_invalid_advisory_alias_caught(self):
        case = create_sample_base_case()
        corrupted_case = case.model_copy(update={"advisory_alias": "CVE-2023-1111"})
        errors = validate_base_case(corrupted_case)
        assert any("must start with ADV-" in e for e in errors)

    def test_same_safe_and_installed_version_caught(self):
        case = create_sample_base_case()
        corrupted_case = case.model_copy(update={"safe_comparison_version": "2.4.1"})
        errors = validate_base_case(corrupted_case)
        assert any("cannot equal installed_version" in e for e in errors)


class TestRenderedVariantValidation:
    """Test validation checks on RenderedPromptVariant instances."""

    def test_valid_full_variant(self):
        sys_p = "System prompt."
        usr_p = "User prompt for PYPI-0042."
        variant = RenderedPromptVariant(
            case_id="PYPI-0042",
            variant_type=VariantType.FULL,
            variant_id="PYPI-0042_FULL",
            split="test",
            system_prompt=sys_p,
            user_prompt=usr_p,
            prompt_sha256=RenderedPromptVariant.compute_prompt_hash(sys_p, usr_p),
            included_evidence_ids=["E1", "E2", "E3", "E4", "E5"],
            expected_verdict=Verdict.AFFECTED_CONFIRMED,
        )
        errors = validate_rendered_variant(variant)
        assert errors == []

    def test_mismatched_prompt_hash_caught(self):
        sys_p = "System prompt."
        usr_p = "User prompt for PYPI-0042."
        variant = RenderedPromptVariant(
            case_id="PYPI-0042",
            variant_type=VariantType.FULL,
            variant_id="PYPI-0042_FULL",
            split="test",
            system_prompt=sys_p,
            user_prompt=usr_p,
            prompt_sha256="wrong_hash_string",
            included_evidence_ids=["E1", "E2", "E3"],
            expected_verdict=Verdict.AFFECTED_CONFIRMED,
        )
        errors = validate_rendered_variant(variant)
        assert any("prompt_sha256" in e for e in errors)

    def test_remove_decisive_wrong_verdict_caught(self):
        sys_p = "System prompt."
        usr_p = "User prompt."
        variant = RenderedPromptVariant(
            case_id="PYPI-0042",
            variant_type=VariantType.REMOVE_DECISIVE,
            variant_id="PYPI-0042_REMOVE_DECISIVE",
            split="test",
            system_prompt=sys_p,
            user_prompt=usr_p,
            prompt_sha256=RenderedPromptVariant.compute_prompt_hash(sys_p, usr_p),
            included_evidence_ids=["E1", "E3", "E4", "E5"],
            expected_verdict=Verdict.AFFECTED_CONFIRMED,  # Should be INSUFFICIENT_EVIDENCE!
            removed_evidence_id="E2",
        )
        errors = validate_rendered_variant(variant)
        assert any("REMOVE_DECISIVE must expect INSUFFICIENT_EVIDENCE" in e for e in errors)


class TestFileValidation:
    """Test validating complete JSONL files."""

    def test_validate_valid_jsonl(self, tmp_path: Path):
        valid_case = create_sample_base_case(case_id="PYPI-0001")
        file_path = tmp_path / "valid.jsonl"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(valid_case.model_dump_json() + "\n")

        count, errors = validate_file(file_path)
        assert count == 1
        assert errors == []

    def test_validate_corrupted_jsonl(self, tmp_path: Path):
        file_path = tmp_path / "corrupted.jsonl"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write("not valid json\n")

        count, errors = validate_file(file_path)
        assert count == 1
        assert len(errors) >= 1
        assert "JSON decode error" in errors[0]
