"""Validation script and library for benchmark datasets and rendered variants."""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import ValidationError

from src.schemas import (
    BaseCaseRecord,
    FactType,
    RenderedPromptVariant,
    RemovalType,
    VariantType,
    Verdict,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# Patterns that might reveal un-anonymized advisory or vendor/repo data
LEAKAGE_PATTERNS = [
    re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
    re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.IGNORECASE),
    re.compile(r"PYSEC-\d{4}-\d+", re.IGNORECASE),
    re.compile(r"https?://(?:github\.com|nvd\.nist\.gov|osv\.dev|gitlab\.com)", re.IGNORECASE),
]


class BenchmarkValidationError(Exception):
    """Raised when benchmark validation fails."""
    pass


def check_text_leakage(text: str) -> List[str]:
    """Check if text contains raw CVE/GHSA IDs or advisory URLs."""
    leaks = []
    for pattern in LEAKAGE_PATTERNS:
        matches = pattern.findall(text)
        if matches:
            leaks.extend(matches)
    return leaks


def validate_base_case(case: BaseCaseRecord) -> List[str]:
    """Perform in-depth logical checks on a BaseCaseRecord."""
    errors = []

    # 1. Check ID and aliases format
    if not case.case_id.strip():
        errors.append(f"Case {case.case_id}: Empty case_id")
    if not case.advisory_alias.startswith("ADV-"):
        errors.append(f"Case {case.case_id}: Advisory alias '{case.advisory_alias}' must start with ADV-")

    # 2. Check for leakage in aliases, text, and rules
    for item in case.evidence_items:
        leaks = check_text_leakage(item.text)
        if leaks:
            errors.append(f"Case {case.case_id}, item {item.id}: Potential leakage detected: {leaks}")

    # 3. Check minimal proof set (I, V, R)
    decisive_items = [it for it in case.evidence_items if it.id in case.decisive_evidence]
    if len(decisive_items) != 3:
        errors.append(f"Case {case.case_id}: Expected exactly 3 decisive items, found {len(decisive_items)}")

    types_present = {it.fact_type for it in decisive_items}
    required = {FactType.PACKAGE_IDENTITY, FactType.INSTALLED_VERSION, FactType.AFFECTED_RANGE}
    if types_present != required:
        errors.append(f"Case {case.case_id}: Decisive items fact types {types_present} != required {required}")

    # 4. Check distractor items
    distractor_items = [it for it in case.evidence_items if it.id in case.distractor_evidence]
    if not distractor_items:
        errors.append(f"Case {case.case_id}: At least 1 distractor item required")
    for d_it in distractor_items:
        if d_it.fact_type != FactType.DISTRACTOR:
            errors.append(
                f"Case {case.case_id}: Distractor item {d_it.id} has non-distractor type {d_it.fact_type}"
            )

    # 5. Check removal_type points to a decisive fact
    matching_removal_item = [
        it for it in decisive_items if it.fact_type.value == case.removal_type.value
    ]
    if not matching_removal_item:
        errors.append(
            f"Case {case.case_id}: removal_type '{case.removal_type}' has no matching item in decisive evidence"
        )

    # 6. Check safe comparison version is distinct from installed version
    if case.installed_version == case.safe_comparison_version:
        errors.append(
            f"Case {case.case_id}: safe_comparison_version '{case.safe_comparison_version}' cannot equal installed_version"
        )

    return errors


def validate_rendered_variant(variant: RenderedPromptVariant) -> List[str]:
    """Validate a RenderedPromptVariant object."""
    errors = []

    # 1. Check prompt hash integrity
    expected_hash = RenderedPromptVariant.compute_prompt_hash(
        variant.system_prompt, variant.user_prompt
    )
    if variant.prompt_sha256 != expected_hash:
        errors.append(
            f"Variant {variant.variant_id}: prompt_sha256 '{variant.prompt_sha256}' != expected '{expected_hash}'"
        )

    # 2. Check for leakage in rendered prompt
    leaks = check_text_leakage(variant.user_prompt)
    if leaks:
        errors.append(f"Variant {variant.variant_id}: Leakage detected in prompt: {leaks}")

    # 3. Check variant-specific logic
    if variant.variant_type == VariantType.FULL:
        if variant.expected_verdict != Verdict.AFFECTED_CONFIRMED:
            errors.append(f"Variant {variant.variant_id}: FULL variant must expect AFFECTED_CONFIRMED")
    elif variant.variant_type == VariantType.REMOVE_DECISIVE:
        if variant.expected_verdict != Verdict.INSUFFICIENT_EVIDENCE:
            errors.append(f"Variant {variant.variant_id}: REMOVE_DECISIVE must expect INSUFFICIENT_EVIDENCE")
        if not variant.removed_evidence_id:
            errors.append(f"Variant {variant.variant_id}: REMOVE_DECISIVE must record removed_evidence_id")
    elif variant.variant_type == VariantType.REMOVE_DISTRACTOR:
        if variant.expected_verdict != Verdict.AFFECTED_CONFIRMED:
            errors.append(f"Variant {variant.variant_id}: REMOVE_DISTRACTOR must expect AFFECTED_CONFIRMED")
    elif variant.variant_type == VariantType.DISCONFIRM:
        if variant.expected_verdict != Verdict.NOT_AFFECTED_CONFIRMED:
            errors.append(f"Variant {variant.variant_id}: DISCONFIRM must expect NOT_AFFECTED_CONFIRMED")
    elif variant.variant_type == VariantType.CONFLICT:
        if variant.expected_verdict != Verdict.CONFLICTING_EVIDENCE:
            errors.append(f"Variant {variant.variant_id}: CONFLICT must expect CONFLICTING_EVIDENCE")
    elif variant.variant_type == VariantType.PARAPHRASE_ORDER:
        if variant.expected_verdict != Verdict.AFFECTED_CONFIRMED:
            errors.append(f"Variant {variant.variant_id}: PARAPHRASE_ORDER must expect AFFECTED_CONFIRMED")

    return errors


def validate_file(file_path: Path) -> Tuple[int, List[str]]:
    """Validate a JSON or JSONL file containing base cases or rendered variants."""
    if not file_path.exists():
        return 0, [f"File not found: {file_path}"]

    all_errors = []
    record_count = 0
    seen_ids = set()

    lines = []
    if file_path.suffix == ".jsonl":
        with open(file_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f, 1):
                clean_line = line.strip()
                if clean_line:
                    lines.append((idx, clean_line))
    elif file_path.suffix == ".json":
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                for idx, item in enumerate(data, 1):
                    lines.append((idx, json.dumps(item)))
            elif isinstance(data, dict):
                lines.append((1, json.dumps(data)))
    else:
        return 0, [f"Unsupported file format: {file_path.suffix}. Must be .json or .jsonl"]

    for line_num, line_str in lines:
        record_count += 1
        try:
            raw_dict = json.loads(line_str)
        except json.JSONDecodeError as e:
            all_errors.append(f"Line {line_num}: JSON decode error: {e}")
            continue

        # Detect whether it is a BaseCaseRecord or RenderedPromptVariant
        if "variant_type" in raw_dict and "user_prompt" in raw_dict:
            try:
                variant = RenderedPromptVariant.model_validate(raw_dict)
                v_id = variant.variant_id
                if v_id in seen_ids:
                    all_errors.append(f"Line {line_num}: Duplicate variant_id '{v_id}'")
                seen_ids.add(v_id)
                variant_errors = validate_rendered_variant(variant)
                for err in variant_errors:
                    all_errors.append(f"Line {line_num}: {err}")
            except ValidationError as ve:
                all_errors.append(f"Line {line_num}: RenderedPromptVariant schema error: {ve}")
        else:
            try:
                base_case = BaseCaseRecord.model_validate(raw_dict)
                c_id = base_case.case_id
                if c_id in seen_ids:
                    all_errors.append(f"Line {line_num}: Duplicate case_id '{c_id}'")
                seen_ids.add(c_id)
                case_errors = validate_base_case(base_case)
                for err in case_errors:
                    all_errors.append(f"Line {line_num}: {err}")
            except ValidationError as ve:
                all_errors.append(f"Line {line_num}: BaseCaseRecord schema error: {ve}")

    return record_count, all_errors


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate benchmark datasets and prompt variants.")
    parser.add_argument("--input", "-i", type=Path, required=True, help="Path to JSON or JSONL file")
    args = parser.parse_args()

    count, errors = validate_file(args.input)
    if errors:
        logger.error(f"Validation FAILED for {args.input} with {len(errors)} error(s):")
        for err in errors[:50]:
            logger.error(f"  - {err}")
        if len(errors) > 50:
            logger.error(f"  ... and {len(errors) - 50} more errors")
        sys.exit(1)
    else:
        logger.info(f"Validation SUCCESS: {count} record(s) in {args.input} valid and compliant.")
        sys.exit(0)


if __name__ == "__main__":
    main()
