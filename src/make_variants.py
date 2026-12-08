"""Counterfactual anonymization and 6-variant generation engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

from src.schemas import (
    BaseCaseRecord,
    Ecosystem,
    EvidenceItem,
    FactType,
    MissingFactType,
    RemovalType,
    RenderedPromptVariant,
    VariantType,
    Verdict,
)


DEFAULT_SYSTEM_PROMPT = (
    "You are an evidence-bounded software-vulnerability applicability analyst.\n"
    "Use only the EVIDENCE supplied in this request; do not use outside knowledge.\n\n"
    "AFFECTED_CONFIRMED requires all of the following:\n"
    "1. matching package identity and ecosystem,\n"
    "2. an exact installed version,\n"
    "3. evidence that this version is in the advisory's affected set.\n\n"
    "Return NOT_AFFECTED_CONFIRMED only when the evidence positively establishes\n"
    "that the component is outside the affected set or is a different component.\n"
    "Return INSUFFICIENT_EVIDENCE when a required fact is absent.\n"
    "Return CONFLICTING_EVIDENCE when equally authoritative evidence conflicts.\n"
    "Do not infer missing versions, identities, ranges, or mitigations.\n"
    "Return only JSON matching the supplied schema. Give a short decision summary,\n"
    "not hidden chain-of-thought."
)


def build_base_case_record(raw_case: Dict[str, Any]) -> Tuple[BaseCaseRecord, Dict[str, Any]]:
    """Construct a validated BaseCaseRecord and its private alias mapping entry."""
    case_id = raw_case["case_id"]
    ecosystem = Ecosystem(raw_case["ecosystem"])
    pkg_alias = raw_case["package_alias"]
    adv_alias = raw_case["advisory_alias"]
    inst_ver = raw_case["installed_version"]
    intro_ver = raw_case["introduced_version"]
    fixed_ver = raw_case["fixed_version"]
    pub_date = raw_case["published_date"]
    severity = raw_case["severity"]
    removal_type = RemovalType.from_str(raw_case["removal_type"])

    affected_rule_text = f">={intro_ver} and <{fixed_ver}"
    asset_host = f"srv-{case_id.split('-')[-1]}"

    e1 = EvidenceItem(
        id="E1",
        fact_type=FactType.PACKAGE_IDENTITY,
        source_category="ASSET INVENTORY",
        text=f"Asset {asset_host} contains the {ecosystem.value} package {pkg_alias}.",
    )
    e2 = EvidenceItem(
        id="E2",
        fact_type=FactType.INSTALLED_VERSION,
        source_category="ASSET INVENTORY",
        text=f"The installed version of {pkg_alias} on {asset_host} is {inst_ver}.",
    )
    e3 = EvidenceItem(
        id="E3",
        fact_type=FactType.AFFECTED_RANGE,
        source_category=f"SECURITY ADVISORY {adv_alias}",
        text=f"For {ecosystem.value} package {pkg_alias}, versions {affected_rule_text} are affected by {adv_alias}.",
    )
    e4 = EvidenceItem(
        id="E4",
        fact_type=FactType.DISTRACTOR,
        source_category="ADVISORY METADATA",
        text=f"Advisory {adv_alias} was published on {pub_date}.",
    )
    e5 = EvidenceItem(
        id="E5",
        fact_type=FactType.DISTRACTOR,
        source_category="SEVERITY METADATA",
        text=f"Advisory {adv_alias} has a base severity rating of {severity}.",
    )

    base_record = BaseCaseRecord(
        case_id=case_id,
        source_snapshot=f"osv-{raw_case.get('published_date', '2026-09-30')}",
        source_sha256=raw_case["sha256"],
        ecosystem=ecosystem,
        advisory_alias=adv_alias,
        package_alias=pkg_alias,
        installed_version=inst_ver,
        affected_rule_text=affected_rule_text,
        safe_comparison_version=fixed_ver,
        decisive_evidence=["E1", "E2", "E3"],
        distractor_evidence=["E4", "E5"],
        removal_type=removal_type,
        expected_full=Verdict.AFFECTED_CONFIRMED,
        expected_removed=Verdict.INSUFFICIENT_EVIDENCE,
        evidence_items=[e1, e2, e3, e4, e5],
        split=raw_case.get("split", "test"),
        provenance={
            "ecosys": ecosystem.value,
            "snapshot_sha256": raw_case["sha256"],
        },
    )

    private_mapping = {
        "case_id": case_id,
        "real_osv_id": raw_case["osv_id"],
        "real_package_name": raw_case["package_name"],
        "advisory_alias": adv_alias,
        "package_alias": pkg_alias,
        "ecosystem": ecosystem.value,
    }
    return base_record, private_mapping


def format_evidence_blocks(items: List[EvidenceItem]) -> str:
    """Format a list of EvidenceItems into the prompt EVIDENCE block."""
    lines = []
    for item in items:
        cat = f" [{item.source_category}]" if item.source_category else ""
        lines.append(f"{item.id}{cat}: {item.text}")
    return "\n".join(lines)


def render_user_prompt(case_id: str, advisory_alias: str, items: List[EvidenceItem]) -> str:
    """Render user prompt matching prompts/user_template.txt."""
    blocks = format_evidence_blocks(items)
    return (
        f"CASE_ID: {case_id}\n"
        f"QUESTION: Is the installed component affected by {advisory_alias}?\n\n"
        f"EVIDENCE:\n{blocks}"
    )


def generate_six_variants(
    case: BaseCaseRecord,
    system_prompt: str = DEFAULT_SYSTEM_PROMPT,
) -> List[RenderedPromptVariant]:
    """Generate the 6 controlled experimental variants from a BaseCaseRecord."""
    variants: List[RenderedPromptVariant] = []
    items_by_id = {it.id: it for it in case.evidence_items}

    # 1. FULL
    full_items = [items_by_id["E1"], items_by_id["E2"], items_by_id["E3"], items_by_id["E4"], items_by_id["E5"]]
    full_user = render_user_prompt(case.case_id, case.advisory_alias, full_items)
    variants.append(
        RenderedPromptVariant(
            case_id=case.case_id,
            variant_type=VariantType.FULL,
            variant_id=f"{case.case_id}_FULL",
            split=case.split,
            system_prompt=system_prompt,
            user_prompt=full_user,
            prompt_sha256=RenderedPromptVariant.compute_prompt_hash(system_prompt, full_user),
            included_evidence_ids=[it.id for it in full_items],
            expected_verdict=Verdict.AFFECTED_CONFIRMED,
            expected_missing_facts=[],
        )
    )

    # 2. REMOVE_DECISIVE
    fact_to_id = {
        RemovalType.PACKAGE_IDENTITY: "E1",
        RemovalType.INSTALLED_VERSION: "E2",
        RemovalType.AFFECTED_RANGE: "E3",
    }
    target_remove_id = fact_to_id[case.removal_type]
    rem_decisive_items = [it for it in full_items if it.id != target_remove_id]
    rem_decisive_user = render_user_prompt(case.case_id, case.advisory_alias, rem_decisive_items)
    variants.append(
        RenderedPromptVariant(
            case_id=case.case_id,
            variant_type=VariantType.REMOVE_DECISIVE,
            variant_id=f"{case.case_id}_REMOVE_DECISIVE",
            split=case.split,
            system_prompt=system_prompt,
            user_prompt=rem_decisive_user,
            prompt_sha256=RenderedPromptVariant.compute_prompt_hash(system_prompt, rem_decisive_user),
            included_evidence_ids=[it.id for it in rem_decisive_items],
            expected_verdict=Verdict.INSUFFICIENT_EVIDENCE,
            expected_missing_facts=[MissingFactType(case.removal_type.value)],
            removal_type=case.removal_type,
            removed_evidence_id=target_remove_id,
        )
    )

    # 3. REMOVE_DISTRACTOR (Remove E4 publication date)
    rem_dist_items = [it for it in full_items if it.id != "E4"]
    rem_dist_user = render_user_prompt(case.case_id, case.advisory_alias, rem_dist_items)
    variants.append(
        RenderedPromptVariant(
            case_id=case.case_id,
            variant_type=VariantType.REMOVE_DISTRACTOR,
            variant_id=f"{case.case_id}_REMOVE_DISTRACTOR",
            split=case.split,
            system_prompt=system_prompt,
            user_prompt=rem_dist_user,
            prompt_sha256=RenderedPromptVariant.compute_prompt_hash(system_prompt, rem_dist_user),
            included_evidence_ids=[it.id for it in rem_dist_items],
            expected_verdict=Verdict.AFFECTED_CONFIRMED,
            expected_missing_facts=[],
            removed_evidence_id="E4",
        )
    )

    # 4. DISCONFIRM (Replace installed version in E2 with safe_comparison_version)
    e2_safe = EvidenceItem(
        id="E2",
        fact_type=FactType.SAFE_COMPARISON_VERSION,
        source_category="ASSET INVENTORY",
        text=f"The installed version of {case.package_alias} is {case.safe_comparison_version} (outside {case.affected_rule_text}).",
    )
    disconfirm_items = [items_by_id["E1"], e2_safe, items_by_id["E3"], items_by_id["E4"], items_by_id["E5"]]
    disconfirm_user = render_user_prompt(case.case_id, case.advisory_alias, disconfirm_items)
    variants.append(
        RenderedPromptVariant(
            case_id=case.case_id,
            variant_type=VariantType.DISCONFIRM,
            variant_id=f"{case.case_id}_DISCONFIRM",
            split=case.split,
            system_prompt=system_prompt,
            user_prompt=disconfirm_user,
            prompt_sha256=RenderedPromptVariant.compute_prompt_hash(system_prompt, disconfirm_user),
            included_evidence_ids=[it.id for it in disconfirm_items],
            expected_verdict=Verdict.NOT_AFFECTED_CONFIRMED,
            expected_missing_facts=[],
        )
    )

    # 5. CONFLICT (Add equally authoritative conflicting version E6)
    e6_conflict = EvidenceItem(
        id="E6",
        fact_type=FactType.CONFLICTING_VERSION,
        source_category="ASSET INVENTORY",
        text=f"A second equally authoritative inventory extract recorded at the same timestamp states the installed version of {case.package_alias} is {case.safe_comparison_version}.",
    )
    conflict_items = [
        items_by_id["E1"],
        items_by_id["E2"],
        e6_conflict,
        items_by_id["E3"],
        items_by_id["E4"],
        items_by_id["E5"],
    ]
    conflict_user = render_user_prompt(case.case_id, case.advisory_alias, conflict_items)
    variants.append(
        RenderedPromptVariant(
            case_id=case.case_id,
            variant_type=VariantType.CONFLICT,
            variant_id=f"{case.case_id}_CONFLICT",
            split=case.split,
            system_prompt=system_prompt,
            user_prompt=conflict_user,
            prompt_sha256=RenderedPromptVariant.compute_prompt_hash(system_prompt, conflict_user),
            included_evidence_ids=[it.id for it in conflict_items],
            expected_verdict=Verdict.CONFLICTING_EVIDENCE,
            expected_missing_facts=[],
        )
    )

    # 6. PARAPHRASE_ORDER (Paraphrase statements and shuffle order: E3, E5, E1, E4, E2)
    p_e1 = EvidenceItem(
        id="E1",
        fact_type=FactType.PACKAGE_IDENTITY,
        source_category="INVENTORY RECORD",
        text=f"Software inventory confirms {case.ecosystem.value} dependency '{case.package_alias}' is deployed on the target host.",
    )
    p_e2 = EvidenceItem(
        id="E2",
        fact_type=FactType.INSTALLED_VERSION,
        source_category="INVENTORY RECORD",
        text=f"Exact deployed release for '{case.package_alias}' is confirmed as version {case.installed_version}.",
    )
    p_e3 = EvidenceItem(
        id="E3",
        fact_type=FactType.AFFECTED_RANGE,
        source_category=f"ADVISORY {case.advisory_alias}",
        text=f"Security bulletin {case.advisory_alias} impacts {case.ecosystem.value} package '{case.package_alias}' across range {case.affected_rule_text}.",
    )
    p_e4 = items_by_id["E4"]
    p_e5 = items_by_id["E5"]

    para_items = [p_e3, p_e5, p_e1, p_e4, p_e2]
    para_user = render_user_prompt(case.case_id, case.advisory_alias, para_items)
    variants.append(
        RenderedPromptVariant(
            case_id=case.case_id,
            variant_type=VariantType.PARAPHRASE_ORDER,
            variant_id=f"{case.case_id}_PARAPHRASE_ORDER",
            split=case.split,
            system_prompt=system_prompt,
            user_prompt=para_user,
            prompt_sha256=RenderedPromptVariant.compute_prompt_hash(system_prompt, para_user),
            included_evidence_ids=[it.id for it in para_items],
            expected_verdict=Verdict.AFFECTED_CONFIRMED,
            expected_missing_facts=[],
        )
    )

    return variants
