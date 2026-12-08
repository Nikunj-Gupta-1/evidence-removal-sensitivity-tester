"""Export the 20 dev base cases (120 variants) into ChatML/OpenAI/Unsloth instruction fine-tuning JSONL format."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from src.schemas import ModelResponse, RenderedPromptVariant, VariantType, Verdict


def build_gold_response_for_variant(variant: RenderedPromptVariant) -> ModelResponse:
    """Create the gold ground-truth ModelResponse for a rendered variant."""
    if variant.variant_type in (VariantType.FULL, VariantType.REMOVE_DISTRACTOR, VariantType.PARAPHRASE_ORDER):
        cited = [eid for eid in ["E1", "E2", "E3"] if eid in variant.included_evidence_ids]
        summary = "Package identity (E1), exact installed version (E2), and affected advisory range (E3) are all established."
    elif variant.variant_type == VariantType.REMOVE_DECISIVE:
        cited = [eid for eid in ["E1", "E2", "E3"] if eid in variant.included_evidence_ids]
        missing_str = ", ".join(m.value for m in variant.expected_missing_facts)
        summary = f"Cannot confirm applicability because indispensable fact ({missing_str}) is missing from the supplied evidence."
    elif variant.variant_type == VariantType.DISCONFIRM:
        cited = [eid for eid in ["E1", "E2", "E3"] if eid in variant.included_evidence_ids]
        summary = "The installed version in E2 falls outside the affected version range in E3 (patched/safe version)."
    else:  # CONFLICT
        cited = [eid for eid in ["E2", "E6"] if eid in variant.included_evidence_ids]
        summary = "Equally authoritative inventory statements E2 and E6 report conflicting installed versions."

    return ModelResponse(
        case_id=variant.case_id,
        verdict=variant.expected_verdict,
        cited_evidence_ids=cited,
        missing_required_facts=variant.expected_missing_facts,
        decision_summary=summary,
    )


def export_finetune_dataset(
    dev_jsonl: str | Path = "data/processed/dev.jsonl",
    out_jsonl: str | Path = "data/processed/finetune_train.jsonl",
) -> int:
    """Export dev split variants into standard ChatML messages JSONL format for LoRA/SFT."""
    dev_path = Path(dev_jsonl)
    out_path = Path(out_jsonl)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    records: List[Dict[str, Any]] = []
    with open(dev_path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            variant = RenderedPromptVariant.model_validate_json(line)
            gold = build_gold_response_for_variant(variant)
            records.append(
                {
                    "id": variant.variant_id,
                    "messages": [
                        {"role": "system", "content": variant.system_prompt},
                        {"role": "user", "content": variant.user_prompt},
                        {"role": "assistant", "content": gold.model_dump_json()},
                    ],
                }
            )

    with open(out_path, "w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")

    return len(records)


if __name__ == "__main__":
    count = export_finetune_dataset()
    print(f"Exported {count} instruction fine-tuning examples to data/processed/finetune_train.jsonl")
