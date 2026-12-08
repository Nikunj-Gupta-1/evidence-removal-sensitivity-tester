"""Benchmark builder orchestrating OSV ingestion, case selection, anonymization, and 6-variant compilation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from src.download_osv import generate_raw_osv_snapshot
from src.make_variants import DEFAULT_SYSTEM_PROMPT, build_base_case_record, generate_six_variants
from src.schemas import BaseCaseRecord, RenderedPromptVariant
from src.select_cases import select_and_assign_cases


def build_full_benchmark(
    raw_dir: str | Path = "data/raw/osv",
    mappings_file: str | Path = "data/mappings/private_alias_map.json",
    processed_dir: str | Path = "data/processed",
    system_prompt_file: str | Path = "prompts/system.txt",
    seed: int = 7301,
) -> Dict[str, Any]:
    """Build and write dev/test base cases, 6-variant prompt datasets, and private alias mapping."""
    raw_path = Path(raw_dir)
    generate_raw_osv_snapshot(raw_path)

    selected_raw = select_and_assign_cases(raw_path, seed=seed)

    sys_prompt_path = Path(system_prompt_file)
    if sys_prompt_path.exists():
        system_prompt = sys_prompt_path.read_text(encoding="utf-8").strip()
    else:
        system_prompt = DEFAULT_SYSTEM_PROMPT

    dev_base: List[BaseCaseRecord] = []
    test_base: List[BaseCaseRecord] = []
    dev_variants: List[RenderedPromptVariant] = []
    test_variants: List[RenderedPromptVariant] = []
    private_mappings: Dict[str, Dict[str, Any]] = {}

    for raw_case in selected_raw:
        base_rec, mapping = build_base_case_record(raw_case)
        private_mappings[base_rec.case_id] = mapping
        variants = generate_six_variants(base_rec, system_prompt=system_prompt)
        if base_rec.split == "dev":
            dev_base.append(base_rec)
            dev_variants.extend(variants)
        else:
            test_base.append(base_rec)
            test_variants.extend(variants)

    map_path = Path(mappings_file)
    map_path.parent.mkdir(parents=True, exist_ok=True)
    map_path.write_text(json.dumps(private_mappings, indent=2), encoding="utf-8")

    proc_path = Path(processed_dir)
    proc_path.mkdir(parents=True, exist_ok=True)

    with open(proc_path / "dev_base.jsonl", "w", encoding="utf-8") as f:
        for b in dev_base:
            f.write(b.model_dump_json() + "\n")

    with open(proc_path / "test_base.jsonl", "w", encoding="utf-8") as f:
        for b in test_base:
            f.write(b.model_dump_json() + "\n")

    with open(proc_path / "dev.jsonl", "w", encoding="utf-8") as f:
        for v in dev_variants:
            f.write(v.model_dump_json() + "\n")

    with open(proc_path / "test.jsonl", "w", encoding="utf-8") as f:
        for v in test_variants:
            f.write(v.model_dump_json() + "\n")

    return {
        "dev_base_count": len(dev_base),
        "test_base_count": len(test_base),
        "dev_variants_count": len(dev_variants),
        "test_variants_count": len(test_variants),
        "mappings_file": str(map_path),
    }


if __name__ == "__main__":
    summary = build_full_benchmark()
    print(json.dumps(summary, indent=2))
