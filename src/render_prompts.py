"""CLI and helper utilities for rendering prompt variants."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List

from src.make_variants import DEFAULT_SYSTEM_PROMPT, generate_six_variants
from src.schemas import BaseCaseRecord, RenderedPromptVariant


def render_from_base_jsonl(
    base_jsonl_path: str | Path,
    system_prompt: str = DEFAULT_SYSTEM_PROMPT,
) -> List[RenderedPromptVariant]:
    """Load BaseCaseRecords from a JSONL file and render all 6 prompt variants for each."""
    variants: List[RenderedPromptVariant] = []
    with open(base_jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                base = BaseCaseRecord.model_validate_json(line)
                variants.extend(generate_six_variants(base, system_prompt=system_prompt))
    return variants


def main() -> None:
    parser = argparse.ArgumentParser(description="Render prompt variants from base cases.")
    parser.add_argument("--base", type=Path, default=Path("data/processed/test_base.jsonl"))
    parser.add_argument("--out", type=Path, default=Path("data/processed/test.jsonl"))
    args = parser.parse_args()

    rendered = render_from_base_jsonl(args.base)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        for v in rendered:
            f.write(v.model_dump_json() + "\n")
    print(f"Rendered {len(rendered)} variants to {args.out}")


if __name__ == "__main__":
    main()
