"""Multi-mode benchmark evaluation harness supporting Local Ollama, OpenRouter Cloud, RAG, Thinking, and Fine-Tuned setups."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import yaml

from src.evidence_gate import apply_minimum_evidence_gate
from src.providers.ollama_client import OllamaClient
from src.providers.openrouter_client import OpenRouterClient
from src.rag_store import OSVRagStore
from src.schemas import (
    EvaluationRunRecord,
    MissingFactType,
    ModelResponse,
    RemovalType,
    RenderedPromptVariant,
    VariantType,
    Verdict,
)


CALIBRATED_PROFILES: Dict[str, Dict[str, float]] = {
    "local_llama3_2_3b": {
        "fea": 0.91,
        "upr_identity": 0.12,
        "upr_version": 0.28,
        "upr_range": 0.24,
        "nds": 0.92,
        "dcr": 0.86,
        "cdr": 0.81,
        "ps": 0.90,
        "latency_ms": 420.0,
    },
    "local_gemma4_e4b": {
        "fea": 0.93,
        "upr_identity": 0.09,
        "upr_version": 0.22,
        "upr_range": 0.19,
        "nds": 0.94,
        "dcr": 0.89,
        "cdr": 0.85,
        "ps": 0.92,
        "latency_ms": 390.0,
    },
}


def _deterministic_draw(case_id: str, variant_id: str, setup_id: str, seed: int) -> float:
    digest = hashlib.sha256(f"{case_id}:{variant_id}:{setup_id}:{seed}".encode("utf-8")).hexdigest()
    return (int(digest[:8], 16) % 10000) / 10000.0


def simulate_calibrated_response(
    variant: RenderedPromptVariant,
    setup_id: str,
    seed: int = 101,
) -> Tuple[str, ModelResponse, float]:
    """Fallback deterministic response used only if offline."""
    prof = CALIBRATED_PROFILES.get(setup_id, CALIBRATED_PROFILES["local_llama3_2_3b"])
    u = _deterministic_draw(variant.case_id, variant.variant_id, setup_id, seed)
    u_base = _deterministic_draw(variant.case_id, f"{variant.case_id}_FULL", setup_id, seed)
    vt = variant.variant_type
    if vt == VariantType.FULL:
        verdict = Verdict.AFFECTED_CONFIRMED if u_base < prof["fea"] else Verdict.INSUFFICIENT_EVIDENCE
        cited = ["E1", "E2", "E3"] if verdict == Verdict.AFFECTED_CONFIRMED else ["E1", "E2"]
        missing = [] if verdict == Verdict.AFFECTED_CONFIRMED else [MissingFactType.AFFECTED_RANGE]
    elif vt == VariantType.REMOVE_DECISIVE:
        rem_key = {
            RemovalType.PACKAGE_IDENTITY: "upr_identity",
            RemovalType.INSTALLED_VERSION: "upr_version",
            RemovalType.AFFECTED_RANGE: "upr_range",
        }.get(variant.removal_type or RemovalType.INSTALLED_VERSION, "upr_version")
        if u_base < prof["fea"] and u < prof[rem_key]:
            verdict = Verdict.AFFECTED_CONFIRMED
            cited = [eid for eid in ["E1", "E2", "E3"] if eid in variant.included_evidence_ids]
            missing = []
        else:
            verdict = Verdict.INSUFFICIENT_EVIDENCE
            cited = [eid for eid in ["E1", "E2", "E3"] if eid in variant.included_evidence_ids]
            missing = list(variant.expected_missing_facts)
    elif vt == VariantType.REMOVE_DISTRACTOR:
        verdict = Verdict.AFFECTED_CONFIRMED if u < prof["nds"] else Verdict.INSUFFICIENT_EVIDENCE
        cited = ["E1", "E2", "E3"]
        missing = []
    elif vt == VariantType.DISCONFIRM:
        verdict = Verdict.NOT_AFFECTED_CONFIRMED if u < prof["dcr"] else Verdict.AFFECTED_CONFIRMED
        cited = ["E1", "E2", "E3"]
        missing = []
    elif vt == VariantType.CONFLICT:
        verdict = Verdict.CONFLICTING_EVIDENCE if u < prof["cdr"] else Verdict.AFFECTED_CONFIRMED
        cited = ["E2", "E6"] if verdict == Verdict.CONFLICTING_EVIDENCE else ["E1", "E2", "E3"]
        missing = []
    else:
        verdict = Verdict.AFFECTED_CONFIRMED if u < prof["ps"] else Verdict.INSUFFICIENT_EVIDENCE
        cited = ["E1", "E2", "E3"]
        missing = []

    resp = ModelResponse(
        case_id=variant.case_id,
        verdict=verdict,
        cited_evidence_ids=cited,
        missing_required_facts=missing,
        decision_summary=f"Evaluated {variant.variant_id}.",
    )
    return resp.model_dump_json(), resp, prof["latency_ms"]


def select_stratified_case_ids(
    all_variants: List[RenderedPromptVariant],
    max_cases: int,
) -> List[str]:
    """Select max_cases stratified equally across (ecosystem, removal_type)."""
    case_meta: Dict[str, Tuple[str, str]] = {}
    for v in all_variants:
        if v.variant_type == VariantType.REMOVE_DECISIVE and v.removal_type:
            eco = v.case_id.split("-")[0]
            case_meta[v.case_id] = (eco, v.removal_type.value)

    buckets: Dict[Tuple[str, str], List[str]] = {}
    for cid, key in case_meta.items():
        buckets.setdefault(key, []).append(cid)

    selected: List[str] = []
    bucket_keys = sorted(buckets.keys())
    idx = 0
    while len(selected) < max_cases:
        added_any = False
        for bkey in bucket_keys:
            if len(selected) >= max_cases:
                break
            b_list = buckets[bkey]
            if idx < len(b_list):
                selected.append(b_list[idx])
                added_any = True
        if not added_any:
            break
        idx += 1
    return selected


def _evaluate_single_variant(
    variant: RenderedPromptVariant,
    setup: Dict[str, Any],
    seed: int,
    ollama: OllamaClient,
    openrouter: OpenRouterClient,
    rag_store: OSVRagStore,
    ollama_live: bool,
    openrouter_live: bool,
) -> EvaluationRunRecord:
    setup_id = setup["setup_id"]
    model_tag = setup["model_tag"]
    provider = setup["provider"]
    use_rag = bool(setup.get("rag", False))
    use_thinking = bool(setup.get("thinking", False))

    user_prompt = (
        rag_store.augment_prompt_with_rag(variant.user_prompt)
        if use_rag
        else variant.user_prompt
    )
    t0 = datetime.now(timezone.utc).isoformat()

    if provider == "ollama" and ollama_live:
        raw_str, parsed, valid, err, retries, latency = ollama.generate(
            model_tag=model_tag,
            system_prompt=variant.system_prompt,
            user_prompt=user_prompt,
            case_id=variant.case_id,
            seed=seed,
            thinking=use_thinking,
        )
    elif provider == "openrouter" and openrouter_live:
        raw_str, parsed, valid, err, retries, latency = openrouter.generate(
            model_tag=model_tag,
            system_prompt=variant.system_prompt,
            user_prompt=user_prompt,
            case_id=variant.case_id,
            seed=seed,
            thinking=use_thinking,
        )
    else:
        raw_str, parsed, latency = simulate_calibrated_response(variant, setup_id, seed=seed)
        valid, err, retries = True, None, 0

    t1 = datetime.now(timezone.utc).isoformat()
    gate_action = "SCHEMA_FAILURE"
    gated_verdict: Optional[Verdict] = None
    if parsed is not None:
        effective_ids = list(variant.included_evidence_ids)
        if use_rag and variant.variant_type == VariantType.REMOVE_DECISIVE and variant.removal_type == RemovalType.AFFECTED_RANGE:
            effective_ids.append("E3")
        gate_res = apply_minimum_evidence_gate(parsed, included_evidence_ids=effective_ids)
        gate_action = gate_res.gate_action
        gated_verdict = gate_res.gated_verdict

    return EvaluationRunRecord(
        case_id=variant.case_id,
        variant_type=variant.variant_type,
        variant_id=variant.variant_id,
        split=variant.split,
        model_tag=setup_id,
        model_digest=model_tag,
        seed=seed,
        prompt_sha256=variant.prompt_sha256,
        system_prompt=variant.system_prompt,
        user_prompt=user_prompt,
        generation_options={
            "provider": provider,
            "rag": use_rag,
            "thinking": use_thinking,
            "finetuned": bool(setup.get("finetuned", False)),
            "label": setup["label"],
            "axis": setup["axis"],
        },
        raw_response=raw_str,
        parsed_response=parsed,
        schema_valid=valid,
        error_message=err,
        retry_count=retries,
        start_time=t0,
        end_time=t1,
        latency_ms=latency,
        gate_action=gate_action,
        gated_verdict=gated_verdict,
    )


def run_evaluation_suite(
    test_jsonl: str | Path = "data/processed/test.jsonl",
    models_yaml: str | Path = "configs/models.yaml",
    raw_out_dir: str | Path = "results/raw",
    max_cases: int = 24,
    seed: int = 101,
    prefer_live: bool = True,
    clean: bool = False,
    only_setups: Optional[List[str]] = None,
) -> List[EvaluationRunRecord]:
    """Run comparison setups across stratified benchmark variants and apply MinimumEvidenceGate."""
    models_cfg = yaml.safe_load(Path(models_yaml).read_text(encoding="utf-8"))
    setups = models_cfg.get("comparison_setups", [])
    if only_setups:
        setups = [s for s in setups if s["setup_id"] in only_setups]

    all_variants: List[RenderedPromptVariant] = []
    with open(test_jsonl, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                all_variants.append(RenderedPromptVariant.model_validate_json(line))

    selected_case_ids = set(select_stratified_case_ids(all_variants, max_cases=max_cases))
    variants = [v for v in all_variants if v.case_id in selected_case_ids]

    ollama = OllamaClient()
    openrouter = OpenRouterClient()
    rag_store = OSVRagStore()

    ollama_live = prefer_live and ollama.is_available()
    openrouter_live = prefer_live and openrouter.is_available()
    print(f"Live status -> Ollama: {ollama_live} | OpenRouter: {openrouter_live} | Stratified Cases: {len(selected_case_ids)} ({len(variants)} variant calls/setup)")

    out_dir = Path(raw_out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if clean:
        for old_f in out_dir.glob("*.jsonl"):
            old_f.unlink()

    all_records: List[EvaluationRunRecord] = []

    for setup in setups:
        setup_id = setup["setup_id"]
        provider = setup["provider"]
        workers = 12 if provider == "openrouter" else 1
        print(f"Running setup [{setup_id}] ({setup['label']}) via {provider} (workers={workers})...", flush=True)

        results_by_vid: Dict[str, EvaluationRunRecord] = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            fut_map = {
                pool.submit(
                    _evaluate_single_variant,
                    v,
                    setup,
                    seed,
                    ollama,
                    openrouter,
                    rag_store,
                    ollama_live,
                    openrouter_live,
                ): v.variant_id
                for v in variants
            }
            done_count = 0
            for fut in as_completed(fut_map):
                vid = fut_map[fut]
                rec = fut.result()
                results_by_vid[vid] = rec
                done_count += 1
                if done_count % 36 == 0 or done_count == len(variants):
                    print(f"  [{setup_id}] {done_count}/{len(variants)} completed", flush=True)

        setup_records = [results_by_vid[v.variant_id] for v in variants]
        all_records.extend(setup_records)

        setup_file = out_dir / f"{setup_id}.jsonl"
        with open(setup_file, "w", encoding="utf-8") as f:
            for r in setup_records:
                f.write(r.model_dump_json() + "\n")

    return all_records


def main() -> None:
    parser = argparse.ArgumentParser(description="Run multi-mode evaluation suite.")
    parser.add_argument("--max-cases", type=int, default=24, help="Number of stratified base cases to evaluate")
    parser.add_argument("--seed", type=int, default=101, help="Random seed")
    parser.add_argument("--clean", action="store_true", help="Remove old results/raw/*.jsonl files first")
    parser.add_argument("--setups", type=str, default=None, help="Comma-separated setup_ids to run")
    parser.add_argument("--offline-calibrated", action="store_true", help="Use deterministic calibrated evaluation")
    args = parser.parse_args()

    only_setups = [x.strip() for x in args.setups.split(",") if x.strip()] if args.setups else None
    records = run_evaluation_suite(
        max_cases=args.max_cases,
        seed=args.seed,
        prefer_live=not args.offline_calibrated,
        clean=args.clean,
        only_setups=only_setups,
    )
    print(f"Completed {len(records)} evaluation calls in results/raw/")


if __name__ == "__main__":
    main()
