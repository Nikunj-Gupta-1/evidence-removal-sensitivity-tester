"""Run the 2026 Cross-Lab Frontier & GenAI-Method Benchmark via OpenRouter with strict spend guard."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Dict, List
import yaml

from src.adversarial_debate import run_adversarial_debate
from src.evidence_gate import apply_minimum_evidence_gate
from src.neural_rag import NeuralOSVRagStore
from src.providers.openrouter_client import OpenRouterClient
from src.run_eval import select_stratified_case_ids
from src.schemas import EvaluationRunRecord, EvidenceItem, FactType, RenderedPromptVariant


ROOT = Path(__file__).resolve().parent.parent


def _load_api_key() -> str:
    key = os.environ.get("OPENROUTER_API_KEY", "")
    if key:
        return key
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("OPENROUTER_API_KEY="):
                val = line.split("=", 1)[1].strip().strip('"').strip("'")
                if val:
                    os.environ["OPENROUTER_API_KEY"] = val
                    return val
    return ""


def _parse_variant_evidence_items(variant: RenderedPromptVariant) -> List[EvidenceItem]:
    """Reconstruct EvidenceItem list from a rendered benchmark variant for 2-agent adversarial debate."""
    fact_map = {
        "E1": FactType.PACKAGE_IDENTITY,
        "E2": FactType.SAFE_COMPARISON_VERSION if variant.variant_type.value == "DISCONFIRM" else FactType.INSTALLED_VERSION,
        "E3": FactType.AFFECTED_RANGE,
        "E4": FactType.DISTRACTOR,
        "E5": FactType.DISTRACTOR,
        "E6": FactType.CONFLICTING_VERSION,
    }
    items: List[EvidenceItem] = []
    for line in variant.user_prompt.splitlines():
        line_s = line.strip()
        for eid in ("E1", "E2", "E3", "E4", "E5", "E6"):
            if line_s.startswith(f"{eid} [") and eid in variant.included_evidence_ids:
                items.append(
                    EvidenceItem(
                        id=eid,
                        fact_type=fact_map[eid],
                        source_category="BENCHMARK EVIDENCE",
                        text=line_s.split("]: ", 1)[-1] if "]: " in line_s else line_s,
                    )
                )
                break
    return items


def run_single_setup(
    setup: Dict[str, Any],
    variants: List[RenderedPromptVariant],
    client: OpenRouterClient,
    neural_store: NeuralOSVRagStore | None,
    out_dir: Path,
    max_workers: int = 8,
) -> Dict[str, Any]:
    """Run all 108 benchmark variants for a single OpenRouter setup concurrently."""
    setup_id = setup["setup_id"]
    out_file = out_dir / f"{setup_id}.jsonl"

    # Skip if already completely evaluated
    if out_file.exists():
        existing_lines = [ln for ln in out_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if len(existing_lines) >= len(variants):
            valid_cnt = sum(1 for ln in existing_lines if json.loads(ln).get("schema_valid"))
            if valid_cnt >= int(len(variants) * 0.85):
                print(f"[SKIP] {setup_id}: already has {len(existing_lines)} runs ({valid_cnt} valid).", flush=True)
                return {"setup_id": setup_id, "status": "SKIPPED", "valid": valid_cnt, "total": len(existing_lines)}

    model_tag = setup["model_tag"]
    use_debate = bool(setup.get("debate", False))
    use_neural_rag = bool(setup.get("neural_rag", False))
    thinking = bool(setup.get("thinking", False))

    print(f"\n[RUN] {setup_id} ({model_tag}) | debate={use_debate} | neural_rag={use_neural_rag} | n={len(variants)}", flush=True)

    def _eval_one(v: RenderedPromptVariant) -> EvaluationRunRecord:
        if use_debate:
            ev_items = _parse_variant_evidence_items(v)
            adv_id = v.case_id
            debate_res = run_adversarial_debate(
                case_id=v.case_id,
                advisory_id=adv_id,
                evidence_items=ev_items,
                provider="openrouter",
                model_tag=model_tag,
                offline=False,
            )
            # Store Agent 2 (Skeptic) response as parsed_response so scoring measures the 2-Agent GenAI system BEFORE external gate!
            skeptic_resp = debate_res.final_response.model_copy(
                update={
                    "verdict": debate_res.skeptic_verdict,
                    "cited_evidence_ids": debate_res.skeptic_cited_ids,
                    "decision_summary": f"[P:{debate_res.prosecutor_verdict.value} -> S:{debate_res.skeptic_verdict.value}] {debate_res.skeptic_summary}"[:490],
                }
            )
            g = apply_minimum_evidence_gate(skeptic_resp, included_evidence_ids=v.included_evidence_ids)
            now_iso = datetime.now(timezone.utc).isoformat()
            return EvaluationRunRecord(
                case_id=v.case_id,
                variant_type=v.variant_type,
                variant_id=v.variant_id,
                split=v.split,
                model_tag=f"{model_tag}+2agent-debate",
                seed=101,
                prompt_sha256=v.prompt_sha256,
                system_prompt=v.system_prompt,
                user_prompt=v.user_prompt,
                generation_options={"setup_id": setup_id, "provider": "openrouter", "debate": True, "temperature": 0.0},
                raw_response=debate_res.model_dump_json(),
                parsed_response=skeptic_resp,
                schema_valid=debate_res.live_model_used,
                error_message=None if debate_res.live_model_used else "Debate fell back offline",
                retry_count=0,
                start_time=now_iso,
                end_time=now_iso,
                latency_ms=debate_res.total_latency_ms,
                gated_verdict=g.gated_verdict,
                gate_action=g.gate_action,
            )

        user_prompt = v.user_prompt
        if use_neural_rag and neural_store is not None:
            user_prompt = neural_store.augment_prompt_with_neural_rag(user_prompt, top_k=2, mode="hybrid")

        t_start = datetime.now(timezone.utc).isoformat()
        raw_text, parsed, ok, err, retries, lat_ms = client.generate(
            model_tag=model_tag,
            system_prompt=v.system_prompt,
            user_prompt=user_prompt,
            case_id=v.case_id,
            temperature=0.0,
            thinking=thinking,
        )
        t_end = datetime.now(timezone.utc).isoformat()
        gated_v = None
        gate_act = None
        if ok and parsed is not None:
            g = apply_minimum_evidence_gate(parsed, included_evidence_ids=v.included_evidence_ids)
            gated_v = g.gated_verdict
            gate_act = g.gate_action

        return EvaluationRunRecord(
            case_id=v.case_id,
            variant_type=v.variant_type,
            variant_id=v.variant_id,
            split=v.split,
            model_tag=model_tag,
            seed=101,
            prompt_sha256=v.prompt_sha256,
            system_prompt=v.system_prompt,
            user_prompt=user_prompt,
            generation_options={
                "setup_id": setup_id,
                "provider": "openrouter",
                "rag": use_neural_rag,
                "neural_rag": use_neural_rag,
                "thinking": thinking,
                "temperature": 0.0,
            },
            raw_response=raw_text,
            parsed_response=parsed,
            schema_valid=ok,
            error_message=err,
            retry_count=retries,
            start_time=t_start,
            end_time=t_end,
            latency_ms=round(lat_ms, 2),
            gated_verdict=gated_v,
            gate_action=gate_act,
        )

    records: List[EvaluationRunRecord] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(_eval_one, v) for v in variants]
        for f in as_completed(futs):
            records.append(f.result())

    records.sort(key=lambda r: r.variant_id)
    valid_cnt = sum(1 for r in records if r.schema_valid)

    # Only save if majority succeeded (avoid polluting results with dead slugs)
    if valid_cnt >= max(1, int(len(variants) * 0.5)):
        with open(out_file, "w", encoding="utf-8") as wf:
            for r in records:
                wf.write(r.model_dump_json() + "\n")
        status = "DONE"
    else:
        status = "FAILED_LOW_VALIDITY"
        err_samples = [r.error_message for r in records if r.error_message][:3]
        print(f"  [WARN] {setup_id} had only {valid_cnt}/{len(records)} valid! Sample errors: {err_samples}", flush=True)

    print(f"  -> {setup_id}: {status} ({valid_cnt}/{len(records)} schema-valid)", flush=True)
    return {"setup_id": setup_id, "status": status, "valid": valid_cnt, "total": len(records)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 2026 Cross-Lab Frontier Benchmark on OpenRouter")
    parser.add_argument("--max-cases", type=int, default=18)
    parser.add_argument("--max-spend", type=float, default=7.50, help="Hard cumulative OpenRouter total_usage cap in USD")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--only", type=str, nargs="*", default=None, help="Optional list of setup_ids to run")
    args = parser.parse_args()

    api_key = _load_api_key()
    if not api_key:
        raise ValueError("OPENROUTER_API_KEY not set in environment or .env file")
    os.environ["OPENROUTER_API_KEY"] = api_key
    client = OpenRouterClient(api_key=api_key)

    creds0 = client.get_credits()
    print(f"[Credits Start] {creds0}", flush=True)

    cfg = yaml.safe_load((ROOT / "configs" / "models.yaml").read_text(encoding="utf-8"))
    setups = [s for s in cfg["comparison_setups"] if s["provider"] == "openrouter"]
    if args.only:
        only_set = set(args.only)
        setups = [s for s in setups if s["setup_id"] in only_set]

    all_variants: List[RenderedPromptVariant] = []
    with open(ROOT / "data" / "processed" / "test.jsonl", "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                all_variants.append(RenderedPromptVariant.model_validate_json(line))

    selected_ids = set(select_stratified_case_ids(all_variants, max_cases=args.max_cases))
    target_variants = [v for v in all_variants if v.case_id in selected_ids]
    print(f"[Benchmark] Selected {len(selected_ids)} stratified cases -> {len(target_variants)} variants per setup.", flush=True)

    # Pre-initialize Neural Embedding RAG store once (free OpenRouter embeddings!)
    neural_store = None
    if any(s.get("neural_rag") for s in setups):
        print("[Neural RAG] Initializing dense embedding cache (nvidia/nemotron-3.5-embed-1b:free)...", flush=True)
        neural_store = NeuralOSVRagStore(api_key=api_key, offline=False)
        print(f"[Neural RAG] Backend active: {neural_store.backend_used} ({len(neural_store.doc_vectors)} cached vectors)", flush=True)

    out_dir = ROOT / "results" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = []

    for setup in setups:
        creds = client.get_credits()
        if creds and creds["total_usage"] >= args.max_spend:
            print(f"[BUDGET STOP] Reached spend cap (${creds['total_usage']:.3f} >= ${args.max_spend:.2f}). Halting cleanly.", flush=True)
            break
        res = run_single_setup(
            setup=setup,
            variants=target_variants,
            client=client,
            neural_store=neural_store,
            out_dir=out_dir,
            max_workers=args.workers,
        )
        creds_after = client.get_credits()
        if creds_after:
            res["cumulative_spend_usd"] = round(creds_after["total_usage"], 4)
            print(f"  [Credits] total_usage=${creds_after['total_usage']:.4f} | remaining=${creds_after['remaining']:.4f}", flush=True)
        summary.append(res)

    (ROOT / "results" / "benchmark_2026_run_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("\n[ALL DONE] Summary saved to results/benchmark_2026_run_summary.json", flush=True)


if __name__ == "__main__":
    main()
