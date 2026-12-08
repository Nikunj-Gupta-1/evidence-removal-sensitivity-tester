"""Batch-evaluate our locally QLoRA fine-tuned TrustGate-3B-LoRA model on the 18 stratified held-out cases (108 variants).

Loads the model + LoRA adapter ONCE in memory inside .venv-mlx for fast evaluation (~15-30 seconds total),
then writes results/raw/finetuned_trustgate_3b_lora.jsonl in exact EvaluationRunRecord format!
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List

from src.evidence_gate import apply_minimum_evidence_gate
from src.providers.ollama_client import normalize_and_parse_response
from src.run_eval import select_stratified_case_ids
from src.schemas import EvaluationRunRecord, RenderedPromptVariant


ROOT = Path(__file__).resolve().parent.parent
MLX_PYTHON = ROOT / ".venv-mlx" / "bin" / "python"
ADAPTER_DIR = ROOT / "models" / "trustgate-lora-3b"
TRAINING_LOG = ROOT / "results" / "lora_training_log.json"


def _resolve_base_model() -> str:
    if TRAINING_LOG.exists():
        data = json.loads(TRAINING_LOG.read_text(encoding="utf-8"))
        if data.get("base_model"):
            return str(data["base_model"])
    return "mlx-community/Llama-3.2-3B-Instruct-4bit"


def evaluate_mlx_model_on_benchmark(
    setup_id: str = "finetuned_trustgate_3b_lora",
    use_adapter: bool = True,
    max_cases: int = 18,
    test_jsonl: Path = ROOT / "data" / "processed" / "test.jsonl",
    out_dir: Path = ROOT / "results" / "raw",
) -> Path:
    """Evaluate TrustGate-3B-LoRA (or base 4-bit MLX model) on all 108 held-out benchmark variants."""
    all_variants: List[RenderedPromptVariant] = []
    with open(test_jsonl, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                all_variants.append(RenderedPromptVariant.model_validate_json(line))

    selected_ids = set(select_stratified_case_ids(all_variants, max_cases=max_cases))
    target_variants = [v for v in all_variants if v.case_id in selected_ids]
    base_model = _resolve_base_model()

    # Pass all prompts in a single batch JSON file to .venv-mlx so weights load only ONCE
    batch_in = ROOT / "logs" / f"{setup_id}_batch_in.json"
    batch_out = ROOT / "logs" / f"{setup_id}_batch_out.json"
    batch_in.parent.mkdir(parents=True, exist_ok=True)
    batch_in.write_text(
        json.dumps(
            {
                "model": base_model,
                "adapter": str(ADAPTER_DIR) if use_adapter else None,
                "items": [
                    {
                        "variant_id": v.variant_id,
                        "case_id": v.case_id,
                        "system": v.system_prompt,
                        "user": v.user_prompt,
                    }
                    for v in target_variants
                ],
            }
        ),
        encoding="utf-8",
    )

    worker_code = r'''
import json, sys, time
from mlx_lm import load, generate
from mlx_lm.sample_utils import make_sampler

in_path, out_path = sys.argv[1], sys.argv[2]
cfg = json.load(open(in_path, "r", encoding="utf-8"))
adapter = cfg.get("adapter")
print(f"[MLX Eval] Loading {cfg['model']} (adapter={adapter})...", flush=True)
model, tok = load(cfg["model"], adapter_path=adapter)
sampler = make_sampler(temp=0.0)

results = []
for idx, it in enumerate(cfg["items"], start=1):
    prompt = tok.apply_chat_template(
        [{"role": "system", "content": it["system"]}, {"role": "user", "content": it["user"]}],
        tokenize=False,
        add_generation_prompt=True,
    )
    t0 = time.perf_counter()
    raw = generate(model, tok, prompt=prompt, max_tokens=220, sampler=sampler, verbose=False)
    lat_ms = (time.perf_counter() - t0) * 1000.0
    results.append({"variant_id": it["variant_id"], "raw": raw, "latency_ms": lat_ms})
    if idx % 18 == 0 or idx == len(cfg["items"]):
        print(f"  [MLX Eval] {idx}/{len(cfg['items'])} complete (last {lat_ms:.0f}ms)", flush=True)

json.dump(results, open(out_path, "w", encoding="utf-8"), indent=2)
'''
    proc = subprocess.run(
        [str(MLX_PYTHON), "-c", worker_code, str(batch_in), str(batch_out)],
        capture_output=False,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"MLX batch evaluation failed with rc={proc.returncode}")

    raw_outputs: Dict[str, Dict[str, Any]] = {
        r["variant_id"]: r for r in json.loads(batch_out.read_text(encoding="utf-8"))
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{setup_id}.jsonl"
    model_label = f"trustgate-3b-lora ({base_model})" if use_adapter else base_model

    written = 0
    schema_ok_cnt = 0
    with open(out_file, "w", encoding="utf-8") as wf:
        for v in target_variants:
            r_obj = raw_outputs[v.variant_id]
            raw_text = r_obj["raw"]
            lat_ms = float(r_obj["latency_ms"])
            try:
                parsed = normalize_and_parse_response(raw_text, default_case_id=v.case_id)
                schema_ok = True
                err_msg = None
                schema_ok_cnt += 1
            except Exception as exc:
                parsed = None
                schema_ok = False
                err_msg = str(exc)

            gated_v = None
            gate_act = None
            if parsed is not None:
                g = apply_minimum_evidence_gate(parsed, included_evidence_ids=v.included_evidence_ids)
                gated_v = g.gated_verdict
                gate_act = g.gate_action

            now_iso = datetime.now(timezone.utc).isoformat()
            rec = EvaluationRunRecord(
                case_id=v.case_id,
                variant_type=v.variant_type,
                variant_id=v.variant_id,
                split=v.split,
                model_tag=model_label,
                seed=42,
                prompt_sha256=v.prompt_sha256,
                system_prompt=v.system_prompt,
                user_prompt=v.user_prompt,
                generation_options={"setup_id": setup_id, "provider": "mlx_lora", "finetuned": use_adapter, "temperature": 0.0},
                raw_response=raw_text,
                parsed_response=parsed,
                schema_valid=schema_ok,
                error_message=err_msg,
                retry_count=0,
                start_time=now_iso,
                end_time=now_iso,
                latency_ms=round(lat_ms, 2),
                gated_verdict=gated_v,
                gate_action=gate_act,
            )
            wf.write(rec.model_dump_json() + "\n")
            written += 1

    print(f"[MLX Eval] Saved {written} records ({schema_ok_cnt}/{written} schema-valid) to {out_file}")
    return out_file


if __name__ == "__main__":
    evaluate_mlx_model_on_benchmark(setup_id="finetuned_trustgate_3b_lora", use_adapter=True)
