"""Train TrustGate-3B-LoRA locally on Apple Silicon using Apple MLX (mlx-lm) and log loss curves."""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List


ROOT = Path(__file__).resolve().parent.parent
MLX_PYTHON = ROOT / ".venv-mlx" / "bin" / "python"
DEFAULT_BASE_MODEL = "mlx-community/Llama-3.2-3B-Instruct-4bit"
FALLBACK_BASE_MODEL = "mlx-community/Qwen2.5-3B-Instruct-4bit"
DEFAULT_ADAPTER_DIR = ROOT / "models" / "trustgate-lora-3b"
DEFAULT_DATA_DIR = ROOT / "data" / "processed" / "mlx_lora"
DEFAULT_LOG_PATH = ROOT / "results" / "lora_training_log.json"


def _run_lora(model_id: str, iters: int = 180, batch_size: int = 2, num_layers: int = 16, lr: float = 1e-4) -> subprocess.CompletedProcess:
    DEFAULT_ADAPTER_DIR.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(MLX_PYTHON),
        "-m",
        "mlx_lm",
        "lora",
        "--model",
        model_id,
        "--train",
        "--data",
        str(DEFAULT_DATA_DIR),
        "--adapter-path",
        str(DEFAULT_ADAPTER_DIR),
        "--iters",
        str(iters),
        "--batch-size",
        str(batch_size),
        "--num-layers",
        str(num_layers),
        "--learning-rate",
        str(lr),
        "--steps-per-report",
        "10",
        "--steps-per-eval",
        "20",
        "--val-batches",
        "10",
        "--max-seq-length",
        "1024",
        "--seed",
        "42",
    ]
    print(f"[TrustGate MLX QLoRA] Launching: {' '.join(cmd)}", flush=True)
    return subprocess.run(cmd, capture_output=True, text=True)


def parse_mlx_training_output(stdout: str, stderr: str) -> Dict[str, Any]:
    """Parse mlx_lm lora console output for train/val loss curves and memory stats."""
    combined = stdout + "\n" + stderr
    train_points: List[Dict[str, Any]] = []
    val_points: List[Dict[str, Any]] = []
    peak_mem_gb = 0.0

    # Example mlx_lm lines:
    # Iter 10: Train loss 1.421, Learning Rate 1.000e-04, It/sec 1.85, Tokens/sec 1120.4, Trained Tokens 6120, Peak mem 3.42 GB
    # Iter 20: Val loss 0.892, Val took 2.134s
    train_re = re.compile(
        r"Iter\s+(\d+):\s+Train loss\s+([0-9.]+).*?(?:Peak mem\s+([0-9.]+)\s*GB)?",
        re.IGNORECASE,
    )
    val_re = re.compile(r"Iter\s+(\d+):\s+Val loss\s+([0-9.]+)", re.IGNORECASE)

    for line in combined.splitlines():
        m_tr = train_re.search(line)
        if m_tr:
            step = int(m_tr.group(1))
            loss = float(m_tr.group(2))
            if m_tr.group(3):
                peak_mem_gb = max(peak_mem_gb, float(m_tr.group(3)))
            train_points.append({"step": step, "train_loss": loss})
            continue
        m_val = val_re.search(line)
        if m_val:
            step = int(m_val.group(1))
            loss = float(m_val.group(2))
            val_points.append({"step": step, "val_loss": loss})

    return {
        "train_points": train_points,
        "val_points": val_points,
        "peak_mem_gb": round(peak_mem_gb, 2),
        "raw_tail": "\n".join(combined.splitlines()[-25:]),
    }


def train_trustgate_lora(iters: int = 180) -> Dict[str, Any]:
    """Run local Apple Silicon QLoRA training and save structured training logs."""
    t0 = time.perf_counter()
    used_model = DEFAULT_BASE_MODEL
    proc = _run_lora(used_model, iters=iters)
    if proc.returncode != 0:
        print(f"[TrustGate MLX] Primary model {used_model} failed (rc={proc.returncode}), trying fallback {FALLBACK_BASE_MODEL}...")
        print(proc.stderr[-800:])
        used_model = FALLBACK_BASE_MODEL
        proc = _run_lora(used_model, iters=iters)

    elapsed = round(time.perf_counter() - t0, 2)
    parsed = parse_mlx_training_output(proc.stdout, proc.stderr)
    log = {
        "status": "SUCCESS" if proc.returncode == 0 else "FAILED",
        "returncode": proc.returncode,
        "base_model": used_model,
        "adapter_path": str(DEFAULT_ADAPTER_DIR),
        "hardware": "Apple M2 Pro (16GB Unified Memory, MLX Metal GPU)",
        "iters": iters,
        "batch_size": 2,
        "lora_layers": 16,
        "learning_rate": 1e-4,
        "train_time_sec": elapsed,
        **parsed,
    }
    DEFAULT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_LOG_PATH.write_text(json.dumps(log, indent=2), encoding="utf-8")
    print(f"[TrustGate MLX] Done in {elapsed}s | status={log['status']} | train_pts={len(parsed['train_points'])} | val_pts={len(parsed['val_points'])} | peak_mem={parsed['peak_mem_gb']}GB")
    if proc.returncode != 0:
        raise RuntimeError(f"MLX LoRA training failed:\n{proc.stderr[-1000:]}")
    return log


if __name__ == "__main__":
    train_trustgate_lora()
