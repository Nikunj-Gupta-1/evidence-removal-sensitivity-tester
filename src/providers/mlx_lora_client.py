"""Client wrapper to invoke our locally QLoRA fine-tuned TrustGate-3B-LoRA model via .venv-mlx."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Optional, Tuple

from src.providers.ollama_client import normalize_and_parse_response
from src.schemas import ModelResponse


ROOT = Path(__file__).resolve().parent.parent.parent
MLX_PYTHON = ROOT / ".venv-mlx" / "bin" / "python"
DEFAULT_ADAPTER_DIR = ROOT / "models" / "trustgate-lora-3b"
TRAINING_LOG = ROOT / "results" / "lora_training_log.json"


def _resolve_base_model() -> str:
    if TRAINING_LOG.exists():
        try:
            data = json.loads(TRAINING_LOG.read_text(encoding="utf-8"))
            if data.get("base_model"):
                return str(data["base_model"])
        except Exception:
            pass
    return "mlx-community/Llama-3.2-3B-Instruct-4bit"


class MLXLoraClient:
    """Runs live inference against the locally fine-tuned TrustGate-3B-LoRA adapter on Apple Silicon."""

    def __init__(
        self,
        adapter_dir: Path = DEFAULT_ADAPTER_DIR,
        base_model: Optional[str] = None,
        timeout_seconds: int = 120,
    ) -> None:
        self.adapter_dir = adapter_dir
        self.base_model = base_model or _resolve_base_model()
        self.timeout_seconds = timeout_seconds

    def is_available(self) -> bool:
        return MLX_PYTHON.exists() and (self.adapter_dir / "adapters.safetensors").exists()

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        case_id: str = "CASE-0001",
        max_tokens: int = 220,
    ) -> Tuple[str, Optional[ModelResponse], bool, Optional[str], int, float]:
        """Run single-prompt generation via .venv-mlx with loaded LoRA adapter."""
        t0 = time.perf_counter()
        if not self.is_available():
            return "", None, False, "TrustGate-3B-LoRA adapter not found", 0, 0.0

        runner = (
            "import json, sys\n"
            "from mlx_lm import load, generate\n"
            "payload = json.loads(sys.stdin.read())\n"
            "model, tok = load(payload['model'], adapter_path=payload['adapter'])\n"
            "prompt = tok.apply_chat_template(\n"
            "    [{'role': 'system', 'content': payload['system']}, {'role': 'user', 'content': payload['user']}],\n"
            "    tokenize=False, add_generation_prompt=True\n"
            ")\n"
            "out = generate(model, tok, prompt=prompt, max_tokens=payload['max_tokens'], verbose=False)\n"
            "print(json.dumps({'output': out}))\n"
        )
        req_json = json.dumps(
            {
                "model": self.base_model,
                "adapter": str(self.adapter_dir),
                "system": system_prompt,
                "user": user_prompt,
                "max_tokens": max_tokens,
            }
        )
        try:
            proc = subprocess.run(
                [str(MLX_PYTHON), "-c", runner],
                input=req_json,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
            )
            lat = (time.perf_counter() - t0) * 1000.0
            if proc.returncode != 0:
                return "", None, False, proc.stderr[-400:], 0, lat
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
            raw_out = json.loads(lines[-1])["output"]
            parsed = normalize_and_parse_response(raw_out, default_case_id=case_id)
            return raw_out, parsed, True, None, 0, lat
        except Exception as exc:
            lat = (time.perf_counter() - t0) * 1000.0
            return "", None, False, str(exc), 0, lat
