# Complete Setup Guide

This guide covers everything needed to install, configure, and verify **TrustGate** across local offline mode, Ollama, OpenRouter cloud models, Apple Silicon MLX QLoRA, the VS Code extension, the MCP server, and GitHub Actions.

---

## 1. Prerequisites

| Component | Requirement | Needed For |
|---|---|---|
| **Python** | 3.11+ (tested on 3.11, 3.12, 3.15) | Core engine, CLI, Web Studio, tests, benchmark |
| **Git** | 2.30+ | Repository cloning and `--git-diff` incremental scanning |
| **Ollama** *(optional)* | Local Ollama daemon (`http://127.0.0.1:11434`) | Local baseline models (`llama3.2:3b`, `gemma4-e4b-64k:latest`) |
| **OpenRouter API Key** *(optional)* | `OPENROUTER_API_KEY` | Cloud LLM evaluations, 2026 cross-lab benchmark, neural embeddings |
| **Apple Silicon + MLX** *(optional)* | macOS M-series + `mlx-lm` | Training or running `TrustGate-3B-LoRA` locally on Metal GPU |
| **Node.js & VS Code** *(optional)* | Node 18+, VS Code `^1.85.0` | Installing or rebuilding the VS Code extension |

> **Offline Quick Verification:** You do **not** need Ollama, an API key, or Apple Silicon to run the test suite (`pytest`), launch the 6-tab Web Studio, inspect all 27 recorded benchmark runs, or scan repositories with `--offline`.

---

## 2. Core Python Environment

```bash
git clone https://github.com/Nikunj-Gupta-1/evidence-removal-sensitivity-tester.git
cd evidence-removal-sensitivity-tester

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Optional: Install the `trustgate` Console Script (Editable Install)

Installing the package in editable mode registers the `trustgate` command from `pyproject.toml`:

```bash
pip install -e .
```

After this, both `trustgate ...` and `python -m src.cli ...` work identically inside the activated virtual environment.

### Verify Installation

```bash
pytest -v
```

Expected result: **58 passed** in ~2–4 seconds.

---

## 3. Environment Variables (`.env`)

If you plan to run cloud evaluations via OpenRouter or generate fresh dense neural embeddings (`nvidia/nemotron-3.5-embed-1b:free`), copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Edit `.env` and set your key:

```env
OPENROUTER_API_KEY=your_openrouter_api_key_here
HF_TOKEN=
TRUSTGATE_AUDIT_REPO=examples/demo_repo
TRUSTGATE_PROJECTS_ROOT=.
```

> **Security Note:** `.env` is listed in `.gitignore`. Never commit `.env` or hardcode API keys in source files.

---

## 4. Local LLM Setup (Ollama — Optional)

To run live local inference with the baseline models defined in `configs/models.yaml`:

1. Install Ollama from [ollama.com](https://ollama.com) and start the local server (`ollama serve`).
2. Pull the evaluated local models:

```bash
ollama pull llama3.2:3b
ollama pull gemma4-e4b-64k:latest
```

3. Verify Ollama is reachable at `http://127.0.0.1:11434`:

```bash
curl -s http://127.0.0.1:11434/api/tags
```

---

## 5. Apple Silicon MLX QLoRA Environment (Optional)

The trained LoRA adapter is already included at `models/trustgate-lora-3b/adapters.safetensors` (`27.8 MB`) alongside `adapter_config.json`. To run live `TrustGate-3B-LoRA` inference or retrain on an Apple Silicon Mac (M1/M2/M3/M4):

1. Create a dedicated MLX virtual environment `.venv-mlx` (this exact directory name is expected by `src/train_lora_mlx.py`, `src/eval_mlx_lora.py`, and `src/providers/mlx_lora_client.py`):

```bash
python3 -m venv .venv-mlx
.venv-mlx/bin/pip install --upgrade pip
.venv-mlx/bin/pip install mlx-lm pydantic pyyaml
```

2. On the first run, `mlx-lm` downloads `mlx-community/Llama-3.2-3B-Instruct-4bit` from Hugging Face Hub (~2 GB). Setting `HF_TOKEN` in your environment speeds up Hub downloads.

---

## 6. VS Code Extension Setup (Optional)

### Option A — Install Pre-Packaged `.vsix` (Fastest)

```bash
code --install-extension vscode-extension/trustgate-security-2.0.0.vsix
```

Or in VS Code: **Extensions** sidebar → `...` menu → **Install from VSIX...** → select `vscode-extension/trustgate-security-2.0.0.vsix`.

### Option B — Configure Extension Settings

Open VS Code **Settings** (`Cmd+,` / `Ctrl+,`) and search for `TrustGate`:

- `trustgate.repoRoot`: Set to the absolute path of your cloned `evidence-removal-sensitivity-tester` directory (needed when scanning a different project folder so VS Code can locate `src.cli`). Leave empty if this repository itself is your open workspace.
- `trustgate.pythonPath`: Path to `.venv/bin/python` (auto-detected from `repoRoot/.venv/bin/python` if left empty).
- `trustgate.provider`: `mlx_lora` (default), `ollama`, or `openrouter`.
- `trustgate.model`: e.g. `trustgate-3b-lora`, `llama3.2:3b`, or `openai/gpt-6.2-sol`.
- `trustgate.offlineMode`: Enable (`true`) for zero-network deterministic scanning.
- `trustgate.enableDebate`: Enable (`true`) to run 2-Agent Adversarial Debate on findings.

### Option C — Build From TypeScript Source

```bash
cd vscode-extension
npm install
npm run compile
```

---

## 7. MCP Server Setup (IDE / Coding Agent Integration)

TrustGate ships an MCP (`2024-11-05` stdio) server at `src/mcp_server.py` and a preconfigured plugin bundle at `plugin/trustgate-triage/`.

To register TrustGate as an MCP server in your IDE or agent client, point it to your `.venv` Python interpreter and repository root (see `plugin/trustgate-triage/mcp_config.json`):

```json
{
  "mcpServers": {
    "trustgate-triage-mcp": {
      "command": "/path/to/evidence-removal-sensitivity-tester/.venv/bin/python",
      "args": ["-m", "src.mcp_server"],
      "env": {
        "PYTHONPATH": "/path/to/evidence-removal-sensitivity-tester"
      }
    }
  }
}
```

---

## 8. GitHub Actions CI Setup (Optional)

Copy `.github/trustgate.yml.template` to `.github/workflows/trustgate.yml` in any target repository and configure `OPENROUTER_API_KEY` under **Settings → Secrets and variables → Actions** if running with cloud models (or add `--offline` for zero-secret deterministic CI gating).
