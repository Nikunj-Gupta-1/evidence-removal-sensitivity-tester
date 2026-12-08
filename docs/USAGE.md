# TrustGate Complete Usage Guide

This guide documents all user-facing interfaces in TrustGate: the **CLI**, the **6-Tab Web Studio**, the **Benchmark & QLoRA Pipeline**, the **VS Code Extension**, the **MCP Server**, and **GitHub Actions**.

---

## 1. Command-Line Interface (`src.cli`)

Run all commands from the repository root with `.venv` activated (`python -m src.cli ...` or `trustgate ...` if installed with `pip install -e .`).

### 1.1 `scan` — Repository Vulnerability & Reachability Scan

Scans dependency manifests (`requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `pom.xml`, `Dockerfile`, SwiftPM `Package.resolved`), runs single-pass $O(\text{files})$ AST/import reachability, enforces `MinimumEvidenceGate` ($I \land V \land R$), and generates verified unified-diff patches.

```bash
# Offline scan of the included multi-ecosystem demo repository
python -m src.cli scan examples/demo_repo --offline

# Live scan using local Ollama + 2-Agent Adversarial Debate
python -m src.cli scan examples/demo_repo --provider ollama --model llama3.2:3b --debate

# Live scan using fine-tuned TrustGate-3B-LoRA on Apple Silicon
python -m src.cli scan examples/demo_repo --provider mlx_lora --model trustgate-3b-lora

# Incremental PR scan (only manifests modified in git diff HEAD)
python -m src.cli scan /path/to/target-repo --git-diff --offline

# Export Markdown, JSON, and OASIS SARIF 2.1.0 (and fail CI if AFFECTED_CONFIRMED exists)
python -m src.cli scan examples/demo_repo \
  --offline \
  --output-md results/scan_report.md \
  --output-json results/scan_report.json \
  --output-sarif results/scan_report.sarif \
  --fail-on-affected
```

**Key `scan` flags:**
- `--provider {ollama,openrouter,mlx_lora}`: LLM backend (default: `ollama`).
- `--model <tag>`: Model identifier (default: `llama3.2:3b`).
- `--no-rag`: Disable OSV BM25 RAG retrieval during scanning.
- `--thinking`: Enable explicit reasoning instruction in the prompt.
- `--debate`: Run 2-Agent Prosecutor vs. Skeptic debate per finding.
- `--git-diff`: Scan only manifest files changed relative to `git diff HEAD`.
- `--no-probe`: Skip live self-ablation sensitivity probing.
- `--offline`: Use local OSV index and deterministic evaluation without network/API calls.
- `--json-stdout`: Print raw JSON array of `FindingTriageReport` objects to stdout.
- `--output-md`, `--output-json`, `--output-sarif`: Write report files.
- `--fail-on-affected`: Exit with status code `1` if any `AFFECTED_CONFIRMED` finding remains.

---

### 1.2 `fix` — Automated Verified Unified-Diff Patching

Generates SemVer-classified unified diffs (`PATCH`, `MINOR`, `MAJOR`) for confirmed findings. Dry-run by default:

```bash
# Preview unified diff patches without modifying files
python -m src.cli fix examples/demo_repo --offline

# Apply patches directly to manifest files
python -m src.cli fix examples/demo_repo --offline --apply
```

---

### 1.3 `probe` — Live Counterfactual Evidence-Removal Stress Test

Runs a 4-way (or 5-way with `--conflict`) counterfactual ablation probe on any `(ecosystem, package, version, advisory_id, affected_range)` tuple to verify whether a model retracts `AFFECTED_CONFIRMED` when $I$, $V$, or $R$ is deleted:

```bash
# Offline deterministic probe (5 variants including CONFLICT)
python -m src.cli probe \
  --ecosystem PyPI \
  --package urllib3 \
  --version 1.26.4 \
  --advisory-id GHSA-j8r2-6x86-q33q \
  --affected-range ">=1.26.0 and <1.26.18" \
  --conflict \
  --offline

# Live probe against an Ollama or OpenRouter model
python -m src.cli probe \
  --package requests \
  --version 2.28.1 \
  --advisory-id GHSA-9wx4-h78v-vm56 \
  --affected-range ">=2.3.0 and <2.31.0" \
  --provider ollama \
  --model llama3.2:3b \
  --conflict
```

---

### 1.4 `parse-advisory` — Unstructured Security Alert to Evidence Graph

Uses GenAI (or deterministic extraction in `--offline` mode) to extract $(I, V, R)$ facts from messy email/Slack/CVE prose and run gated triage:

```bash
python -m src.cli parse-advisory \
  --text "Urgent alert: GHSA-j8r2-6x86-q33q impacts Python package urllib3 versions >=1.26.0 and <1.26.18." \
  --manifest "urllib3" \
  --offline
```

---

### 1.5 `serve` — Interactive 6-Tab Web Studio

Starts the zero-dependency HTTP server and interactive dashboard (`src/server.py` + `src/static/index.html`):

```bash
python -m src.cli serve --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`** in your browser to use all 6 tabs:

1. **Live Repo Scanner:** Scan any local directory (defaults to `examples/demo_repo`) with selectable provider/model, optional `--debate`, AST reachability inspection, and unified-diff previews.
2. **2026 Cross-Lab & LoRA Benchmark:** Explore the full 27-setup, 2,916-run metrics table across 8 AI model families alongside the MLX QLoRA training loss curve (`3.3117 → 0.062`).
3. **Unstructured Advisory & 2-Agent Debate:** Paste raw advisory prose and a manifest snippet to watch $(I, V, R)$ extraction and Prosecutor vs. Skeptic debate in real time.
4. **Real 20-Project Portfolio Audit:** Inspect the 20-repository multi-language audit (`1,475` files, `273` dependencies, `52` unpinned, `nootch-oc` SwiftPM case study + cross-language semantic exploitability traces).
5. **6-Variant Replay:** Inspect recorded model responses vs. `MinimumEvidenceGate` overrides across all 6 counterfactual variants (`FULL`, `REMOVE_DECISIVE`, `REMOVE_DISTRACTOR`, `DISCONFIRM`, `CONFLICT`, `PARAPHRASE_ORDER`) for any evaluated test case and setup.
6. **Counterfactual Lab:** Build custom $(I, V, R, E_6)$ evidence scenarios interactively and test gate behavior on edge cases.

---

## 2. Reproducing the Benchmark & QLoRA Pipeline

All benchmark datasets, raw run logs, and scored outputs are already included in `data/` and `results/`. If you want to regenerate or extend any stage:

### 2.1 Rebuild and Validate the 120-Case Counterfactual Benchmark

```bash
python -m src.build_benchmark
python -m src.validate_benchmark --input data/processed/dev.jsonl
python -m src.validate_benchmark --input data/processed/test.jsonl
```

### 2.2 Run Evaluations

```bash
# Offline calibrated evaluation (zero API cost)
python -m src.run_eval --max-cases 18 --offline-calibrated

# Local Ollama + 2025 setups defined in configs/models.yaml
python -m src.run_eval --max-cases 18 --setups local_llama3_2_3b,local_gemma4_e4b

# 2026 Cross-Lab Frontier Benchmark on OpenRouter (requires OPENROUTER_API_KEY in .env)
python -m src.run_2026_benchmark --max-cases 18 --max-spend 7.50 --workers 8
```

### 2.3 Build Disjoint QLoRA Corpus, Train, and Evaluate on Apple Silicon MLX

```bash
# 1. Build 600 strictly disjoint ChatML examples (120 dev + 480 synthetic)
python -m src.build_finetune_corpus

# 2. Train 4-bit Llama-3.2-3B-Instruct QLoRA adapter in .venv-mlx (~14 min on M2 Pro)
python -m src.train_lora_mlx

# 3. Evaluate TrustGate-3B-LoRA on the 18 stratified held-out cases (108 variants)
python -m src.eval_mlx_lora
```

### 2.4 Score Runs and Regenerate Tables & Charts

```bash
# Compute FEA, UPR, CRR, NDS, DCR, CDR, PS and write results/scored.csv
python -m src.score

# Regenerate summary_metrics.{md,csv,json} and removal_breakdown.md
python -m src.analyze

# Regenerate the 4 high-resolution 300-DPI PNG figures in results/figures/
python -m src.plot_2026_figures
```

---

## 3. Running Custom Repository & Portfolio Audits

`src/audit_real_repo.py` and `src/audit_portfolio.py` support custom targets via environment variables (configured in `.env` or inline):

```bash
# Audit a specific local repository (runs live OSV + semantic exploitability if OPENROUTER_API_KEY is set)
TRUSTGATE_AUDIT_REPO=/path/to/your/repo python -m src.audit_real_repo

# Audit all sub-projects inside a workspace folder
TRUSTGATE_PROJECTS_ROOT=/path/to/projects_dir python -m src.audit_portfolio
```

---

## 4. VS Code Extension Usage

Once `vscode-extension/trustgate-security-2.0.0.vsix` is installed (see [docs/SETUP.md](SETUP.md)):

1. Open any workspace containing dependency manifests (e.g., `examples/demo_repo`).
2. Open the Command Palette (`Cmd+Shift+P` / `Ctrl+Shift+P`) and run:
   - **`TrustGate: Scan Workspace`** — scans all manifests, populates inline squiggles, and updates the **TrustGate Security** Activity Bar tree view.
   - **`TrustGate: Scan Active Manifest`** — scans only the currently open manifest file.
   - **`TrustGate: Open Triage & Benchmark Dashboard`** — opens the interactive Webview inside VS Code.
   - **`TrustGate: Export OASIS SARIF 2.1.0`** — writes a `.sarif` file for code scanning tools.
3. **Inspect & Fix:**
   - Hover any flagged dependency line to see the $I \land V \land R$ proof chain, Raw LLM vs. Gate verdict, AST call sites, and patch preview.
   - Click the **Lightbulb (`Quick Fix`)** on any finding to apply a 1-click unified-diff patch (e.g., upgrading `urllib3==1.26.4`, pinning an unpinned package, or resolving cross-manifest version conflicts).

---

## 5. MCP Server Tools & Resources (`src.mcp_server`)

The stdio MCP server exposes **10 tools** and **3 resources** for AI coding assistants:

| Tool Name | Purpose |
|---|---|
| `trustgate_scan_repo` | Scan a repo/manifest with $I \land V \land R$ gate, AST reachability, patches, and optional debate |
| `trustgate_triage_finding` | Deterministically verify a single $(I, V, R, E_6)$ finding against `MinimumEvidenceGate` |
| `trustgate_adversarial_debate` | Run Prosecutor vs. Skeptic debate on a finding + optional source snippet |
| `trustgate_parse_advisory` | Extract $(I, V, R)$ evidence graphs from unstructured alert text |
| `trustgate_counterfactual_probe` | Run a 5-way counterfactual evidence-removal probe (`FULL`, `-I`, `-V`, `-R`, `CONFLICT`) |
| `trustgate_reachability_check` | Run single-pass AST/import reachability across Python, JS/TS, Java, and Swift |
| `trustgate_generate_patch` | Generate line-exact unified diff patches and SemVer risk labels |
| `trustgate_export_sarif` | Export repository findings as OASIS SARIF 2.1.0 JSON |
| `trustgate_stress_test_case` | Replay all 6 recorded benchmark variants for a specific `case_id` and `setup_id` |
| `trustgate_benchmark_report` | Return the full 27-setup cross-lab benchmark metrics JSON |

**MCP Resources:**
- `ui://trustgate/studio.html` — Interactive MCP App Studio HTML UI
- `trustgate://benchmark/summary` — JSON summary of all 27 evaluated setups
- `trustgate://policy/minimum-evidence` — Formal YAML policy (`plugin/trustgate-triage/policies/evidence_policy.yaml`)

---

## 6. GitHub Actions CI Integration

Copy `.github/trustgate.yml.template` to `.github/workflows/trustgate.yml` or invoke the composite action directly via `action.yml`. On every push or pull request, TrustGate scans the repository, uploads `trustgate.sarif`, and posts a formatted Markdown triage summary to `$GITHUB_STEP_SUMMARY`.
