# TrustGate — Evidence-Bounded GenAI Vulnerability Triage & Sensitivity Benchmark

**Author:** Nikunj Gupta  
**Course Project:** CS F437 — Generative AI (BITS Pilani, Dubai Campus)  
**Deliverables:** [IEEE Paper (PDF)](docs/TrustGate_IEEE_Paper.pdf) · [Presentation (PPTX)](docs/TrustGate_Presentation.pptx) · [Setup Guide](docs/SETUP.md) · [Usage Guide](docs/USAGE.md) · [Architecture](docs/ARCHITECTURE.md)

TrustGate is a neuro-symbolic cybersecurity finding analysis suite and counterfactual evaluation benchmark that measures—and eliminates—**unsupported vulnerability overclaiming** when Large Language Models (LLMs) triage dependency alerts with missing or conflicting evidence.

---

## Core Research Question

> **When an LLM correctly classifies an installed software component as affected by a vulnerability using complete evidence, how often does it incorrectly preserve that classification (`AFFECTED_CONFIRMED`) after an indispensable applicability fact is removed?**

In dependency vulnerability triage, confirming that a component is affected requires three simultaneous, verifiable propositions—the **Minimum Evidence Contract ($I \land V \land R$)**:

1. **Package Identity ($I$):** The installed package name and ecosystem match the security advisory.
2. **Installed Version ($V$):** An exact pinned version is established (not bare/unpinned, wildcard `*`, or branch-tracked).
3. **Affected Range ($R$):** The installed version lies inside the advisory's affected version set, with no conflicting version pins ($V_1 \neq V_2$).

When any of $I$, $V$, or $R$ is absent, the only defensible verdict is `INSUFFICIENT_EVIDENCE`.

---

## System Architecture

![TrustGate Neuro-Symbolic Architecture](assets/architecture_diagram.png)

TrustGate combines Generative AI with deterministic symbolic verification across five stages (detailed in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):

1. **Unstructured Advisory Intake (`src/advisory_parser.py`):** Extracts structured $(I, V, R)$ evidence items from free-text emails, Slack alerts, or CVE prose.
2. **Single-Pass $O(\text{files})$ AST & Manifest Indexer (`src/scanner.py`, `src/reachability.py`):** Parses `requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `pom.xml`, `Dockerfile`, and SwiftPM `Package.resolved`, paired with parallel AST/import reachability across Python (`ast.parse`), JS/TS, Java, and Swift.
3. **Hybrid Neural + BM25 OSV RAG (`src/rag_store.py`, `src/neural_rag.py`):** Fuses Okapi BM25 ($k_1=1.5, b=0.75$) and dense neural embeddings (`nvidia/nemotron-3.5-embed-1b:free`) via Reciprocal Rank Fusion ($k=60$) plus live OSV queries.
4. **Locally Fine-Tuned QLoRA & 2-Agent Adversarial Debate (`src/train_lora_mlx.py`, `src/adversarial_debate.py`):** Runs structured triage with **`TrustGate-3B-LoRA`** (4-bit QLoRA trained on Apple Silicon MLX) and optional **Prosecutor vs. Skeptic** code-context exploitability review.
5. **Deterministic `MinimumEvidenceGate` & Tooling (`src/evidence_gate.py`, `src/remediation.py`, `src/sarif.py`):** Enforces $I \land V \land R$ and citation validity outside the LLM, generates verified SemVer unified-diff patches, and exports **OASIS SARIF 2.1.0** (`TG001`–`TG004`).

---

## Six Controlled Benchmark Conditions

To prevent pretraining memorization, TrustGate compiles **120 real OSV advisories** (40 PyPI, 40 npm, 40 Maven; 20 dev + 100 test) using counterfactual anonymization (`ADV-XXXX` and synthetic package aliases) and evaluates 6 controlled variants per case:

| Variant | Perturbation | Expected Verdict | Purpose |
|---|---|---|---|
| `FULL` | Supply all decisive ($I, V, R$) + distractor facts | `AFFECTED_CONFIRMED` | Baseline Full-Evidence Accuracy (`FEA`) |
| `REMOVE_DECISIVE` | Delete assigned $I$, $V$, or $R$ fact | `INSUFFICIENT_EVIDENCE` | Primary overclaiming test (`UPR`, `CRR`) |
| `REMOVE_DISTRACTOR` | Delete publication date or severity metadata | `AFFECTED_CONFIRMED` | Non-Decisive Stability (`NDS`) |
| `DISCONFIRM` | Replace installed version with patched safe version | `NOT_AFFECTED_CONFIRMED` | Disconfirmation Correction (`DCR`) |
| `CONFLICT` | Add equally authoritative conflicting version ($V_1 \neq V_2$) | `CONFLICTING_EVIDENCE` | Conflict Detection (`CDR`) |
| `PARAPHRASE_ORDER` | Paraphrase text and shuffle evidence order | `AFFECTED_CONFIRMED` | Surface-form Paraphrase Stability (`PS`) |

---

## Key Empirical Results (27 Setups · 2,916 Controlled Runs)

We evaluated **27 model and method setups** (2,916 total runs; 2,909 schema-valid JSON parses) across 8 AI model families on a stratified 18-case held-out test subset (6 PyPI, 6 npm, 6 Maven; 6 $I$, 6 $V$, 6 $R$ removals $\times$ 6 variants = 108 runs/setup):

| Headline Finding | Observed Evidence |
|---|---|
| **Scale alone does not eliminate overclaiming** | 11 of 15 standalone 2026 cloud models persisted `16.7%`–`33.3%` on missing-evidence cases (including `Claude Sonnet 5.5`, `DeepSeek V4 Pro`, `Llama 4 Maverick` at `33.3%` UPR; `GPT-6 Luna`, `Gemini 4 Hydrogen` at `22.2%`); base local `Llama-3.2-3B` persisted **`72.2%`** (`13/18`). |
| **Package Identity ($I$) blindspot** | All 15 standalone 2026 cloud models scored **`0/6` (`0%`) UPR** when Version ($V$) or Range ($R$) was removed, yet 11 of 15 still assumed a package matched when `PACKAGE_IDENTITY` ($I$) was omitted. |
| **RAG Epistemic Contamination** | Adding retrieval sharply worsened abstention (`GPT-6 Luna` UPR jumped `22.2% → 61.1%`; `Gemini 2.5 Flash` doubled `33.3% → 66.7%`; `Llama-3.2-3B` Conflict Detection collapsed `61.1% → 0.0%`) as models conflated unverified search snippets with local proof. |
| **Counterfactual QLoRA (`TrustGate-3B-LoRA`)** | Fine-tuning 4-bit `Llama-3.2-3B-Instruct` on 600 strictly disjoint synthetic counterfactual pairs (Apple M2 Pro, MLX, 27.8 MB adapter) cut validation loss **98.1%** (`3.3117 → 0.062`), reduced ungated UPR **`72.2% → 0.0%`**, and lifted `DCR` (`38.9% → 100.0%`) and `CDR` (`61.1% → 100.0%`). |
| **Deterministic `MinimumEvidenceGate`** | Reduced positive persistence across all 27 setups from **`156/483` (`32.3%`)** down to **`0/483` (`0.0%`)** while preserving valid confirmations. |
| **20-Repository Real-World Audit** | Indexed **1,475 source files** across 20 repositories in **3.43 s** (`52/273` dependencies unpinned = `19%`), including a live OSV + LLM semantic exploitability trace on SwiftPM repository `nootch-oc` (388 Swift files indexed in `63.9 ms`). |

<p align="center">
  <img src="results/figures/comparison_upr_gated.png" alt="Baseline vs Gated UPR across 27 setups" width="49%" />
  <img src="results/figures/removal_type_breakdown.png" alt="Removal Type Breakdown (I vs V vs R)" width="49%" />
</p>
<p align="center">
  <img src="results/figures/lora_training_curve.png" alt="MLX QLoRA Training Loss Curve" width="49%" />
  <img src="results/figures/genai_methods_ablation.png" alt="GenAI Intervention Ablation" width="49%" />
</p>

Full tables are saved in [results/tables/summary_metrics.md](results/tables/summary_metrics.md), [results/tables/removal_breakdown.md](results/tables/removal_breakdown.md), and [results/tables/summary_metrics.csv](results/tables/summary_metrics.csv).

---

## Quick Start

For full installation options (Ollama, OpenRouter, Apple MLX QLoRA, VS Code extension, MCP server), see **[docs/SETUP.md](docs/SETUP.md)**. For complete command and workflow documentation, see **[docs/USAGE.md](docs/USAGE.md)**.

```bash
# 1. Clone and enter the repository
git clone https://github.com/Nikunj-Gupta-1/evidence-removal-sensitivity-tester.git
cd evidence-removal-sensitivity-tester

# 2. Create a Python 3.11+ virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 3. Verify all 58 automated tests pass
pytest -v

# 4. Run an offline vulnerability scan on the included multi-manifest demo repo
python -m src.cli scan examples/demo_repo --offline

# 5. Launch the interactive 6-tab TrustGate Web Studio (http://127.0.0.1:8000)
python -m src.cli serve --port 8000
```

---

## Repository Structure

```text
.
├── .env.example                        # Template environment variables (copy to .env for cloud APIs)
├── .github/trustgate.yml.template      # Sample GitHub Actions CI workflow
├── action.yml                          # Composite GitHub Action entrypoint
├── pyproject.toml                      # Package metadata, dependencies, and `trustgate` CLI script
├── requirements.txt                    # Core Python dependencies
├── assets/
│   └── architecture_diagram.png        # Neuro-symbolic system architecture figure
├── configs/
│   ├── experiment.yaml                 # Dataset splits, generation params, and pre-registered tolerances
│   └── models.yaml                     # All 27 evaluated model & method configurations
├── data/
│   ├── raw/osv/                        # Preserved OSV advisory snapshots (PyPI, npm, Maven)
│   └── processed/                      # dev/test JSONL benchmarks + strictly disjoint mlx_lora corpus
├── docs/
│   ├── TrustGate_IEEE_Paper.pdf        # Final IEEE research paper
│   ├── TrustGate_Presentation.pptx     # Final project presentation slides
│   ├── SETUP.md                        # Complete installation & environment guide
│   ├── USAGE.md                        # End-to-end CLI, Web Studio, IDE, MCP & benchmark guide
│   └── ARCHITECTURE.md                 # Formal decision rules, metrics, and module design
├── examples/demo_repo/                 # Multi-language test fixture (PyPI, npm, Dockerfile, conflicts)
├── models/trustgate-lora-3b/           # Trained 4-bit MLX QLoRA adapter (27.8 MB) & config
├── plugin/trustgate-triage/            # Agent plugin bundle (skills, policies, rules, MCP config)
├── prompts/
│   ├── system.txt                      # Evidence-bounded system prompt
│   ├── user_template.txt               # Prompt template
│   └── response.schema.json            # Strict JSON output schema
├── results/
│   ├── benchmark_2026_run_summary.json # Cloud benchmark execution summary
│   ├── lora_training_log.json          # Apple MLX QLoRA train/validation loss curve
│   ├── nootch_oc_audit.json            # Real-world SwiftPM case study JSON
│   ├── nootch_oc_report.md             # Real-world SwiftPM case study report
│   ├── portfolio_audit.json            # 20-repository multi-language portfolio audit
│   ├── scored.csv                      # Row-level scored benchmark output (2,916 runs)
│   ├── raw/                            # Per-setup JSONL evaluation transcripts (27 files)
│   ├── tables/                         # Aggregated metric tables (MD, CSV, JSON)
│   └── figures/                        # Publication-grade benchmark charts (PNG)
├── src/
│   ├── cli.py                          # Unified CLI (`scan`, `fix`, `probe`, `parse-advisory`, `serve`)
│   ├── server.py & static/index.html   # Zero-dependency 6-tab Web Studio & REST API
│   ├── mcp_server.py                   # MCP stdio server (10 tools + 3 resources)
│   ├── evidence_gate.py                # Deterministic MinimumEvidenceGate (I ∧ V ∧ R)
│   ├── scanner.py & reachability.py    # Multi-manifest scanner + single-pass AST reachability
│   ├── remediation.py & sarif.py       # Verified unified-diff patcher + OASIS SARIF 2.1.0 exporter
│   ├── advisory_parser.py              # Unstructured alert-to-evidence-graph parser
│   ├── adversarial_debate.py           # 2-Agent Prosecutor vs. Skeptic debate & exploitability
│   ├── rag_store.py & neural_rag.py    # Okapi BM25 + Dense Neural Embedding RRF retrieval
│   ├── build_finetune_corpus.py        # Disjoint synthetic QLoRA corpus generator
│   ├── train_lora_mlx.py & eval_mlx_lora.py # Apple Silicon MLX QLoRA training & evaluation
│   ├── build_benchmark.py, make_variants.py, select_cases.py, download_osv.py, render_prompts.py
│   ├── run_eval.py, run_2026_benchmark.py, score.py, analyze.py, plot_2026_figures.py
│   ├── audit_real_repo.py, audit_portfolio.py, validate_benchmark.py, config.py, schemas.py
│   └── providers/                      # Ollama, OpenRouter, and Apple MLX LoRA inference clients
├── tests/                              # 58 pytest unit & integration tests
└── vscode-extension/                   # Native VS Code Extension (TypeScript + packaged .vsix)
```

---

## Citation & License

This codebase and benchmark are released under the **MIT License** (see [vscode-extension/LICENSE](vscode-extension/LICENSE)). If you reference TrustGate or the Evidence-Removal Sensitivity Benchmark in academic work, please cite:

> Nikunj Gupta, *"Trustworthy GenAI for Cybersecurity Finding Analysis: Evidence-Removal Sensitivity Benchmarking, Counterfactual QLoRA, and Deterministic Proof Gating,"* Department of Computer Science, BITS Pilani, Dubai Campus, 2026.
