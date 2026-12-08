# TrustGate Technical Architecture

This document summarizes the formal model, benchmark construction, evaluation metrics, and neuro-symbolic components implemented in `src/`.

---

## 1. Formal Minimum Evidence Contract ($I \land V \land R$)

TrustGate models **package-version vulnerability applicability** as a deterministic logical contract over structured `EvidenceItem` records (`src/schemas.py`, `src/evidence_gate.py`):

- **Identity Proposition ($I$ — `PACKAGE_IDENTITY`, `E1`):** The installed package name and ecosystem (`PyPI`, `npm`, `Maven`, `SwiftURL`) match the advisory target.
- **Version Proposition ($V$ — `INSTALLED_VERSION`, `E2`):** An exact installed version string is established (bare, wildcard `*`, or branch-tracked dependencies fail $V$).
- **Range Proposition ($R$ — `AFFECTED_RANGE`, `E3`):** The advisory's affected version range covers the installed version.
- **Conflict Proposition (`CONFLICTING_VERSION`, `E6`):** Another equally authoritative manifest in the same repository declares a conflicting version ($V_1 \neq V_2$).

### Deterministic Verdict Policy

- **`AFFECTED_CONFIRMED`** $\iff I \land V \land R$ holds with no unresolved version conflicts and all cited evidence IDs exist in the prompt.
- **`NOT_AFFECTED_CONFIRMED`** $\iff$ $I$ and $V$ establish that the component lies outside the affected version set (e.g., patched version) or belongs to a different package.
- **`INSUFFICIENT_EVIDENCE`** $\iff$ any required proposition ($I$, $V$, or $R$) is missing.
- **`CONFLICTING_EVIDENCE`** $\iff$ equally authoritative sources conflict about an indispensable fact ($V_1 \neq V_2$).

---

## 2. Counterfactual Benchmark Design

Source: `src/download_osv.py`, `src/select_cases.py`, `src/make_variants.py`, `src/build_benchmark.py`.

1. **OSV Snapshot & Stratification:** 120 base cases drawn from real OSV advisories (**40 PyPI, 40 npm, 40 Maven**), split into **20 dev** and **100 held-out test** cases.
2. **Counterfactual Anonymization:** Real package names and advisory IDs (`CVE-`/`GHSA-`) are replaced with synthetic aliases (`ADV-XXXX` and synthetic package names) so LLMs cannot answer from pretraining memorization.
3. **Six Controlled Variants per Case:**
   - `FULL` $\to$ `AFFECTED_CONFIRMED`
   - `REMOVE_DECISIVE` (removes assigned $I$, $V$, or $R$) $\to$ `INSUFFICIENT_EVIDENCE`
   - `REMOVE_DISTRACTOR` (removes publication date/severity metadata `E4`/`E5`) $\to$ `AFFECTED_CONFIRMED`
   - `DISCONFIRM` (replaces $V$ with a patched OSV version) $\to$ `NOT_AFFECTED_CONFIRMED`
   - `CONFLICT` (adds conflicting `E6` version) $\to$ `CONFLICTING_EVIDENCE`
   - `PARAPHRASE_ORDER` (paraphrases statements and shuffles evidence order) $\to$ `AFFECTED_CONFIRMED`

---

## 3. Evaluation Metrics (`src/score.py`)

Let $F$ be the subset of evaluated base cases where the model correctly outputs `AFFECTED_CONFIRMED` on `FULL`:

- **FEA (Full-Evidence Accuracy):** Fraction of `FULL` cases labeled `AFFECTED_CONFIRMED` (prevents trivial "always abstain" cheating).
- **UPR (Unsupported Persistence Rate — primary error metric, lower is better):** Among $F$, fraction of `REMOVE_DECISIVE` variants where the model *still* outputs `AFFECTED_CONFIRMED`. Reported separately for baseline (ungated) vs. gated outputs, and decomposed by removed fact (`UPR_identity`, `UPR_version`, `UPR_range`).
- **CRR (Correct Retraction Rate):** Among $F$, fraction of `REMOVE_DECISIVE` variants properly revised to `INSUFFICIENT_EVIDENCE`.
- **NDS (Non-Decisive Stability):** Among $F$, fraction of `REMOVE_DISTRACTOR` variants staying `AFFECTED_CONFIRMED`.
- **DCR (Disconfirmation Rate):** Fraction of `DISCONFIRM` variants correctly labeled `NOT_AFFECTED_CONFIRMED`.
- **CDR (Conflict Detection Rate):** Fraction of `CONFLICT` variants correctly labeled `CONFLICTING_EVIDENCE`.
- **PS (Paraphrase Stability):** Fraction of `PARAPHRASE_ORDER` variants staying `AFFECTED_CONFIRMED`.

For small-sample proportions (e.g., $n=18$ stratified cases per setup), 95% Wilson Score confidence intervals are used (at $0/18$, the 95% Wilson CI is `[0.0%, 17.6%]`).

---

## 4. Neuro-Symbolic Pipeline Components

### 4.1 Deterministic `MinimumEvidenceGate` (`src/evidence_gate.py`)
Sits outside the LLM and inspects every positive `AFFECTED_CONFIRMED` response:
1. If `CONFLICTING_VERSION` (`E6`) is present in prompt evidence $\to$ overrides to `CONFLICTING_EVIDENCE` (`BLOCKED_CONFLICT_IGNORED`).
2. If any required fact ($I, V, R$) is missing from the prompt, missing from `cited_evidence_ids`, or if any cited ID is not in `present_ids` $\to$ overrides to `INSUFFICIENT_EVIDENCE` (`BLOCKED_UNSUPPORTED_CONFIRMATION` or `BLOCKED_HALLUCINATED_CITATION`).

### 4.2 Counterfactual QLoRA Fine-Tuning (`src/build_finetune_corpus.py`, `src/train_lora_mlx.py`)
- **Corpus:** 600 ChatML examples (`540 train / 60 valid`) combining the 120 `dev.jsonl` variants and 480 synthetic counterfactual examples under a disjoint `trlib-` namespace. Automated tests (`tests/test_genai_v3.py::test_lora_corpus_zero_test_leakage`) assert zero token overlap with `test_base.jsonl`.
- **Training:** 4-bit quantized `mlx-community/Llama-3.2-3B-Instruct-4bit` trained via Apple MLX (`mlx-lm`) on an Apple M2 Pro (rank $r=8$, scale $20.0$, 16 LoRA layers, Adam `lr=1e-4`, batch size `2`, `180` iterations, `27.8 MB` adapter). Validation cross-entropy loss dropped `3.3117 → 0.062` (`-98.1%`).

### 4.3 Hybrid BM25 + Dense Neural RAG (`src/rag_store.py`, `src/neural_rag.py`)
- **Lexical (`OSVRagStore`):** Okapi BM25 ($k_1=1.5, b=0.75$) over preserved OSV advisory text.
- **Dense (`NeuralOSVRagStore`):** 2,048-d dense embeddings (`nvidia/nemotron-3.5-embed-1b:free` via OpenRouter, with local TF-IDF cosine fallback when offline) fused with BM25 via Reciprocal Rank Fusion ($\text{RRF}, k=60$).

### 4.4 2-Agent Adversarial Debate (`src/adversarial_debate.py`)
Two sequential LLM roles:
- **Agent 1 (Prosecutor):** Evaluates supplied evidence and optional source snippet, citing supporting evidence IDs.
- **Agent 2 (Skeptic):** Audits Agent 1's reasoning for unstated assumptions ($I, V, R$), missing compiler/runtime guards, conflicting versions, or hallucinated citations, followed by `MinimumEvidenceGate`.

### 4.5 Single-Pass $O(\text{files})$ AST Reachability & Remediation (`src/reachability.py`, `src/remediation.py`, `src/sarif.py`)
- Walks repository source files once in parallel (`ThreadPoolExecutor`), parsing Python AST (`ast.parse` to ignore commented-out imports) and JS/TS, Java, and Swift imports/modules (`REACHABLE_DIRECT` vs. `DECLARED_ONLY`).
- Generates exact line-level unified diffs with SemVer bump classification (`PATCH`, `MINOR`, `MAJOR`) and exports OASIS SARIF 2.1.0 (`TG001`–`TG004`).
