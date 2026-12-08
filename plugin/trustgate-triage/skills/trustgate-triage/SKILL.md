---
name: trustgate-triage
description: Neuro-symbolic vulnerability triage using I ∧ V ∧ R MinimumEvidenceGate, AST code reachability, verified unified diff patches, counterfactual ablation probes, SARIF 2.1.0 export, and 2,916-run 27-setup cross-lab benchmarks.
---

# TrustGate Vulnerability Triage Skill

Use this skill whenever the user asks to audit dependencies, verify security alerts, inspect LLM hallucination rates, or generate verified remediation patches.

## Core Decision Rule ($I \land V \land R$)
Never declare a component `AFFECTED_CONFIRMED` unless all three facts are verified and cited:
- **Package Identity (`PACKAGE_IDENTITY`, E1)**
- **Exact Installed Version (`INSTALLED_VERSION`, E2)**
- **Affected Advisory Range (`AFFECTED_RANGE`, E3)**

## Available MCP Tools (10 Tools + 3 Resources)
1. `trustgate_scan_repo` — Multi-manifest + lockfile scan with `MinimumEvidenceGate`, AST reachability, unified diff patches, and optional 2-Agent Debate (opens `ui://trustgate/studio.html` MCP App).
2. `trustgate_triage_finding` — Verify a single custom finding against $I \land V \land R$.
3. `trustgate_adversarial_debate` — Run 2-Agent Prosecutor vs. Skeptic debate on a vulnerability finding and optional source code context.
4. `trustgate_parse_advisory` — Extract structured $(I, V, R)$ evidence graphs from unstructured security alerts and run gated triage.
5. `trustgate_counterfactual_probe` — Run a 4-way/5-way live evidence-removal stress test on any package/advisory.
6. `trustgate_reachability_check` — Run single-pass Python `ast.parse()` / JS/TS / Java / Swift import & call-site reachability.
7. `trustgate_generate_patch` — Generate line-exact unified diffs with SemVer bump & breaking risk.
8. `trustgate_export_sarif` — Export OASIS SARIF 2.1.0 report.
9. `trustgate_stress_test_case` — Replay all 6 controlled ablation variants from the 2,916-run 27-setup benchmark.
10. `trustgate_benchmark_report` — Return the complete 27-setup, 2,916-run cross-lab benchmark metrics JSON.

## CLI & Studio Commands
- **Scan:** `.venv/bin/python -m src.cli scan examples/demo_repo --output-sarif trustgate.sarif`
- **Auto-Fix Preview:** `.venv/bin/python -m src.cli fix examples/demo_repo`
- **Counterfactual Probe:** `.venv/bin/python -m src.cli probe --package urllib3 --version 1.26.4`
- **Parse Unstructured Advisory:** `.venv/bin/python -m src.cli parse-advisory --text "..." --offline`
- **Web Studio:** `.venv/bin/python -m src.cli serve --port 8000`
