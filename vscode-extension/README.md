# TrustGate — Evidence-Bounded AI Security (VS Code Extension)

Real-time neuro-symbolic vulnerability triage inside Visual Studio Code by **Nikunj Gupta (2023A7PS0229U)**.

## Features
- **Inline Manifest Diagnostics:** Squiggly diagnostics on exact lines in `requirements.txt`, `package.json`, `pyproject.toml`, `pom.xml`, and `Dockerfile` with cross-manifest conflict links.
- **Rich Hover Proof Cards:** Hover any flagged dependency to inspect the $I \land V \land R$ proof chain, Raw LLM vs. `MinimumEvidenceGate` override, AST reachability call sites, and unified patch diff.
- **1-Click Lightbulb Quick Fixes:** Upgrade vulnerable pins, pin unpinned dependencies, or resolve cross-manifest conflicts in one click.
- **Activity Bar TreeView & Interactive Webview Dashboard:** Explore findings grouped by verdict and view the 2,916-run 27-setup benchmark.
- **OASIS SARIF 2.1.0 Export:** Export workspace scan results for CI/CD code scanning.
