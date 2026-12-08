# TrustGate Vulnerability Triage Plugin (v2.0.0)

Multi-surface neuro-symbolic cybersecurity finding analyzer by **Nikunj Gupta (2023A7PS0229U)**.

## What This Plugin Ships
- **10 MCP Tools & 3 MCP Resources** (including the `ui://trustgate/studio.html` MCP App UI) via `src.mcp_server`
- **AST Code Reachability** (`src/reachability.py`) using Python `ast.parse()`, JS/TS import/require scanning, and Java import scanning
- **Verified Patch & Unified Diff Engine** (`src/remediation.py`) with SemVer bump/risk classification
- **OASIS SARIF 2.1.0 Exporter** (`src/sarif.py`)
- **Okapi BM25 OSV RAG** (`src/rag_store.py`)
- **Security Auditor Agent** (`agents/security-auditor.md`) & **Formal Evidence Policy** (`policies/evidence_policy.yaml`)
- **Companion Native VS Code Extension** (`vscode-extension/trustgate-security-2.0.0.vsix`)
