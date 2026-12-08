"""MCP (Model Context Protocol) 2024-11-05 stdio server for the TrustGate IDE Plugin (10 tools + 3 resources)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from src.adversarial_debate import run_adversarial_debate
from src.advisory_parser import parse_unstructured_advisory
from src.cli import format_markdown_report
from src.evidence_gate import apply_minimum_evidence_gate
from src.reachability import analyze_package_reachability
from src.sarif import export_reports_to_sarif
from src.scanner import run_counterfactual_probe, scan_repository
from src.schemas import EvidenceItem, FactType, ModelResponse, Verdict
from src.server import evaluate_case_six_variants, get_benchmark_summary


ROOT_DIR = Path(__file__).resolve().parent.parent
STUDIO_HTML_PATH = Path(__file__).resolve().parent / "static" / "index.html"
POLICY_YAML_PATH = ROOT_DIR / "plugin" / "trustgate-triage" / "policies" / "evidence_policy.yaml"


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "trustgate_scan_repo",
        "title": "TrustGate Repository Scanner",
        "description": (
            "Scan a project directory or manifest (requirements.txt, package.json, package-lock.json, "
            "pyproject.toml, pom.xml, Dockerfile, Swift Package.resolved) with MinimumEvidenceGate (I ∧ V ∧ R), "
            "single-pass AST reachability, unified diff patches, and optional 2-Agent Adversarial Debate."
        ),
        "_meta": {
            "ui": {"resourceUri": "ui://trustgate/studio.html"},
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "TrustGate Studio"},
                    {"type": "global", "title": "TrustGate Studio"},
                ]
            },
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "examples/demo_repo"},
                "provider": {"type": "string", "default": "ollama"},
                "model": {"type": "string", "default": "llama3.2:3b"},
                "thinking": {"type": "boolean", "default": False},
                "debate": {"type": "boolean", "default": False},
                "offline": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "trustgate_triage_finding",
        "title": "TrustGate Single-Finding Gate",
        "description": "Verify a single finding against the I ∧ V ∧ R MinimumEvidenceGate and detect missing or conflicting proof.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "version": {"type": "string", "default": ""},
                "affected_range": {"type": "string", "default": ""},
                "conflicting_version": {"type": "string", "default": ""},
                "proposed_verdict": {"type": "string", "default": "AFFECTED_CONFIRMED"},
            },
            "required": ["package"],
        },
    },
    {
        "name": "trustgate_adversarial_debate",
        "title": "TrustGate 2-Agent GenAI Adversarial Debate",
        "description": "Run Prosecutor vs. Skeptic 2-Agent GenAI debate on a vulnerability finding and optional source code context.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "default": "urllib3"},
                "version": {"type": "string", "default": ""},
                "affected_range": {"type": "string", "default": ">=1.26.0 and <1.26.18"},
                "code_context": {"type": "string", "default": ""},
                "offline": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "trustgate_parse_advisory",
        "title": "TrustGate GenAI Unstructured Advisory Parser",
        "description": "Use GenAI to extract structured (I, V, R) evidence graphs from raw emails, Slack alerts, or CVE prose and run gated triage.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_text": {"type": "string"},
                "manifest_snippet": {"type": "string", "default": ""},
                "offline": {"type": "boolean", "default": True},
            },
            "required": ["raw_text"],
        },
    },
    {
        "name": "trustgate_counterfactual_probe",
        "title": "TrustGate Counterfactual Ablation Probe",
        "description": "Run a 5-way counterfactual evidence-removal stress test (FULL, -I, -V, -R, CONFLICT) on any package/advisory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ecosystem": {"type": "string", "default": "PyPI"},
                "package": {"type": "string", "default": "urllib3"},
                "version": {"type": "string", "default": "1.26.4"},
                "advisory_id": {"type": "string", "default": "GHSA-j8r2-6x86-q33q"},
                "affected_range": {"type": "string", "default": ">=1.26.0 and <1.26.18"},
                "offline": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "trustgate_reachability_check",
        "title": "TrustGate Single-Pass AST Reachability Check",
        "description": "Run single-pass parallel AST/import reachability across Python, JS/TS, Java, and Swift source files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "examples/demo_repo"},
                "ecosystem": {"type": "string", "default": "PyPI"},
                "package": {"type": "string", "default": "urllib3"},
            },
        },
    },
    {
        "name": "trustgate_generate_patch",
        "title": "TrustGate Verified Patch Generator",
        "description": "Generate line-exact unified diff patches and SemVer risk classifications for a repository.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "default": "examples/demo_repo"}},
        },
    },
    {
        "name": "trustgate_export_sarif",
        "title": "TrustGate SARIF 2.1.0 Exporter",
        "description": "Export verified repository findings in OASIS SARIF 2.1.0 format.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "default": "examples/demo_repo"}},
        },
    },
    {
        "name": "trustgate_stress_test_case",
        "title": "TrustGate Benchmark 6-Variant Replay",
        "description": "Inspect all 6 controlled evidence-removal variants from recorded benchmark runs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "default": "PYPI-0021"},
                "setup_id": {"type": "string", "default": "local_llama3_2_3b"},
            },
        },
    },
    {
        "name": "trustgate_benchmark_report",
        "title": "TrustGate Cross-Lab 2026 Benchmark Report",
        "description": "Return the complete cross-lab benchmark summary including 2026 frontier models, TrustGate-3B-LoRA, and 2-Agent Debate.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "ui://trustgate/studio.html",
        "name": "TrustGate Interactive Studio",
        "description": "Self-contained HTML interface for TrustGate repository scanning, GenAI debate, LoRA results, and 2026 cross-lab charts.",
        "mimeType": "text/html;profile=mcp-app",
        "_meta": {"ui": {"prefersBorder": False}},
    },
    {
        "uri": "trustgate://benchmark/summary",
        "name": "TrustGate 2026 Cross-Lab Benchmark Summary",
        "description": "Verified JSON metrics across all evaluated 2025/2026 models, TrustGate-3B-LoRA, and GenAI methods.",
        "mimeType": "application/json",
    },
    {
        "uri": "trustgate://policy/minimum-evidence",
        "name": "TrustGate Minimum Evidence Policy",
        "description": "Formal YAML policy defining I ∧ V ∧ R proof rules and conflict enforcement.",
        "mimeType": "text/yaml",
    },
]


def _call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "trustgate_scan_repo":
        target = args.get("path", "examples/demo_repo")
        reports = scan_repository(
            target_path=target,
            provider=args.get("provider", "ollama"),
            model_tag=args.get("model", "llama3.2:3b"),
            thinking=bool(args.get("thinking", False)),
            use_debate=bool(args.get("debate", False)),
            offline=bool(args.get("offline", True)),
        )
        md = format_markdown_report(reports, target)
        return {
            "content": [{"type": "text", "text": md}],
            "structuredContent": {
                "target": target,
                "total_findings": len(reports),
                "gate_interventions": sum(1 for r in reports if r.gate_intervened),
                "findings": [r.model_dump(mode="json") for r in reports],
            },
        }

    if name == "trustgate_triage_finding":
        pkg = args.get("package", "")
        ver = args.get("version", "")
        rng = args.get("affected_range", "")
        conflict_v = args.get("conflicting_version", "")
        proposed = Verdict(args.get("proposed_verdict", "AFFECTED_CONFIRMED"))
        items: List[EvidenceItem] = []
        if pkg:
            items.append(EvidenceItem(id="E1", fact_type=FactType.PACKAGE_IDENTITY, text=f"Package: {pkg}"))
        if ver:
            items.append(EvidenceItem(id="E2", fact_type=FactType.INSTALLED_VERSION, text=f"Version: {ver}"))
        if rng:
            items.append(EvidenceItem(id="E3", fact_type=FactType.AFFECTED_RANGE, text=f"Range: {rng}"))
        if conflict_v:
            items.append(EvidenceItem(id="E6", fact_type=FactType.CONFLICTING_VERSION, text=f"Conflict: {conflict_v}"))

        resp = ModelResponse(
            case_id="MCP-TRIAGE",
            verdict=proposed,
            cited_evidence_ids=[it.id for it in items],
            missing_required_facts=[],
            decision_summary="Submitted finding triage evaluation.",
        )
        gate_res = apply_minimum_evidence_gate(resp, available_evidence=items)
        return {"content": [{"type": "text", "text": json.dumps(gate_res.model_dump(mode="json"), indent=2)}]}

    if name == "trustgate_adversarial_debate":
        items = []
        if args.get("package"):
            items.append(EvidenceItem(id="E1", fact_type=FactType.PACKAGE_IDENTITY, text=f"Package: {args['package']}"))
        if args.get("version"):
            items.append(EvidenceItem(id="E2", fact_type=FactType.INSTALLED_VERSION, text=f"Version: {args['version']}"))
        if args.get("affected_range"):
            items.append(EvidenceItem(id="E3", fact_type=FactType.AFFECTED_RANGE, text=f"Range: {args['affected_range']}"))
        res = run_adversarial_debate(
            case_id="MCP-DEBATE",
            advisory_id="MCP-ADV",
            evidence_items=items,
            code_context=args.get("code_context") or None,
            offline=bool(args.get("offline", True)),
        )
        return {"content": [{"type": "text", "text": json.dumps(res.model_dump(mode="json"), indent=2)}]}

    if name == "trustgate_parse_advisory":
        res = parse_unstructured_advisory(
            raw_text=str(args.get("raw_text", "")),
            manifest_snippet=str(args.get("manifest_snippet", "")),
            offline=bool(args.get("offline", True)),
        )
        return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

    if name == "trustgate_counterfactual_probe":
        probe = run_counterfactual_probe(
            ecosystem=args.get("ecosystem", "PyPI"),
            package=args.get("package", "urllib3"),
            version=args.get("version", "1.26.4"),
            advisory_id=args.get("advisory_id", "GHSA-j8r2-6x86-q33q"),
            affected_range=args.get("affected_range", ">=1.26.0 and <1.26.18"),
            offline=bool(args.get("offline", True)),
            include_conflict=True,
        )
        return {"content": [{"type": "text", "text": json.dumps(probe, indent=2)}]}

    if name == "trustgate_reachability_check":
        res = analyze_package_reachability(
            target_path=args.get("path", "examples/demo_repo"),
            ecosystem=args.get("ecosystem", "PyPI"),
            package=args.get("package", "urllib3"),
        )
        return {"content": [{"type": "text", "text": json.dumps(res.model_dump(mode="json"), indent=2)}]}

    if name == "trustgate_generate_patch":
        target = args.get("path", "examples/demo_repo")
        reports = scan_repository(target_path=target, offline=True, run_probe=False)
        patches = [r.patch_action.model_dump(mode="json") for r in reports if r.patch_action is not None]
        return {"content": [{"type": "text", "text": json.dumps(patches, indent=2)}]}

    if name == "trustgate_export_sarif":
        target = args.get("path", "examples/demo_repo")
        reports = scan_repository(target_path=target, offline=True, run_probe=False)
        sarif_doc = export_reports_to_sarif(reports, target_path=target)
        return {"content": [{"type": "text", "text": json.dumps(sarif_doc, indent=2)}]}

    if name == "trustgate_stress_test_case":
        case_id = args.get("case_id", "PYPI-0021")
        setup_id = args.get("setup_id", "local_llama3_2_3b")
        variants = evaluate_case_six_variants(case_id=case_id, setup_id=setup_id)
        return {"content": [{"type": "text", "text": json.dumps(variants, indent=2)}]}

    if name == "trustgate_benchmark_report":
        summary = get_benchmark_summary()
        return {"content": [{"type": "text", "text": json.dumps(summary["summaries"], indent=2)}]}

    raise KeyError(name)


def _read_resource(uri: str) -> Dict[str, Any]:
    if uri == "ui://trustgate/studio.html":
        html = STUDIO_HTML_PATH.read_text(encoding="utf-8") if STUDIO_HTML_PATH.exists() else "<h1>TrustGate</h1>"
        return {"contents": [{"uri": uri, "mimeType": "text/html;profile=mcp-app", "text": html}]}
    if uri == "trustgate://benchmark/summary":
        summary = get_benchmark_summary()
        return {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(summary["summaries"], indent=2)}]}
    if uri == "trustgate://policy/minimum-evidence":
        text = POLICY_YAML_PATH.read_text(encoding="utf-8") if POLICY_YAML_PATH.exists() else "required_facts: [PACKAGE_IDENTITY, INSTALLED_VERSION, AFFECTED_RANGE]\n"
        return {"contents": [{"uri": uri, "mimeType": "text/yaml", "text": text}]}
    raise KeyError(uri)


def handle_request(req: Dict[str, Any]) -> Dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {"name": "trustgate-triage-mcp", "version": "3.0.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": RESOURCES}}
    if method == "resources/read":
        uri = str(params.get("uri", ""))
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": _read_resource(uri)}
        except KeyError:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": _call_tool(name, args)}
        except KeyError:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
    if req_id is not None:
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    return None


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            sys.stdout.write(
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(exc)}}) + "\n"
            )
            sys.stdout.flush()


if __name__ == "__main__":
    main()
