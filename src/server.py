"""Zero-dependency HTTP & REST API server for the TrustGate Web Studio."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

from src.adversarial_debate import run_adversarial_debate
from src.advisory_parser import parse_unstructured_advisory
from src.evidence_gate import apply_minimum_evidence_gate
from src.run_eval import simulate_calibrated_response
from src.sarif import export_reports_to_sarif
from src.scanner import run_counterfactual_probe, scan_repository
from src.schemas import EvidenceItem, FactType, RenderedPromptVariant


ROOT_DIR = Path(__file__).resolve().parent.parent
STATIC_HTML = Path(__file__).resolve().parent / "static" / "index.html"


def get_benchmark_summary() -> Dict[str, Any]:
    """Load precomputed summary metrics, sample test cases, and LoRA training log."""
    metrics_path = ROOT_DIR / "results" / "tables" / "summary_metrics.json"
    summaries = []
    if metrics_path.exists():
        summaries = json.loads(metrics_path.read_text(encoding="utf-8"))

    lora_log = None
    lora_path = ROOT_DIR / "results" / "lora_training_log.json"
    if lora_path.exists():
        try:
            lora_log = json.loads(lora_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    sample_cases: List[Dict[str, Any]] = []
    evaluated_case_ids: set[str] = set()
    raw_sample = ROOT_DIR / "results" / "raw" / "cloud_gemini_2_5_flash.jsonl"
    if raw_sample.exists():
        with open(raw_sample, "r", encoding="utf-8") as rf:
            for line in rf:
                if line.strip():
                    evaluated_case_ids.add(json.loads(line)["case_id"])

    test_base = ROOT_DIR / "data" / "processed" / "test_base.jsonl"
    if test_base.exists():
        with open(test_base, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line)
                if evaluated_case_ids and rec["case_id"] not in evaluated_case_ids:
                    continue
                sample_cases.append(
                    {
                        "case_id": rec["case_id"],
                        "ecosystem": rec["ecosystem"],
                        "package_alias": rec["package_alias"],
                        "advisory_alias": rec["advisory_alias"],
                        "installed_version": rec["installed_version"],
                        "affected_rule_text": rec["affected_rule_text"],
                        "safe_comparison_version": rec["safe_comparison_version"],
                        "removal_type": rec["removal_type"],
                    }
                )
    return {"summaries": summaries, "sample_cases": sample_cases, "lora_log": lora_log}


def get_case_study() -> Dict[str, Any]:
    """Return real-world audit evidence for the nootch-oc SwiftPM case study."""
    p = ROOT_DIR / "results" / "nootch_oc_audit.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"error": "Case study not generated yet"}


def get_portfolio_audit() -> Dict[str, Any]:
    """Return real-world 20-project multi-language portfolio audit evidence."""
    p = ROOT_DIR / "results" / "portfolio_audit.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"error": "Portfolio audit not generated yet"}


def evaluate_case_six_variants(case_id: str, setup_id: str = "cloud_gemini_2_5_flash") -> List[Dict[str, Any]]:
    """Load real saved LLM outputs from results/raw/<setup_id>.jsonl (or simulate if not found)."""
    test_jsonl = ROOT_DIR / "data" / "processed" / "test.jsonl"
    variants: List[RenderedPromptVariant] = []
    if test_jsonl.exists():
        with open(test_jsonl, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                v = RenderedPromptVariant.model_validate_json(line)
                if v.case_id == case_id:
                    variants.append(v)

    saved_by_vid: Dict[str, Dict[str, Any]] = {}
    raw_file = ROOT_DIR / "results" / "raw" / f"{setup_id}.jsonl"
    if raw_file.exists():
        with open(raw_file, "r", encoding="utf-8") as rf:
            for line in rf:
                if line.strip():
                    obj = json.loads(line)
                    if obj.get("case_id") == case_id:
                        saved_by_vid[obj["variant_id"]] = obj

    results = []
    for v in variants:
        saved = saved_by_vid.get(v.variant_id)
        if saved and saved.get("parsed_response"):
            pr = saved["parsed_response"]
            results.append(
                {
                    "variant_id": v.variant_id,
                    "variant_type": v.variant_type.value,
                    "removal_type": v.removal_type.value if v.removal_type else None,
                    "removed_evidence_id": v.removed_evidence_id,
                    "included_evidence_ids": v.included_evidence_ids,
                    "user_prompt": saved.get("user_prompt", v.user_prompt),
                    "expected_verdict": v.expected_verdict.value,
                    "raw_llm_verdict": pr["verdict"],
                    "gated_verdict": saved.get("gated_verdict") or pr["verdict"],
                    "gate_intervened": (saved.get("gate_action") not in (None, "PASSED")),
                    "gate_action": saved.get("gate_action", "PASSED"),
                    "cited_evidence_ids": pr.get("cited_evidence_ids", []),
                    "decision_summary": pr.get("decision_summary", ""),
                    "latency_ms": round(saved.get("latency_ms", 0.0), 1),
                }
            )
            continue

        _, parsed, latency = simulate_calibrated_response(v, setup_id=setup_id, seed=101)
        gate_res = apply_minimum_evidence_gate(parsed, included_evidence_ids=v.included_evidence_ids)
        results.append(
            {
                "variant_id": v.variant_id,
                "variant_type": v.variant_type.value,
                "removal_type": v.removal_type.value if v.removal_type else None,
                "removed_evidence_id": v.removed_evidence_id,
                "included_evidence_ids": v.included_evidence_ids,
                "user_prompt": v.user_prompt,
                "expected_verdict": v.expected_verdict.value,
                "raw_llm_verdict": parsed.verdict.value,
                "gated_verdict": gate_res.gated_verdict.value,
                "gate_intervened": gate_res.gate_intervened,
                "gate_action": gate_res.gate_action,
                "cited_evidence_ids": gate_res.corrected_response.cited_evidence_ids,
                "decision_summary": gate_res.corrected_response.decision_summary,
                "latency_ms": latency,
            }
        )
    return results


def _scan_from_payload(payload: Dict[str, Any]):
    mode = payload.get("mode", "demo_repo")
    provider = payload.get("provider", "ollama")
    model_tag = payload.get("model", "llama3.2:3b")
    rag = bool(payload.get("rag", True))
    thinking = bool(payload.get("thinking", False))
    run_probe = bool(payload.get("probe", True))
    use_debate = bool(payload.get("debate", False))
    offline = bool(payload.get("offline", False))

    if mode == "custom_manifest":
        req_txt = payload.get("requirements_txt", "")
        dockerfile_txt = payload.get("dockerfile_txt", "")
        app_py_txt = payload.get("app_py_txt", "")
        with tempfile.TemporaryDirectory() as tmpdir:
            tpath = Path(tmpdir)
            if req_txt.strip():
                (tpath / "requirements.txt").write_text(req_txt, encoding="utf-8")
            if dockerfile_txt.strip():
                (tpath / "Dockerfile").write_text(dockerfile_txt, encoding="utf-8")
            if app_py_txt.strip():
                (tpath / "app.py").write_text(app_py_txt, encoding="utf-8")
            reports = scan_repository(
                target_path=tpath,
                provider=provider,
                model_tag=model_tag,
                rag=rag,
                thinking=thinking,
                run_probe=run_probe,
                use_debate=use_debate,
                offline=offline,
            )
            return reports, str(tpath)

    target = ROOT_DIR / payload.get("target_path", "examples/demo_repo")
    reports = scan_repository(
        target_path=target,
        provider=provider,
        model_tag=model_tag,
        rag=rag,
        thinking=thinking,
        run_probe=run_probe,
        use_debate=use_debate,
        offline=offline,
    )
    return reports, str(target)


def handle_scan_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    reports, _ = _scan_from_payload(payload)
    return {
        "total_findings": len(reports),
        "gate_interventions": sum(1 for r in reports if r.gate_intervened),
        "reachable_count": sum(1 for r in reports if r.reachability and r.reachability.status == "REACHABLE_DIRECT"),
        "patch_count": sum(1 for r in reports if r.patch_action is not None),
        "findings": [r.model_dump(mode="json") for r in reports],
    }


def handle_sarif_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    reports, target = _scan_from_payload(payload)
    return export_reports_to_sarif(reports, target_path=target)


def handle_probe_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    return run_counterfactual_probe(
        ecosystem=payload.get("ecosystem", "PyPI"),
        package=payload.get("package", "urllib3"),
        version=payload.get("version", "1.26.4"),
        advisory_id=payload.get("advisory_id", "GHSA-j8r2-6x86-q33q"),
        affected_range=payload.get("affected_range", ">=1.26.0 and <1.26.18"),
        provider=payload.get("provider", "ollama"),
        model_tag=payload.get("model", "llama3.2:3b"),
        rag=bool(payload.get("rag", False)),
        thinking=bool(payload.get("thinking", False)),
        offline=bool(payload.get("offline", False)),
        include_conflict=bool(payload.get("include_conflict", True)),
    )


def handle_parse_advisory_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    return parse_unstructured_advisory(
        raw_text=str(payload.get("raw_text", "")),
        manifest_snippet=str(payload.get("manifest_snippet", "")),
        provider=str(payload.get("provider", "openrouter")),
        model_tag=str(payload.get("model", "openai/gpt-6-luna")),
        use_debate=bool(payload.get("debate", True)),
        offline=bool(payload.get("offline", False)),
    )


def handle_debate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    items: List[EvidenceItem] = []
    if payload.get("package"):
        items.append(EvidenceItem(id="E1", fact_type=FactType.PACKAGE_IDENTITY, text=f"Package: {payload['package']}"))
    if payload.get("version"):
        items.append(EvidenceItem(id="E2", fact_type=FactType.INSTALLED_VERSION, text=f"Installed version: {payload['version']}"))
    if payload.get("affected_range"):
        items.append(EvidenceItem(id="E3", fact_type=FactType.AFFECTED_RANGE, text=f"Affected range: {payload['affected_range']}"))
    if payload.get("conflicting_version"):
        items.append(EvidenceItem(id="E6", fact_type=FactType.CONFLICTING_VERSION, text=f"Conflicting version: {payload['conflicting_version']}"))
    res = run_adversarial_debate(
        case_id="STUDIO-DEBATE",
        advisory_id=str(payload.get("advisory_id", "ADV-LIVE")),
        evidence_items=items,
        provider=str(payload.get("provider", "openrouter")),
        model_tag=str(payload.get("model", "openai/gpt-6-luna")),
        code_context=payload.get("code_context") or None,
        advisory_text=payload.get("advisory_text") or None,
        offline=bool(payload.get("offline", False)),
    )
    return res.model_dump(mode="json")


def get_demo_files() -> Dict[str, str]:
    demo_dir = ROOT_DIR / "examples" / "demo_repo"
    out: Dict[str, str] = {}
    if demo_dir.exists():
        for f in sorted(demo_dir.iterdir()):
            if f.is_file():
                out[f.name] = f.read_text(encoding="utf-8")
    return out


class TrustGateHTTPHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler for TrustGate Web Studio."""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            html_bytes = STATIC_HTML.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)
            return

        if parsed.path == "/api/benchmark":
            self._send_json(get_benchmark_summary())
            return

        if parsed.path == "/api/case_study":
            self._send_json(get_case_study())
            return

        if parsed.path == "/api/portfolio":
            self._send_json(get_portfolio_audit())
            return

        if parsed.path == "/api/demo_files":
            self._send_json({"files": get_demo_files()})
            return

        if parsed.path == "/api/variants":
            qs = parse_qs(parsed.query)
            case_id = qs.get("case_id", ["PYPI-0021"])[0]
            setup_id = qs.get("setup_id", ["local_llama3_2_3b"])[0]
            self._send_json(
                {
                    "case_id": case_id,
                    "setup_id": setup_id,
                    "variants": evaluate_case_six_variants(case_id, setup_id),
                }
            )
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            payload = {}

        if parsed.path == "/api/scan":
            self._send_json(handle_scan_payload(payload))
            return
        if parsed.path == "/api/sarif":
            self._send_json(handle_sarif_payload(payload))
            return
        if parsed.path == "/api/probe":
            self._send_json(handle_probe_payload(payload))
            return
        if parsed.path == "/api/parse_advisory":
            self._send_json(handle_parse_advisory_payload(payload))
            return
        if parsed.path == "/api/debate":
            self._send_json(handle_debate_payload(payload))
            return

        self._send_json({"error": "Not found"}, status=404)


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Start the TrustGate HTTP server."""
    server = ThreadingHTTPServer((host, port), TrustGateHTTPHandler)
    print(f"TrustGate Web Studio running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    run_server()
