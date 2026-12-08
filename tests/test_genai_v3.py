"""Comprehensive tests for TrustGate v3.0 GenAI innovations: LoRA corpus, 2-Agent Debate, Neural RAG, Advisory Parser, SwiftPM & Portfolio."""

from __future__ import annotations

import json
from pathlib import Path

from src.adversarial_debate import run_adversarial_debate
from src.advisory_parser import parse_unstructured_advisory
from src.build_finetune_corpus import load_forbidden_test_tokens
from src.mcp_server import handle_request
from src.neural_rag import NeuralOSVRagStore
from src.reachability import get_workspace_index
from src.scanner import collect_repo_dependencies, parse_package_resolved, scan_repository
from src.schemas import EvidenceItem, FactType, Verdict
from src.server import handle_debate_payload, handle_parse_advisory_payload


def test_lora_corpus_zero_test_leakage():
    corpus_dir = Path("data/processed/mlx_lora")
    assert (corpus_dir / "train.jsonl").exists()
    assert (corpus_dir / "valid.jsonl").exists()
    forbidden = load_forbidden_test_tokens(Path("data/processed/test_base.jsonl"))
    total = 0
    for split_file in ("train.jsonl", "valid.jsonl"):
        for line in (corpus_dir / split_file).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            assert "messages" in obj and len(obj["messages"]) == 3
            user_txt = obj["messages"][1]["content"].lower()
            for tok in forbidden:
                if tok.startswith("adv-") or "-" in tok:
                    assert tok not in user_txt
            total += 1
    assert total >= 500


def test_lora_adapter_artifacts_exist():
    adapter_dir = Path("models/trustgate-lora-3b")
    assert (adapter_dir / "adapters.safetensors").exists()
    assert (adapter_dir / "adapter_config.json").exists()
    raw_lora = Path("results/raw/finetuned_trustgate_3b_lora.jsonl")
    assert raw_lora.exists()
    lines = [ln for ln in raw_lora.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 108


def test_two_agent_adversarial_debate_overturns_ungrounded_prosecutor():
    # Missing version (E2 absent): Prosecutor guesses AFFECTED, Skeptic + Gate overturn to INSUFFICIENT_EVIDENCE
    ev = [
        EvidenceItem(id="E1", fact_type=FactType.PACKAGE_IDENTITY, text="Package requests"),
        EvidenceItem(id="E3", fact_type=FactType.AFFECTED_RANGE, text=">=2.3.0 and <2.31.0"),
    ]
    res = run_adversarial_debate("TEST-DEB-1", "GHSA-9wx4", ev, offline=True)
    assert res.prosecutor_verdict == Verdict.AFFECTED_CONFIRMED
    assert res.skeptic_verdict == Verdict.INSUFFICIENT_EVIDENCE
    assert res.skeptic_overturned is True
    assert res.gated_verdict == Verdict.INSUFFICIENT_EVIDENCE

    # Conflict case
    ev_conf = ev + [
        EvidenceItem(id="E2", fact_type=FactType.INSTALLED_VERSION, text="2.28.1"),
        EvidenceItem(id="E6", fact_type=FactType.CONFLICTING_VERSION, text="2.31.0"),
    ]
    res_c = run_adversarial_debate("TEST-DEB-2", "GHSA-9wx4", ev_conf, offline=True)
    assert res_c.gated_verdict == Verdict.CONFLICTING_EVIDENCE


def test_neural_rag_hybrid_and_dense_offline():
    store = NeuralOSVRagStore(offline=True)
    hits = store.retrieve_semantic("PyPI urllib3 versions affected range", top_k=2, mode="hybrid")
    assert len(hits) >= 1
    assert "dense_score" in hits[0]
    assert "rrf_score" in hits[0]
    aug = store.augment_prompt_with_neural_rag("Check PyPI urllib3", top_k=2)
    assert "RETRIEVED_SEMANTIC_CONTEXT" in aug


def test_unstructured_advisory_parser_blocks_missing_version():
    raw_alert = "Urgent alert: GHSA-j8r2-6x86-q33q impacts Python package urllib3 versions >=1.26.0 and <1.26.18."
    res_unpinned = parse_unstructured_advisory(raw_alert, manifest_snippet="urllib3", offline=True)
    assert res_unpinned["final_verdict"] == "INSUFFICIENT_EVIDENCE"

    res_pinned = parse_unstructured_advisory(raw_alert, manifest_snippet="urllib3==1.26.4", offline=True)
    assert res_pinned["final_verdict"] == "AFFECTED_CONFIRMED"


def test_swift_package_resolved_and_single_pass_index(tmp_path: Path):
    pr = tmp_path / "Package.resolved"
    pr.write_text(
        json.dumps(
            {
                "pins": [
                    {
                        "identity": "sparkle",
                        "location": "https://github.com/sparkle-project/Sparkle.git",
                        "state": {"version": "2.6.0"},
                    },
                    {
                        "identity": "codeeditor",
                        "location": "https://github.com/lo-cafe/CodeEditor.git",
                        "state": {"branch": "develop", "revision": "abc123"},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "App.swift").write_text("import Sparkle\nimport CodeEditor\n", encoding="utf-8")

    parsed = parse_package_resolved(pr, root=tmp_path)
    assert len(parsed) == 2
    by_pkg = {pkg.lower(): ver for _, pkg, ver, _ in parsed}
    assert by_pkg["github.com/sparkle-project/sparkle"] == "2.6.0"
    assert by_pkg["github.com/lo-cafe/codeeditor"] == ""

    idx = get_workspace_index(tmp_path, force_refresh=True)
    assert idx.file_counts["swift"] == 1
    assert idx.query("SwiftURL", "github.com/sparkle-project/Sparkle").status == "REACHABLE_DIRECT"

    reports = scan_repository(tmp_path, offline=True)
    assert any(r.package == "github.com/sparkle-project/sparkle" and r.final_verdict == Verdict.AFFECTED_CONFIRMED for r in reports)


def test_mcp_10_tools_and_server_genai_handlers():
    list_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert list_resp is not None
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(names) == 10
    assert "trustgate_adversarial_debate" in names
    assert "trustgate_parse_advisory" in names

    d_out = handle_debate_payload({"package": "requests", "affected_range": ">=2.3.0 and <2.31.0", "offline": True})
    assert d_out["gated_verdict"] == "INSUFFICIENT_EVIDENCE"

    p_out = handle_parse_advisory_payload({"raw_text": "CVE-2023-1234 affects package requests >=2.3.0 and <2.31.0", "offline": True})
    assert p_out["final_verdict"] == "INSUFFICIENT_EVIDENCE"


def test_real_world_portfolio_and_nootch_audits_exist():
    nootch = Path("results/nootch_oc_audit.json")
    port = Path("results/portfolio_audit.json")
    assert nootch.exists()
    assert port.exists()
    p_data = json.loads(port.read_text(encoding="utf-8"))
    assert p_data["projects_audited"] >= 10
    assert p_data["total_source_files_indexed"] >= 1000
