"""Unit tests for the TrustGate repository scanner, CLI formatter, and MCP server."""

from __future__ import annotations

from src.cli import format_markdown_report
from src.mcp_server import handle_request
from src.scanner import scan_repository
from src.schemas import Verdict


def test_scan_demo_repo_detects_all_four_verdict_types():
    reports = scan_repository("examples/demo_repo")
    assert len(reports) == 6
    by_pkg = {r.package: r for r in reports}

    # 1. Vulnerable pinned version -> AFFECTED_CONFIRMED
    assert by_pkg["urllib3"].final_verdict == Verdict.AFFECTED_CONFIRMED
    assert not by_pkg["urllib3"].gate_intervened
    assert by_pkg["urllib3"].ablation_probe is not None
    assert by_pkg["urllib3"].ablation_probe.passed_sensitivity_check

    # 2. Unpinned dependency -> INSUFFICIENT_EVIDENCE (Gate blocks raw LLM confirmation)
    assert by_pkg["requests"].raw_llm_verdict == Verdict.AFFECTED_CONFIRMED
    assert by_pkg["requests"].final_verdict == Verdict.INSUFFICIENT_EVIDENCE
    assert by_pkg["requests"].gate_intervened

    # 3. Patched safe version -> NOT_AFFECTED_CONFIRMED
    assert by_pkg["cryptography"].final_verdict == Verdict.NOT_AFFECTED_CONFIRMED

    # 4. Cross-file conflict (requirements.txt vs Dockerfile) -> CONFLICTING_EVIDENCE
    assert by_pkg["flask"].final_verdict == Verdict.CONFLICTING_EVIDENCE
    assert by_pkg["flask"].gate_intervened


def test_mcp_server_tools_list_and_call():
    init_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp is not None and "result" in init_resp

    list_resp = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert "trustgate_scan_repo" in tool_names
    assert "trustgate_stress_test_case" in tool_names
    assert "trustgate_benchmark_report" in tool_names

    call_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "trustgate_scan_repo", "arguments": {"path": "examples/demo_repo"}},
        }
    )
    assert call_resp is not None
    text = call_resp["result"]["content"][0]["text"]
    assert "TrustGate Vulnerability Triage Report" in text
    assert "BLOCKED_UNSUPPORTED_CONFIRMATION" in text
