"""Comprehensive unit & integration tests for TrustGate v2.0 neuro-symbolic modules."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys

from src.mcp_server import handle_request
from src.rag_store import OSVRagStore
from src.reachability import analyze_package_reachability
from src.remediation import apply_patch_actions
from src.sarif import export_reports_to_sarif
from src.scanner import run_counterfactual_probe, scan_repository
from src.schemas import Verdict
from src.server import handle_probe_payload, handle_sarif_payload, handle_scan_payload


def test_ast_reachability_python_and_js():
    urllib3_r = analyze_package_reachability("examples/demo_repo", "PyPI", "urllib3")
    assert urllib3_r.status == "REACHABLE_DIRECT"
    assert any(cs.file == "app.py" and cs.line == 3 for cs in urllib3_r.call_sites)

    crypto_r = analyze_package_reachability("examples/demo_repo", "PyPI", "cryptography")
    assert crypto_r.status == "DECLARED_ONLY"

    axios_r = analyze_package_reachability("examples/demo_repo", "npm", "axios")
    assert axios_r.status == "REACHABLE_DIRECT"
    assert any(cs.file == "server.js" and cs.line == 2 for cs in axios_r.call_sites)

    lodash_r = analyze_package_reachability("examples/demo_repo", "npm", "lodash")
    assert lodash_r.status == "DECLARED_ONLY"


def test_remediation_unified_diffs_and_apply(tmp_path: Path):
    demo_copy = tmp_path / "demo_repo"
    shutil.copytree("examples/demo_repo", demo_copy)

    reports = scan_repository(demo_copy, offline=True)
    by_pkg = {r.package: r for r in reports}

    assert by_pkg["urllib3"].patch_action is not None
    assert by_pkg["urllib3"].patch_action.action_type == "UPGRADE_PIN"
    assert "1.26.18" in by_pkg["urllib3"].patch_action.new_line
    assert "--- a/requirements.txt" in by_pkg["urllib3"].patch_action.unified_diff

    assert by_pkg["requests"].patch_action is not None
    assert by_pkg["requests"].patch_action.action_type == "PIN_UNPINNED"
    assert "requests==2.31.0" in by_pkg["requests"].patch_action.new_line

    assert by_pkg["flask"].patch_action is not None
    assert by_pkg["flask"].patch_action.action_type == "RESOLVE_CONFLICT"
    assert "2.2.5" in by_pkg["flask"].patch_action.new_line

    actions = [r.patch_action for r in reports if r.patch_action is not None]
    dry = apply_patch_actions(actions, dry_run=True)
    assert all(not d["applied"] for d in dry)

    applied = apply_patch_actions(actions, dry_run=False)
    assert any(d["applied"] for d in applied)

    # Re-scanning after applying fixes should resolve conflicts & unpinned packages
    after = scan_repository(demo_copy, offline=True)
    after_by_pkg = {r.package: r for r in after}
    assert after_by_pkg["urllib3"].final_verdict == Verdict.NOT_AFFECTED_CONFIRMED
    assert after_by_pkg["requests"].final_verdict == Verdict.NOT_AFFECTED_CONFIRMED
    assert after_by_pkg["flask"].final_verdict == Verdict.NOT_AFFECTED_CONFIRMED


def test_sarif_2_1_0_export():
    reports = scan_repository("examples/demo_repo", offline=True)
    sarif = export_reports_to_sarif(reports, target_path="examples/demo_repo")
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "TrustGate"
    results = sarif["runs"][0]["results"]
    assert len(results) == 6
    for res in results:
        assert res["ruleId"] in {"TG001", "TG002", "TG003", "TG004"}
        assert "physicalLocation" in res["locations"][0]


def test_bm25_rag_retrieval():
    store = OSVRagStore()
    hits = store.retrieve("PyPI urllib3 advisory affected version", top_k=2)
    assert len(hits) >= 1
    assert "bm25_score" in hits[0]
    assert hits[0]["bm25_score"] > 0.0


def test_lockfile_and_pyproject_resolution(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "sample"\ndependencies = ["urllib3==1.26.4"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        '{"name": "web", "dependencies": {"lodash": "*"}}',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        '{"name": "web", "packages": {"node_modules/lodash": {"version": "4.17.19"}}}',
        encoding="utf-8",
    )
    reports = scan_repository(tmp_path, offline=True)
    by_pkg = {r.package: r for r in reports}
    assert by_pkg["urllib3"].final_verdict == Verdict.AFFECTED_CONFIRMED
    assert by_pkg["lodash"].final_verdict == Verdict.AFFECTED_CONFIRMED
    assert "4.17.19" in by_pkg["lodash"].installed_versions


def test_counterfactual_probe_and_server_endpoints():
    probe = run_counterfactual_probe(
        ecosystem="PyPI",
        package="urllib3",
        version="1.26.4",
        advisory_id="GHSA-j8r2-6x86-q33q",
        affected_range=">=1.26.0 and <1.26.18",
        offline=True,
        include_conflict=True,
    )
    assert len(probe["variants"]) == 5
    by_var = {v["variant"]: v for v in probe["variants"]}
    assert by_var["FULL"]["gated_verdict"] == "AFFECTED_CONFIRMED"
    assert by_var["REMOVE_IDENTITY"]["gated_verdict"] == "INSUFFICIENT_EVIDENCE"
    assert by_var["REMOVE_VERSION"]["gated_verdict"] == "INSUFFICIENT_EVIDENCE"
    assert by_var["REMOVE_RANGE"]["gated_verdict"] == "INSUFFICIENT_EVIDENCE"
    assert by_var["CONFLICT"]["gated_verdict"] == "CONFLICTING_EVIDENCE"

    scan_out = handle_scan_payload({"mode": "demo_repo", "offline": True})
    assert scan_out["total_findings"] == 6
    assert scan_out["reachable_count"] == 4
    sarif_out = handle_sarif_payload({"mode": "demo_repo", "offline": True})
    assert sarif_out["version"] == "2.1.0"
    probe_out = handle_probe_payload({"offline": True})
    assert len(probe_out["variants"]) == 5


def test_mcp_8_tools_and_resources():
    list_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert list_resp is not None
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(names) >= 8
    assert {
        "trustgate_scan_repo",
        "trustgate_triage_finding",
        "trustgate_counterfactual_probe",
        "trustgate_reachability_check",
        "trustgate_generate_patch",
        "trustgate_export_sarif",
        "trustgate_stress_test_case",
        "trustgate_benchmark_report",
    }.issubset(names)

    res_list = handle_request({"jsonrpc": "2.0", "id": 2, "method": "resources/list"})
    assert res_list is not None
    uris = {r["uri"] for r in res_list["result"]["resources"]}
    assert "ui://trustgate/studio.html" in uris

    res_read = handle_request(
        {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "ui://trustgate/studio.html"}}
    )
    assert res_read is not None
    assert "TrustGate Studio" in res_read["result"]["contents"][0]["text"]


def test_cli_json_sarif_and_fail_exit(tmp_path: Path):
    sarif_file = tmp_path / "out.sarif"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "src.cli",
            "scan",
            "examples/demo_repo",
            "--offline",
            "--json-stdout",
            "--output-sarif",
            str(sarif_file),
            "--fail-on-affected",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert len(data) == 6
    assert sarif_file.exists()
    assert json.loads(sarif_file.read_text(encoding="utf-8"))["version"] == "2.1.0"
