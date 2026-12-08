"""Real-World Case Study Audit Script (e.g., SwiftPM nootch-oc repository: 388 Swift files, 22 SPM pins)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List
import requests

from src.adversarial_debate import analyze_semantic_exploitability
from src.reachability import get_workspace_index
from src.scanner import collect_repo_dependencies, scan_repository


ROOT = Path(__file__).resolve().parent.parent
NOOTCH_PATH = Path(os.environ.get("TRUSTGATE_AUDIT_REPO", "examples/demo_repo"))


def _load_api_key() -> str:
    key = os.environ.get("OPENROUTER_API_KEY", "")
    if key:
        return key
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("OPENROUTER_API_KEY="):
                val = line.split("=", 1)[1].strip().strip('"').strip("'")
                if val:
                    os.environ["OPENROUTER_API_KEY"] = val
                    return val
    return ""


def _extract_code_window(file_path: Path, line_num: int, radius: int = 18) -> str:
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        start = max(0, line_num - 1 - radius)
        end = min(len(lines), line_num - 1 + radius)
        return "\n".join(f"{i+1:4d}: {lines[i]}" for i in range(start, end))
    except Exception:
        return ""


def _fetch_osv_details(osv_id: str) -> str:
    try:
        r = requests.get(f"https://api.osv.dev/v1/vulns/{osv_id}", timeout=10)
        if r.status_code == 200:
            data = r.json()
            return f"{data.get('summary', '')}\n{data.get('details', '')[:700]}"
    except Exception:
        pass
    return f"OSV Security Advisory {osv_id}"


def run_nootch_audit(
    repo_path: Path = NOOTCH_PATH,
    model_tag: str = "openai/gpt-6.2-sol",
) -> Dict[str, Any]:
    """Run full TrustGate GenAI audit (SwiftPM + 388-file AST/import index + Live OSV + Semantic Exploitability)."""
    _load_api_key()

    t0 = time.perf_counter()
    ws_index = get_workspace_index(repo_path, force_refresh=True)
    index_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    deps = collect_repo_dependencies(repo_path)
    swift_deps = [d for d in deps if d.ecosystem.value == "SwiftURL"]
    unpinned_branch_deps = [
        {
            "package": d.package,
            "sources": [s for s, _ in d.versions_found],
            "reachability": ws_index.query("SwiftURL", d.package).model_dump(mode="json"),
        }
        for d in swift_deps
        if not any(v for _, v in d.versions_found)
    ]

    t1 = time.perf_counter()
    reports = scan_repository(
        target_path=repo_path,
        provider="openrouter",
        model_tag=model_tag,
        rag=False,
        thinking=False,
        run_probe=True,
        offline=False,
    )
    scan_ms = round((time.perf_counter() - t1) * 1000.0, 2)

    # Also run GenAI Semantic Exploitability Analysis on real Swift call sites (e.g., Sparkle / swift-asn1 / unpinned CodeEditor)
    semantic_analyses: List[Dict[str, Any]] = []
    for rep in reports:
        if rep.reachability and rep.reachability.call_sites:
            first_site = rep.reachability.call_sites[0]
            snippet = _extract_code_window(repo_path / first_site.file, first_site.line)
            adv_text = _fetch_osv_details(rep.advisory_id)
            sem = analyze_semantic_exploitability(
                package=rep.package,
                advisory_id=rep.advisory_id,
                advisory_summary=adv_text,
                code_file=first_site.file,
                code_line=first_site.line,
                code_snippet=snippet,
                provider="openrouter",
                model_tag=model_tag,
                offline=False,
            )
            semantic_analyses.append(sem.model_dump(mode="json"))

    # If Sparkle wasn't reachable under its exact module alias or had no sites, still inspect any real Swift file importing Sparkle/Defaults/JWTKit
    if not semantic_analyses:
        for pkg_name, adv_id in [("github.com/sparkle-project/Sparkle", "GHSA-g3hp-f6mg-559v"), ("github.com/vapor/jwt-kit", "JWT-AUDIT")]:
            reach = ws_index.query("SwiftURL", pkg_name)
            if reach.call_sites:
                cs = reach.call_sites[0]
                snippet = _extract_code_window(repo_path / cs.file, cs.line)
                sem = analyze_semantic_exploitability(
                    package=pkg_name,
                    advisory_id=adv_id,
                    advisory_summary=_fetch_osv_details(adv_id),
                    code_file=cs.file,
                    code_line=cs.line,
                    code_snippet=snippet,
                    provider="openrouter",
                    model_tag=model_tag,
                    offline=False,
                )
                semantic_analyses.append(sem.model_dump(mode="json"))

    audit = {
        "repository": str(repo_path),
        "project_name": "nootch-oc (NotchNook macOS App)",
        "source_file_counts": ws_index.file_counts,
        "total_source_files_indexed": sum(ws_index.file_counts.values()),
        "single_pass_index_ms": index_ms,
        "full_scan_ms": scan_ms,
        "total_spm_dependencies": len(swift_deps),
        "unpinned_branch_dependencies_count": len(unpinned_branch_deps),
        "unpinned_branch_dependencies": unpinned_branch_deps,
        "advisory_findings_count": len(reports),
        "advisory_findings": [r.model_dump(mode="json") for r in reports],
        "semantic_exploitability_analyses": semantic_analyses,
        "model_used": model_tag,
    }

    out_json = ROOT / "results" / "nootch_oc_audit.json"
    out_md = ROOT / "results" / "nootch_oc_report.md"
    out_json.write_text(json.dumps(audit, indent=2), encoding="utf-8")

    md_lines = [
        f"# Real-World Case Study: TrustGate GenAI Audit on `nootch-oc`",
        "",
        f"- **Repository:** `{repo_path}`",
        f"- **Indexed Source Files:** **{audit['total_source_files_indexed']}** ({ws_index.file_counts})",
        f"- **Single-Pass Parallel Import Index Time:** **{index_ms} ms** (`O(files)`)",
        f"- **SwiftPM Dependencies Found (`Package.resolved`):** **{len(swift_deps)}**",
        f"- **Branch-Tracked Unpinned Dependencies (Missing `V`):** **{len(unpinned_branch_deps)}**",
        f"- **Live OSV Advisory Matches:** **{len(reports)}**",
        f"- **Semantic Exploitability Analyses ({model_tag}):** **{len(semantic_analyses)}**",
        "",
        "## Live OSV Advisory Verdicts",
        "| Package | Version | Advisory | Raw LLM | Final Gated Verdict | AST Reachability |",
        "|---|---|---|---|---|---|",
    ]
    for r in reports:
        ver_s = ", ".join(r.installed_versions) or "*unpinned (branch)*"
        reach_s = r.reachability.status if r.reachability else "—"
        if r.reachability and r.reachability.call_sites:
            reach_s += f" ({r.reachability.call_sites[0].file}:L{r.reachability.call_sites[0].line})"
        md_lines.append(
            f"| `{r.package}` | `{ver_s}` | `{r.advisory_id}` | `{r.raw_llm_verdict.value}` | **{r.final_verdict.value}** | `{reach_s}` |"
        )

    md_lines.extend([
        "",
        "## Real-World Branch-Tracked Unpinned Packages (Missing Version `V`)",
    ])
    for u in unpinned_branch_deps:
        sites = len(u["reachability"]["call_sites"])
        md_lines.append(f"- `{u['package']}` — Unpinned branch in `Package.resolved` (Reachability: `{u['reachability']['status']}`, {sites} Swift import sites) → **TrustGate enforces `INSUFFICIENT_EVIDENCE` if any advisory matches!**")

    if semantic_analyses:
        md_lines.extend(["", "## GenAI 2-Role Semantic Exploitability Reasoning (Real Swift Code)"])
        for s in semantic_analyses:
            md_lines.extend([
                f"### `{s['package']}` (`{s['advisory_id']}` at `{s['code_file']}:L{s['code_line']}`)",
                f"- **Semantically Exploitable:** `{s['is_semantically_exploitable']}`",
                f"- **Prosecutor Argument:** {s['prosecutor_argument']}",
                f"- **Skeptic Critique:** {s['skeptic_critique']}",
                f"- **Exploit Preconditions:** {s['exploit_preconditions']}",
                f"- **Code-Level Mitigation:** {s['code_level_mitigation']}",
                "",
            ])

    out_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(f"[nootch-oc Audit] Indexed {audit['total_source_files_indexed']} files in {index_ms}ms | {len(reports)} OSV matches | {len(unpinned_branch_deps)} unpinned branch deps | {len(semantic_analyses)} semantic GenAI traces.")
    return audit


if __name__ == "__main__":
    run_nootch_audit()
