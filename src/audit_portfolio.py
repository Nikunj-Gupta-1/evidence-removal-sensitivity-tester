"""Multi-Project Real-World Portfolio Audit across a workspace root directory (read-only)."""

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
PROJECTS_ROOT = Path(os.environ.get("TRUSTGATE_PROJECTS_ROOT", "."))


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

SKIP_PROJECTS = {"GENAI PROJECT", ".git", ".venv", ".venv-mlx", "node_modules"}


def _extract_snippet(file_path: Path, line_num: int, radius: int = 16) -> str:
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        start = max(0, line_num - 1 - radius)
        end = min(len(lines), line_num - 1 + radius)
        return "\n".join(f"{i+1:4d}: {lines[i]}" for i in range(start, end))
    except Exception:
        return ""


def _fetch_osv_summary(osv_id: str) -> str:
    try:
        r = requests.get(f"https://api.osv.dev/v1/vulns/{osv_id}", timeout=8)
        if r.status_code == 200:
            d = r.json()
            return f"{d.get('summary', '')}\n{d.get('details', '')[:650]}"
    except Exception:
        pass
    return f"OSV Advisory {osv_id}"


def run_portfolio_audit(model_tag: str = "openai/gpt-6.2-sol") -> Dict[str, Any]:
    _load_api_key()
    project_dirs = sorted(
        [p for p in PROJECTS_ROOT.iterdir() if p.is_dir() and not p.name.startswith(".") and p.name not in SKIP_PROJECTS]
    )

    project_results: List[Dict[str, Any]] = []
    total_files = 0
    total_deps = 0
    total_unpinned = 0
    total_findings = 0
    total_gate_blocks = 0
    total_index_ms = 0.0
    ecosystems_seen: Dict[str, int] = {}
    semantic_traces: List[Dict[str, Any]] = []

    for proj in project_dirs:
        t0 = time.perf_counter()
        ws_idx = get_workspace_index(proj, force_refresh=True)
        idx_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        f_cnt = sum(ws_idx.file_counts.values())

        deps = collect_repo_dependencies(proj)
        if not deps and f_cnt == 0:
            continue

        unpinned_cnt = sum(1 for d in deps if not any(v for _, v in d.versions_found))
        for d in deps:
            ecosystems_seen[d.ecosystem.value] = ecosystems_seen.get(d.ecosystem.value, 0) + 1

        # Scan with offline=True for fast deterministic + local OSV matching across all repos,
        # and also include live OSV for SwiftURL/nootch-oc
        use_offline = proj.name != "nootch-oc"
        reports = scan_repository(
            target_path=proj,
            provider="openrouter",
            model_tag="openai/gpt-6-luna",
            rag=False,
            thinking=False,
            run_probe=False,
            offline=use_offline,
        )

        gate_blocks = sum(1 for r in reports if r.gate_intervened)
        affected_cnt = sum(1 for r in reports if r.final_verdict.value == "AFFECTED_CONFIRMED")
        reachable_hits = sum(1 for r in reports if r.reachability and r.reachability.status == "REACHABLE_DIRECT")

        total_files += f_cnt
        total_deps += len(deps)
        total_unpinned += unpinned_cnt
        total_findings += len(reports)
        total_gate_blocks += gate_blocks
        total_index_ms += idx_ms

        # Run live 2-Agent GenAI Semantic Exploitability on up to 1 reachable finding per diverse language (max 4 total!)
        if len(semantic_traces) < 4:
            for rep in reports:
                if rep.reachability and rep.reachability.call_sites and rep.final_verdict.value in (
                    "AFFECTED_CONFIRMED",
                    "INSUFFICIENT_EVIDENCE",
                    "NOT_AFFECTED_CONFIRMED",
                ):
                    already_eco = {t.get("ecosystem") for t in semantic_traces}
                    if rep.ecosystem in already_eco and len(semantic_traces) >= 2:
                        continue
                    cs = rep.reachability.call_sites[0]
                    snippet = _extract_snippet(proj / cs.file, cs.line)
                    if snippet.strip():
                        sem = analyze_semantic_exploitability(
                            package=rep.package,
                            advisory_id=rep.advisory_id,
                            advisory_summary=_fetch_osv_summary(rep.advisory_id),
                            code_file=f"{proj.name}/{cs.file}",
                            code_line=cs.line,
                            code_snippet=snippet,
                            provider="openrouter",
                            model_tag=model_tag,
                            offline=False,
                        )
                        rec = sem.model_dump(mode="json")
                        rec["project"] = proj.name
                        rec["ecosystem"] = rep.ecosystem
                        rec["final_verdict"] = rep.final_verdict.value
                        semantic_traces.append(rec)
                        break

        project_results.append(
            {
                "project": proj.name,
                "source_files": ws_idx.file_counts,
                "total_source_files": f_cnt,
                "index_ms": idx_ms,
                "dependencies_parsed": len(deps),
                "unpinned_dependencies": unpinned_cnt,
                "advisory_matches": len(reports),
                "confirmed_affected": affected_cnt,
                "gate_blocks": gate_blocks,
                "ast_reachable_findings": reachable_hits,
                "sample_findings": [
                    {
                        "package": r.package,
                        "ecosystem": r.ecosystem,
                        "advisory_id": r.advisory_id,
                        "installed_versions": r.installed_versions,
                        "raw_llm_verdict": r.raw_llm_verdict.value,
                        "final_verdict": r.final_verdict.value,
                        "gate_action": r.gate_action,
                        "reachability": r.reachability.status if r.reachability else None,
                    }
                    for r in reports[:10]
                ],
            }
        )

    out = {
        "projects_root": str(PROJECTS_ROOT),
        "projects_audited": len(project_results),
        "total_source_files_indexed": total_files,
        "total_index_ms": round(total_index_ms, 2),
        "total_dependencies_parsed": total_deps,
        "total_unpinned_dependencies": total_unpinned,
        "total_advisory_matches": total_findings,
        "total_gate_blocks": total_gate_blocks,
        "ecosystems_distribution": ecosystems_seen,
        "projects": project_results,
        "cross_language_semantic_traces": semantic_traces,
    }

    (ROOT / "results" / "portfolio_audit.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(
        f"[Portfolio Audit] Audited {len(project_results)} real projects | "
        f"{total_files} source files indexed in {total_index_ms:.1f}ms | "
        f"{total_deps} deps ({total_unpinned} unpinned!) | "
        f"{total_findings} advisory matches ({total_gate_blocks} gate blocks) | "
        f"{len(semantic_traces)} cross-language GenAI semantic traces."
    )
    return out


if __name__ == "__main__":
    run_portfolio_audit()
