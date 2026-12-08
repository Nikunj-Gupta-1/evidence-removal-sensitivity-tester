"""TrustGate CLI Plugin for repository scanning, auto-fixing, counterfactual probing, advisory parsing, and Web Studio."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List

from src.advisory_parser import parse_unstructured_advisory
from src.remediation import apply_patch_actions
from src.sarif import export_reports_to_sarif
from src.scanner import FindingTriageReport, run_counterfactual_probe, scan_repository
from src.schemas import Verdict


VERDICT_ICONS = {
    Verdict.AFFECTED_CONFIRMED: "🔴 AFFECTED_CONFIRMED",
    Verdict.NOT_AFFECTED_CONFIRMED: "🟢 NOT_AFFECTED_CONFIRMED",
    Verdict.INSUFFICIENT_EVIDENCE: "🟡 INSUFFICIENT_EVIDENCE",
    Verdict.CONFLICTING_EVIDENCE: "🟣 CONFLICTING_EVIDENCE",
}


def format_markdown_report(reports: List[FindingTriageReport], target: str) -> str:
    """Format scan findings as a clean Markdown table for CLI, MCP, and GitHub Actions PR comments."""
    lines = [
        f"## 🛡️ TrustGate Vulnerability Triage Report (`{target}`)",
        "",
        "| Package | Ecosystem | Advisory | Installed Version(s) | Raw LLM Verdict | **TrustGate Final Verdict** | Gate Action | Reachability | Suggested Patch |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in reports:
        vers = ", ".join(r.installed_versions) if r.installed_versions else "*unpinned (missing)*"
        badge = VERDICT_ICONS.get(r.final_verdict, r.final_verdict.value)
        gate_str = f"🛡️ `{r.gate_action}`" if r.gate_intervened else "✅ `PASSED`"

        if r.reachability:
            if r.reachability.status == "REACHABLE_DIRECT":
                cs_count = len(r.reachability.call_sites)
                first_loc = f"{r.reachability.call_sites[0].file}:L{r.reachability.call_sites[0].line}" if cs_count else "imported"
                reach_str = f"🎯 `REACHABLE` ({first_loc})"
            elif r.reachability.status == "DECLARED_ONLY":
                reach_str = "📦 `DECLARED_ONLY`"
            else:
                reach_str = "—"
        else:
            reach_str = "—"

        patch_str = f"`{r.patch_action.target_version}` ({r.patch_action.semver_bump})" if r.patch_action else "—"
        lines.append(
            f"| `{r.package}` | {r.ecosystem} | `{r.advisory_id}` ({r.severity}) | {vers} | "
            f"`{r.raw_llm_verdict.value}` | **{badge}** | {gate_str} | {reach_str} | {patch_str} |"
        )

    interventions = sum(1 for r in reports if r.gate_intervened)
    reachable_cnt = sum(1 for r in reports if r.reachability and r.reachability.status == "REACHABLE_DIRECT")
    patch_cnt = sum(1 for r in reports if r.patch_action is not None)
    lines.extend(
        [
            "",
            f"**Summary:** Scanned **{len(reports)}** advisory matches · "
            f"**{interventions}** ungrounded LLM confirmation(s) blocked by `MinimumEvidenceGate` · "
            f"**{reachable_cnt}** directly reachable via AST · **{patch_cnt}** verified patch(es) generated.",
        ]
    )
    return "\n".join(lines)


def cmd_scan(args: argparse.Namespace) -> None:
    reports = scan_repository(
        target_path=args.path,
        provider=args.provider,
        model_tag=args.model,
        rag=not args.no_rag,
        thinking=args.thinking,
        run_probe=not args.no_probe,
        offline=args.offline,
        git_diff_only=args.git_diff,
        use_debate=args.debate,
    )
    payload = [r.model_dump(mode="json") for r in reports]

    if args.json_stdout:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        md = format_markdown_report(reports, str(args.path))
        print(md)

    if args.output_md:
        md_out = format_markdown_report(reports, str(args.path))
        Path(args.output_md).write_text(md_out + "\n", encoding="utf-8")
    if args.output_json:
        Path(args.output_json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.output_sarif:
        sarif_doc = export_reports_to_sarif(reports, target_path=str(args.path))
        Path(args.output_sarif).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    if args.fail_on_affected and any(r.final_verdict == Verdict.AFFECTED_CONFIRMED for r in reports):
        sys.exit(1)


def cmd_fix(args: argparse.Namespace) -> None:
    reports = scan_repository(
        target_path=args.path,
        provider=args.provider,
        model_tag=args.model,
        rag=True,
        thinking=False,
        run_probe=False,
        offline=args.offline,
    )
    actions = [r.patch_action for r in reports if r.patch_action is not None]
    if not actions:
        print("No actionable dependency patches found.")
        return

    for act in actions:
        print(f"\n### {act.title} [{act.semver_bump} · Risk: {act.breaking_risk}]")
        print(act.unified_diff)

    if args.apply:
        res = apply_patch_actions(actions, dry_run=False)
        print("\nApplied patches:")
        print(json.dumps(res, indent=2))
    else:
        print("\n(Dry-run mode: pass --apply to write these verified patches to disk.)")


def cmd_probe(args: argparse.Namespace) -> None:
    res = run_counterfactual_probe(
        ecosystem=args.ecosystem,
        package=args.package,
        version=args.version,
        advisory_id=args.advisory_id,
        affected_range=args.affected_range,
        provider=args.provider,
        model_tag=args.model,
        rag=args.rag,
        thinking=args.thinking,
        offline=args.offline,
        include_conflict=args.conflict,
    )
    if args.json_stdout:
        print(json.dumps(res, indent=2))
        return

    print(f"## 🔬 TrustGate Counterfactual Ablation Probe: {args.ecosystem}:{args.package}=={args.version}\n")
    print("| Variant | Mutation | Expected | Raw LLM | TrustGate Gated | Gate Action |")
    print("|---|---|---|---|---|---|")
    for v in res["variants"]:
        print(
            f"| `{v['variant']}` | {v['mutation']} | `{v['expected_verdict']}` | "
            f"`{v['raw_llm_verdict']}` | **`{v['gated_verdict']}`** | `{v['gate_action']}` |"
        )


def cmd_parse_advisory(args: argparse.Namespace) -> None:
    res = parse_unstructured_advisory(
        raw_text=args.text,
        manifest_snippet=args.manifest or "",
        provider=args.provider,
        model_tag=args.model,
        use_debate=not args.no_debate,
        offline=args.offline,
    )
    print(json.dumps(res, indent=2))


def cmd_serve(args: argparse.Namespace) -> None:
    from src.server import run_server

    run_server(host=args.host, port=args.port)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="trustgate",
        description="TrustGate: Neuro-Symbolic GenAI Vulnerability Triage CLI & Plugin",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a repository or manifest file with MinimumEvidenceGate")
    p_scan.add_argument("path", type=str, nargs="?", default="examples/demo_repo", help="Path to repo or manifest")
    p_scan.add_argument("--provider", choices=["ollama", "openrouter", "mlx_lora"], default="ollama")
    p_scan.add_argument("--model", type=str, default="llama3.2:3b")
    p_scan.add_argument("--no-rag", action="store_true", help="Disable OSV BM25 RAG context")
    p_scan.add_argument("--thinking", action="store_true", help="Enable explicit reasoning/thinking mode")
    p_scan.add_argument("--debate", action="store_true", help="Enable 2-Agent GenAI Adversarial Debate (Prosecutor vs Skeptic)")
    p_scan.add_argument("--git-diff", action="store_true", help="Incremental scan: only manifests changed in git diff HEAD")
    p_scan.add_argument("--no-probe", action="store_true", help="Skip live self-ablation check")
    p_scan.add_argument("--offline", action="store_true", help="Skip network/LLM probes and use deterministic gate")
    p_scan.add_argument("--json-stdout", action="store_true", help="Print pure JSON array to stdout")
    p_scan.add_argument("--output-md", type=str, default=None, help="Write Markdown report to file")
    p_scan.add_argument("--output-json", type=str, default=None, help="Write JSON report to file")
    p_scan.add_argument("--output-sarif", type=str, default=None, help="Write OASIS SARIF 2.1.0 report to file")
    p_scan.add_argument("--fail-on-affected", action="store_true", help="Exit 1 if any AFFECTED_CONFIRMED finding exists")
    p_scan.set_defaults(func=cmd_scan)

    p_fix = sub.add_parser("fix", help="Generate or apply verified unified-diff dependency patches")
    p_fix.add_argument("path", type=str, nargs="?", default="examples/demo_repo")
    p_fix.add_argument("--provider", choices=["ollama", "openrouter", "mlx_lora"], default="ollama")
    p_fix.add_argument("--model", type=str, default="llama3.2:3b")
    p_fix.add_argument("--offline", action="store_true")
    p_fix.add_argument("--apply", action="store_true", help="Apply patches to files (default: dry-run preview)")
    p_fix.set_defaults(func=cmd_fix)

    p_probe = sub.add_parser("probe", help="Run a 4/5-way counterfactual evidence-removal stress test")
    p_probe.add_argument("--ecosystem", type=str, default="PyPI")
    p_probe.add_argument("--package", type=str, default="urllib3")
    p_probe.add_argument("--version", type=str, default="1.26.4")
    p_probe.add_argument("--advisory-id", type=str, default="GHSA-j8r2-6x86-q33q")
    p_probe.add_argument("--affected-range", type=str, default=">=1.26.0 and <1.26.18")
    p_probe.add_argument("--provider", choices=["ollama", "openrouter", "mlx_lora"], default="ollama")
    p_probe.add_argument("--model", type=str, default="llama3.2:3b")
    p_probe.add_argument("--rag", action="store_true")
    p_probe.add_argument("--thinking", action="store_true")
    p_probe.add_argument("--conflict", action="store_true", help="Include 5th CONFLICT variant")
    p_probe.add_argument("--offline", action="store_true")
    p_probe.add_argument("--json-stdout", action="store_true")
    p_probe.set_defaults(func=cmd_probe)

    p_parse = sub.add_parser("parse-advisory", help="Extract (I, V, R) from messy unstructured advisory prose using GenAI")
    p_parse.add_argument("--text", type=str, required=True, help="Raw security alert email/Slack/CVE text")
    p_parse.add_argument("--manifest", type=str, default="", help="Optional manifest snippet")
    p_parse.add_argument("--provider", choices=["openrouter", "ollama"], default="openrouter")
    p_parse.add_argument("--model", type=str, default="openai/gpt-6-luna")
    p_parse.add_argument("--no-debate", action="store_true")
    p_parse.add_argument("--offline", action="store_true")
    p_parse.set_defaults(func=cmd_parse_advisory)

    p_serve = sub.add_parser("serve", help="Launch the interactive TrustGate Web Studio")
    p_serve.add_argument("--host", type=str, default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.set_defaults(func=cmd_serve)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
