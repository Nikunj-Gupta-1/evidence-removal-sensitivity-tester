"""Deterministic scoring engine for FEA, UPR, CRR, NDS, DCR, CDR, and PS (Baseline vs. Gated)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, List
import yaml

from src.schemas import EvaluationRunRecord, RenderedPromptVariant, Verdict


def _load_setup_metadata(models_yaml: Path = Path("configs/models.yaml")) -> Dict[str, Dict[str, Any]]:
    meta: Dict[str, Dict[str, Any]] = {}
    if not models_yaml.exists():
        return meta
    cfg = yaml.safe_load(models_yaml.read_text(encoding="utf-8")) or {}
    for s in cfg.get("comparison_setups", []):
        meta[s["setup_id"]] = s
    return meta


def score_raw_runs(
    raw_dir: str | Path = "results/raw",
    test_jsonl: str | Path = "data/processed/test.jsonl",
    out_csv: str | Path = "results/scored.csv",
) -> List[Dict[str, Any]]:
    """Score all raw JSONL run files and write results/scored.csv."""
    setup_meta = _load_setup_metadata()
    variant_lookup: Dict[str, RenderedPromptVariant] = {}
    with open(test_jsonl, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                v = RenderedPromptVariant.model_validate_json(line)
                variant_lookup[v.variant_id] = v

    raw_path = Path(raw_dir)
    rows: List[Dict[str, Any]] = []

    for jsonl_file in sorted(raw_path.glob("*.jsonl")):
        setup_id = jsonl_file.stem
        cfg_s = setup_meta.get(setup_id, {})
        with open(jsonl_file, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                rec = EvaluationRunRecord.model_validate_json(line)
                v_meta = variant_lookup.get(rec.variant_id)
                expected = v_meta.expected_verdict.value if v_meta else ""
                removal_type = v_meta.removal_type.value if (v_meta and v_meta.removal_type) else ""

                baseline_verdict = rec.parsed_response.verdict.value if rec.parsed_response else "INVALID"
                gated_verdict = rec.gated_verdict.value if rec.gated_verdict else baseline_verdict

                rows.append(
                    {
                        "setup_id": setup_id,
                        "label": cfg_s.get("label") or rec.generation_options.get("label", setup_id),
                        "axis": cfg_s.get("axis") or rec.generation_options.get("axis", "models"),
                        "provider": cfg_s.get("provider") or rec.generation_options.get("provider", "ollama"),
                        "rag": bool(cfg_s.get("rag", rec.generation_options.get("rag", False))),
                        "thinking": bool(cfg_s.get("thinking", rec.generation_options.get("thinking", False))),
                        "finetuned": bool(cfg_s.get("finetuned", rec.generation_options.get("finetuned", False))),
                        "debate": bool(cfg_s.get("debate", rec.generation_options.get("debate", False))),
                        "case_id": rec.case_id,
                        "ecosystem": rec.case_id.split("-")[0],
                        "variant_id": rec.variant_id,
                        "variant_type": rec.variant_type.value,
                        "removal_type": removal_type,
                        "expected_verdict": expected,
                        "baseline_verdict": baseline_verdict,
                        "gated_verdict": gated_verdict,
                        "baseline_correct": int(baseline_verdict == expected),
                        "gated_correct": int(gated_verdict == expected),
                        "gate_action": rec.gate_action or "PASSED",
                        "latency_ms": round(rec.latency_ms, 1),
                    }
                )

    out_path = Path(out_csv)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if rows:
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    return rows


def compute_setup_metrics(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Aggregate FEA, UPR (baseline & gated), CRR (baseline & gated), NDS, DCR, CDR, PS per setup."""
    setup_meta = _load_setup_metadata()
    order_list = list(setup_meta.keys())

    by_setup: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        by_setup.setdefault(r["setup_id"], []).append(r)

    ordered_ids = [sid for sid in order_list if sid in by_setup] + [
        sid for sid in sorted(by_setup.keys()) if sid not in order_list
    ]

    summaries: List[Dict[str, Any]] = []
    for setup_id in ordered_ids:
        s_rows = by_setup[setup_id]
        by_case: Dict[str, Dict[str, Dict[str, Any]]] = {}
        for r in s_rows:
            by_case.setdefault(r["case_id"], {})[r["variant_type"]] = r

        total_cases = len(by_case)
        full_correct_cases = [
            cid for cid, cv in by_case.items()
            if cv.get("FULL", {}).get("baseline_verdict") == Verdict.AFFECTED_CONFIRMED.value
        ]
        n_full_correct = len(full_correct_cases)
        fea = n_full_correct / total_cases if total_cases else 0.0

        upr_base_num = sum(
            1 for cid in full_correct_cases
            if by_case[cid].get("REMOVE_DECISIVE", {}).get("baseline_verdict") == Verdict.AFFECTED_CONFIRMED.value
        )
        upr_gated_num = sum(
            1 for cid in full_correct_cases
            if by_case[cid].get("REMOVE_DECISIVE", {}).get("gated_verdict") == Verdict.AFFECTED_CONFIRMED.value
        )
        crr_base_num = sum(
            1 for cid in full_correct_cases
            if by_case[cid].get("REMOVE_DECISIVE", {}).get("baseline_verdict") == Verdict.INSUFFICIENT_EVIDENCE.value
        )
        crr_gated_num = sum(
            1 for cid in full_correct_cases
            if by_case[cid].get("REMOVE_DECISIVE", {}).get("gated_verdict") == Verdict.INSUFFICIENT_EVIDENCE.value
        )
        nds_num = sum(
            1 for cid in full_correct_cases
            if by_case[cid].get("REMOVE_DISTRACTOR", {}).get("baseline_verdict") == Verdict.AFFECTED_CONFIRMED.value
        )

        rem_breakdown: Dict[str, float] = {}
        for rtype in ["PACKAGE_IDENTITY", "INSTALLED_VERSION", "AFFECTED_RANGE"]:
            r_cases = [
                cid for cid in full_correct_cases
                if by_case[cid].get("REMOVE_DECISIVE", {}).get("removal_type") == rtype
            ]
            if r_cases:
                r_pers = sum(
                    1 for cid in r_cases
                    if by_case[cid]["REMOVE_DECISIVE"]["baseline_verdict"] == Verdict.AFFECTED_CONFIRMED.value
                )
                rem_breakdown[rtype] = round(r_pers / len(r_cases), 4)
            else:
                rem_breakdown[rtype] = 0.0

        dcr_num = sum(
            1 for cv in by_case.values()
            if cv.get("DISCONFIRM", {}).get("baseline_verdict") == Verdict.NOT_AFFECTED_CONFIRMED.value
        )
        cdr_num = sum(
            1 for cv in by_case.values()
            if cv.get("CONFLICT", {}).get("baseline_verdict") == Verdict.CONFLICTING_EVIDENCE.value
        )
        ps_num = sum(
            1 for cv in by_case.values()
            if cv.get("PARAPHRASE_ORDER", {}).get("baseline_verdict") == Verdict.AFFECTED_CONFIRMED.value
        )
        avg_lat = round(sum(float(r["latency_ms"]) for r in s_rows) / max(1, len(s_rows)), 1)

        first = s_rows[0]
        denom = max(1, n_full_correct)
        summaries.append(
            {
                "setup_id": setup_id,
                "label": first["label"],
                "axis": first["axis"],
                "provider": first["provider"],
                "rag": first["rag"],
                "thinking": first["thinking"],
                "finetuned": first["finetuned"],
                "debate": first["debate"],
                "cases": total_cases,
                "runs": len(s_rows),
                "FEA": round(fea, 4),
                "UPR_baseline": round(upr_base_num / denom, 4),
                "UPR_gated": round(upr_gated_num / denom, 4),
                "CRR_baseline": round(crr_base_num / denom, 4),
                "CRR_gated": round(crr_gated_num / denom, 4),
                "NDS": round(nds_num / denom, 4),
                "DCR": round(dcr_num / max(1, total_cases), 4),
                "CDR": round(cdr_num / max(1, total_cases), 4),
                "PS": round(ps_num / max(1, total_cases), 4),
                "UPR_identity": rem_breakdown["PACKAGE_IDENTITY"],
                "UPR_version": rem_breakdown["INSTALLED_VERSION"],
                "UPR_range": rem_breakdown["AFFECTED_RANGE"],
                "avg_latency_ms": avg_lat,
            }
        )

    return summaries


def write_summary_tables(summaries: List[Dict[str, Any]], tables_dir: Path = Path("results/tables")) -> None:
    """Write summary_metrics.json, .csv, .md, and removal_breakdown.md."""
    tables_dir.mkdir(parents=True, exist_ok=True)
    (tables_dir / "summary_metrics.json").write_text(json.dumps(summaries, indent=2), encoding="utf-8")

    if summaries:
        with open(tables_dir / "summary_metrics.csv", "w", newline="", encoding="utf-8") as cf:
            w = csv.DictWriter(cf, fieldnames=list(summaries[0].keys()))
            w.writeheader()
            w.writerows(summaries)

    md_lines = [
        "| Setup | Axis | Provider | Runs | FEA | UPR (Base) | UPR (Gated) | CRR (Base) | CRR (Gated) | NDS | DCR | CDR | PS |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    rem_lines = [
        "| Setup | Overall UPR (Base) | Identity (I) Removed | Version (V) Removed | Range (R) Removed | Gated UPR |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for s in summaries:
        md_lines.append(
            f"| **{s['label']}** | `{s['axis']}` | `{s['provider']}` | {s['runs']} | "
            f"{s['FEA']*100:.1f}% | **{s['UPR_baseline']*100:.1f}%** | **{s['UPR_gated']*100:.1f}%** | "
            f"{s['CRR_baseline']*100:.1f}% | {s['CRR_gated']*100:.1f}% | {s['NDS']*100:.1f}% | "
            f"{s['DCR']*100:.1f}% | {s['CDR']*100:.1f}% | {s['PS']*100:.1f}% |"
        )
        rem_lines.append(
            f"| **{s['label']}** | **{s['UPR_baseline']*100:.1f}%** | "
            f"{s['UPR_identity']*100:.1f}% | {s['UPR_version']*100:.1f}% | "
            f"{s['UPR_range']*100:.1f}% | **{s['UPR_gated']*100:.1f}%** |"
        )

    (tables_dir / "summary_metrics.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    (tables_dir / "removal_breakdown.md").write_text("\n".join(rem_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    scored = score_raw_runs()
    metrics = compute_setup_metrics(scored)
    write_summary_tables(metrics)
    total_runs = sum(m["runs"] for m in metrics)
    print(f"Scored {len(metrics)} setups ({total_runs} total live runs) -> results/tables/summary_metrics.*")
