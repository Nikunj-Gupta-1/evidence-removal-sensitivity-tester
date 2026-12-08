"""OASIS SARIF 2.1.0 exporter for TrustGate vulnerability triage reports."""

from __future__ import annotations

from typing import Any, Dict, List

from src.schemas import Verdict


SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

RULES = [
    {
        "id": "TG001",
        "name": "VerifiedVulnerableDependency",
        "shortDescription": {"text": "Confirmed vulnerable dependency (I ∧ V ∧ R verified)"},
        "fullDescription": {
            "text": "Package Identity (I), Pinned Installed Version (V), and Advisory Affected Range (R) are all verified."
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "vulnerability", "evidence-verified"]},
    },
    {
        "id": "TG002",
        "name": "GateBlockedUnsupportedConfirmation",
        "shortDescription": {"text": "MinimumEvidenceGate blocked ungrounded LLM confirmation"},
        "fullDescription": {
            "text": "Required proof element (Package Identity, Installed Version, or Advisory Range) is missing or unpinned."
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "hallucination-guard", "insufficient-evidence"]},
    },
    {
        "id": "TG003",
        "name": "CrossManifestVersionConflict",
        "shortDescription": {"text": "Conflicting package versions declared across repository manifests"},
        "fullDescription": {
            "text": "Multiple manifests in the same repository specify different installed versions for the same package."
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "conflict", "manifest-drift"]},
    },
    {
        "id": "TG004",
        "name": "VerifiedPatchedDependency",
        "shortDescription": {"text": "Confirmed safe/patched dependency"},
        "fullDescription": {"text": "Pinned installed version lies outside the affected advisory range."},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["security", "patched"]},
    },
]

VERDICT_TO_RULE = {
    Verdict.AFFECTED_CONFIRMED: ("TG001", "error"),
    Verdict.INSUFFICIENT_EVIDENCE: ("TG002", "warning"),
    Verdict.CONFLICTING_EVIDENCE: ("TG003", "warning"),
    Verdict.NOT_AFFECTED_CONFIRMED: ("TG004", "note"),
}


def export_reports_to_sarif(
    reports: List[Any],
    target_path: str = ".",
    tool_version: str = "2.0.0",
) -> Dict[str, Any]:
    """Convert a list of FindingTriageReport objects into an OASIS SARIF 2.1.0 dict."""
    results: List[Dict[str, Any]] = []

    for r in reports:
        verdict = r.final_verdict
        rule_id, level = VERDICT_TO_RULE.get(verdict, ("TG002", "warning"))
        locations_data = getattr(r, "locations", []) or []

        physical_locations: List[Dict[str, Any]] = []
        related_locations: List[Dict[str, Any]] = []

        if locations_data:
            primary = locations_data[0]
            physical_locations.append(
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": primary.relative_path},
                        "region": {
                            "startLine": max(1, primary.line),
                            "startColumn": max(1, primary.col_start),
                            "endColumn": max(2, primary.col_end),
                        },
                    }
                }
            )
            for idx, extra in enumerate(locations_data[1:], start=1):
                related_locations.append(
                    {
                        "id": idx,
                        "message": {"text": f"Secondary manifest declaration ({extra.version or 'unpinned'})"},
                        "physicalLocation": {
                            "artifactLocation": {"uri": extra.relative_path},
                            "region": {"startLine": max(1, extra.line)},
                        },
                    }
                )
        else:
            fallback_uri = r.sources[0] if r.sources else target_path
            physical_locations.append(
                {"physicalLocation": {"artifactLocation": {"uri": fallback_uri}}}
            )

        reachability = getattr(r, "reachability", None)
        if reachability and reachability.call_sites:
            offset = len(related_locations) + 1
            for cs_idx, cs in enumerate(reachability.call_sites[:5], start=offset):
                related_locations.append(
                    {
                        "id": cs_idx,
                        "message": {"text": f"AST reachability call site: {cs.symbol}"},
                        "physicalLocation": {
                            "artifactLocation": {"uri": cs.file},
                            "region": {"startLine": max(1, cs.line)},
                        },
                    }
                )

        patch_action = getattr(r, "patch_action", None)
        ablation_probe = getattr(r, "ablation_probe", None)

        entry: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": (
                    f"[{r.final_verdict.value}] {r.ecosystem}:{r.package} ({r.advisory_id}, {r.severity}) — "
                    f"{r.decision_summary}"
                )
            },
            "locations": physical_locations,
            "properties": {
                "case_id": r.case_id,
                "ecosystem": r.ecosystem,
                "package": r.package,
                "advisory_id": r.advisory_id,
                "severity": r.severity,
                "raw_llm_verdict": r.raw_llm_verdict.value,
                "final_verdict": r.final_verdict.value,
                "gate_intervened": r.gate_intervened,
                "gate_action": r.gate_action,
                "cited_evidence_ids": r.cited_evidence_ids,
                "reachability": reachability.model_dump(mode="json") if reachability else None,
                "patch_action": patch_action.model_dump(mode="json") if patch_action else None,
                "ablation_probe": ablation_probe.model_dump(mode="json") if ablation_probe else None,
            },
        }
        if related_locations:
            entry["relatedLocations"] = related_locations
        results.append(entry)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TrustGate",
                        "semanticVersion": tool_version,
                        "informationUri": "https://github.com/nikunjgupta/trustgate-triage",
                        "rules": RULES,
                    }
                },
                "results": results,
            }
        ],
    }
