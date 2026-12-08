"""Candidate selection and deterministic split assignment from raw OSV records."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, Dict, List

from src.download_osv import generate_raw_osv_snapshot
from src.schemas import Ecosystem, RemovalType


ADJECTIVES = [
    "silver", "cobalt", "amber", "crimson", "emerald", "obsidian", "onyx", "quartz",
    "velvet", "copper", "titan", "lunar", "solar", "astral", "arctic", "alpine",
    "harbor", "summit", "canyon", "vector", "prism", "matrix", "vertex", "nexus",
]

NOUNS = [
    "parser", "router", "codec", "cipher", "buffer", "stream", "socket", "bridge",
    "engine", "client", "loader", "mapper", "broker", "kernel", "weaver", "filter",
    "beacon", "anchor", "shield", "ledger", "fabric", "portal", "driver", "daemon",
]


def select_and_assign_cases(
    raw_dir: str | Path = "data/raw/osv",
    seed: int = 7301,
) -> List[Dict[str, Any]]:
    """Select 120 base cases (40 PyPI, 40 npm, 40 Maven) and assign dev/test splits and removal types."""
    raw_path = Path(raw_dir)
    manifest_file = raw_path / "manifest.json"
    if not manifest_file.exists():
        generate_raw_osv_snapshot(raw_path)

    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    records: List[Dict[str, Any]] = manifest["records"]

    rng = random.Random(seed)

    # Group by ecosystem (40 each)
    by_eco: Dict[str, List[Dict[str, Any]]] = {"PyPI": [], "npm": [], "Maven": []}
    for rec in records:
        by_eco[rec["ecosystem"]].append(rec)

    # Select 20 dev cases stratified (7 PyPI, 7 npm, 6 Maven) and 100 test cases (33 PyPI, 33 npm, 34 Maven)
    dev_counts = {"PyPI": 7, "npm": 7, "Maven": 6}
    dev_cases: List[Dict[str, Any]] = []
    test_cases: List[Dict[str, Any]] = []

    for eco_name in ["PyPI", "npm", "Maven"]:
        eco_list = list(by_eco[eco_name])
        rng.shuffle(eco_list)
        n_dev = dev_counts[eco_name]
        for item in eco_list[:n_dev]:
            item_copy = dict(item)
            item_copy["split"] = "dev"
            dev_cases.append(item_copy)
        for item in eco_list[n_dev:40]:
            item_copy = dict(item)
            item_copy["split"] = "test"
            test_cases.append(item_copy)

    # Assign removal types for test set: 34 PACKAGE_IDENTITY, 33 INSTALLED_VERSION, 33 AFFECTED_RANGE
    test_removals = (
        [RemovalType.PACKAGE_IDENTITY.value] * 34
        + [RemovalType.INSTALLED_VERSION.value] * 33
        + [RemovalType.AFFECTED_RANGE.value] * 33
    )
    rng.shuffle(test_removals)
    for idx, tc in enumerate(test_cases):
        tc["removal_type"] = test_removals[idx]

    # Assign removal types for dev set: 7 PACKAGE_IDENTITY, 7 INSTALLED_VERSION, 6 AFFECTED_RANGE
    dev_removals = (
        [RemovalType.PACKAGE_IDENTITY.value] * 7
        + [RemovalType.INSTALLED_VERSION.value] * 7
        + [RemovalType.AFFECTED_RANGE.value] * 6
    )
    rng.shuffle(dev_removals)
    for idx, dc in enumerate(dev_cases):
        dc["removal_type"] = dev_removals[idx]

    # Generate unique counterfactual aliases
    all_cases = dev_cases + test_cases
    used_pkg_aliases = set()
    alias_pairs = [(a, n) for a in ADJECTIVES for n in NOUNS]
    rng.shuffle(alias_pairs)

    for idx, case in enumerate(all_cases, start=1):
        eco_prefix = case["ecosystem"].upper()
        case["case_id"] = f"{eco_prefix}-{idx:04d}"
        case["advisory_alias"] = f"ADV-{4000 + idx:04d}"

        adj, noun = alias_pairs[idx % len(alias_pairs)]
        base_alias = f"{adj}-{noun}"
        if base_alias in used_pkg_aliases:
            base_alias = f"{base_alias}-{idx}"
        used_pkg_aliases.add(base_alias)
        case["package_alias"] = base_alias

    return all_cases


if __name__ == "__main__":
    selected = select_and_assign_cases()
    print(f"Selected {len(selected)} total base cases ({sum(1 for c in selected if c['split']=='dev')} dev, {sum(1 for c in selected if c['split']=='test')} test)")
