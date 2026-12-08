"""Verified remediation patch generator, semver analyzer, and unified diff applier."""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel

from src.schemas import Verdict


class PatchAction(BaseModel):
    """Concrete, line-exact remediation patch for a dependency finding."""

    action_type: Literal["UPGRADE_PIN", "PIN_UNPINNED", "RESOLVE_CONFLICT", "NONE"]
    title: str
    file_path: str
    relative_path: str
    line: int
    old_line: str
    new_line: str
    target_version: str
    semver_bump: Literal["PATCH", "MINOR", "MAJOR", "PIN", "ALIGN"]
    breaking_risk: Literal["LOW", "MEDIUM", "HIGH"]
    unified_diff: str


def _parse_version_parts(v: str) -> Tuple[int, int, int]:
    try:
        pv = Version(v.strip())
        rel = pv.release
        major = rel[0] if len(rel) > 0 else 0
        minor = rel[1] if len(rel) > 1 else 0
        micro = rel[2] if len(rel) > 2 else 0
        return major, minor, micro
    except InvalidVersion:
        nums = [int(x) for x in re.findall(r"\d+", v)[:3]]
        while len(nums) < 3:
            nums.append(0)
        return nums[0], nums[1], nums[2]


def compute_semver_bump(current: str, target: str) -> Tuple[Literal["PATCH", "MINOR", "MAJOR", "PIN", "ALIGN"], Literal["LOW", "MEDIUM", "HIGH"]]:
    """Compute semantic version bump category and breaking-change risk."""
    if not current or not current.strip():
        return "PIN", "LOW"
    c_maj, c_min, _ = _parse_version_parts(current)
    t_maj, t_min, _ = _parse_version_parts(target)
    if t_maj > c_maj:
        return "MAJOR", "HIGH"
    if t_min > c_min:
        return "MINOR", "MEDIUM"
    return "PATCH", "LOW"


def _build_replaced_line(file_name: str, old_line: str, package: str, target_version: str) -> str:
    low = file_name.lower()
    pkg_short = package.split(":")[-1]
    if low.endswith(".json"):
        # Replace "pkg": "anything" keeping indentation and trailing comma
        pattern = re.compile(rf'("{re.escape(package)}"\s*:\s*)"[^"]*"')
        if pattern.search(old_line):
            return pattern.sub(rf'\1"{target_version}"', old_line, count=1)
    if low.endswith(".xml"):
        pattern = re.compile(r"(<version>\s*)[^<]+(\s*</version>)")
        if pattern.search(old_line):
            return pattern.sub(rf"\g<1>{target_version}\g<2>", old_line, count=1)
    if low.endswith(".toml"):
        pattern = re.compile(rf'(["\']{re.escape(package)})(?:==|>=|<=|~=|!=|<|>)?[^"\']*?(["\'])', re.IGNORECASE)
        if pattern.search(old_line):
            return pattern.sub(rf"\g<1>=={target_version}\g<2>", old_line, count=1)
    if "dockerfile" in low:
        pattern = re.compile(rf"({re.escape(package)})(?:==[^\s\\]+)?", re.IGNORECASE)
        if pattern.search(old_line):
            return pattern.sub(rf"{package}=={target_version}", old_line, count=1)

    # requirements.txt or *.txt: preserve inline comment if present
    code_part, sep, comment_part = old_line.partition("#")
    trailing_ws = code_part[len(code_part.rstrip()):]
    new_code = f"{pkg_short}=={target_version}"
    if sep:
        return f"{new_code}{trailing_ws}#{comment_part}"
    return new_code


def _make_unified_diff(rel_path: str, old_lines: List[str], line_idx: int, new_line: str) -> str:
    updated = list(old_lines)
    if 0 <= line_idx < len(updated):
        updated[line_idx] = new_line
    diff = difflib.unified_diff(
        old_lines,
        updated,
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
        n=1,
        lineterm="",
    )
    return "\n".join(diff)


def _pick_target_loc(locations: List[Any], verdict: Verdict, fixed_version: str) -> Optional[Any]:
    if not locations:
        return None
    if verdict == Verdict.CONFLICTING_EVIDENCE and len(locations) > 1:
        # Prefer the lower/vulnerable version location so it aligns upward to safe version
        def _ver_key(loc: Any) -> Tuple[int, int, int]:
            v = loc.get("version", "") if isinstance(loc, dict) else getattr(loc, "version", "")
            return _parse_version_parts(v or "0.0.0")

        return min(locations, key=_ver_key)
    # Prefer non-lockfile manifest when patching
    for loc in locations:
        is_lock = loc.get("is_lockfile", False) if isinstance(loc, dict) else getattr(loc, "is_lockfile", False)
        if not is_lock:
            return loc
    return locations[0]


def generate_patch_action(finding: Any, repo_root: Path | str) -> Optional[PatchAction]:
    """Generate a verified line-exact PatchAction and unified diff for a finding."""
    if isinstance(finding, dict):
        verdict = Verdict(finding["final_verdict"])
        package = finding["package"]
        fixed_version = finding["fixed_version"]
        locations = finding.get("locations", [])
        installed_versions = finding.get("installed_versions", [])
    else:
        verdict = finding.final_verdict
        package = finding.package
        fixed_version = finding.fixed_version
        locations = getattr(finding, "locations", [])
        installed_versions = getattr(finding, "installed_versions", [])

    if verdict == Verdict.NOT_AFFECTED_CONFIRMED or not fixed_version:
        return None

    loc = _pick_target_loc(locations, verdict, fixed_version)
    if loc is None:
        return None

    file_path = loc["file_path"] if isinstance(loc, dict) else loc.file_path
    rel_path = loc["relative_path"] if isinstance(loc, dict) else loc.relative_path
    line_num = loc["line"] if isinstance(loc, dict) else loc.line
    raw_line = loc["raw_line"] if isinstance(loc, dict) else loc.raw_line
    loc_ver = loc.get("version", "") if isinstance(loc, dict) else loc.version

    p = Path(file_path)
    if not p.exists():
        p = Path(repo_root) / rel_path
    if not p.exists():
        return None

    file_lines = p.read_text(encoding="utf-8").splitlines()
    if line_num < 1 or line_num > len(file_lines):
        return None

    old_line = file_lines[line_num - 1] if raw_line is None else file_lines[line_num - 1]
    target_ver = fixed_version

    if verdict == Verdict.CONFLICTING_EVIDENCE:
        # Align to the highest version among fixed_version and all declared versions
        all_candidates = [fixed_version] + [v for v in installed_versions if v]
        target_ver = max(all_candidates, key=_parse_version_parts)
        action_type: Literal["UPGRADE_PIN", "PIN_UNPINNED", "RESOLVE_CONFLICT", "NONE"] = "RESOLVE_CONFLICT"
        semver_bump, risk = "ALIGN", "LOW"
        title = f"Align {package} in {rel_path} to {target_ver}"
    elif verdict == Verdict.INSUFFICIENT_EVIDENCE:
        action_type = "PIN_UNPINNED"
        semver_bump, risk = "PIN", "LOW"
        title = f"Pin {package} to safe version {target_ver} in {rel_path}"
    else:
        action_type = "UPGRADE_PIN"
        current_v = loc_ver or (installed_versions[0] if installed_versions else "")
        semver_bump, risk = compute_semver_bump(current_v, target_ver)
        title = f"Upgrade {package} from {current_v or 'vulnerable'} to {target_ver} ({semver_bump})"

    new_line = _build_replaced_line(p.name, old_line, package, target_ver)
    if new_line == old_line:
        return None

    diff_text = _make_unified_diff(rel_path, file_lines, line_num - 1, new_line)

    return PatchAction(
        action_type=action_type,
        title=title,
        file_path=str(p),
        relative_path=rel_path,
        line=line_num,
        old_line=old_line,
        new_line=new_line,
        target_version=target_ver,
        semver_bump=semver_bump,
        breaking_risk=risk,
        unified_diff=diff_text,
    )


def apply_patch_actions(actions: List[PatchAction], dry_run: bool = True) -> List[Dict[str, Any]]:
    """Apply line-exact PatchActions to files (or preview when dry_run=True)."""
    results: List[Dict[str, Any]] = []
    # Group by file_path and apply bottom-to-top to keep line numbers stable
    by_file: Dict[str, List[PatchAction]] = {}
    for act in actions:
        if act.action_type != "NONE":
            by_file.setdefault(act.file_path, []).append(act)

    for file_path, file_actions in by_file.items():
        p = Path(file_path)
        if not p.exists():
            results.append({"file_path": file_path, "applied": False, "error": "File not found"})
            continue

        lines = p.read_text(encoding="utf-8").splitlines()
        ordered = sorted(file_actions, key=lambda a: a.line, reverse=True)
        applied_titles: List[str] = []

        for act in ordered:
            idx = act.line - 1
            if 0 <= idx < len(lines) and lines[idx] == act.old_line:
                lines[idx] = act.new_line
                applied_titles.append(act.title)

        if not dry_run and applied_titles:
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")

        results.append(
            {
                "file_path": file_path,
                "applied": (not dry_run) and bool(applied_titles),
                "dry_run": dry_run,
                "changes": applied_titles,
            }
        )

    return results
