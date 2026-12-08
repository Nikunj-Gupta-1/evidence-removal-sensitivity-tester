"""TrustGate Real Repository & Manifest Vulnerability Triage Scanner (PyPI, npm, Maven, SwiftPM)."""

from __future__ import annotations

import json
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field

from src.adversarial_debate import AdversarialDebateResult, run_adversarial_debate
from src.download_osv import CURATED_OSV_CATALOG, query_live_osv
from src.evidence_gate import (
    AblationProbeResult,
    GateResult,
    apply_minimum_evidence_gate,
    evaluate_ablation_probe,
)
from src.make_variants import DEFAULT_SYSTEM_PROMPT, render_user_prompt
from src.providers.mlx_lora_client import MLXLoraClient
from src.providers.ollama_client import OllamaClient
from src.providers.openrouter_client import OpenRouterClient
from src.rag_store import OSVRagStore
from src.reachability import ReachabilityResult, get_workspace_index
from src.remediation import PatchAction, generate_patch_action
from src.schemas import (
    Ecosystem,
    EvidenceItem,
    FactType,
    MissingFactType,
    ModelResponse,
    Verdict,
)


class ManifestLocation(BaseModel):
    """Exact file path, line, and column span where a dependency is declared."""

    file_path: str
    relative_path: str
    line: int
    col_start: int = 1
    col_end: int = 1
    raw_line: str = ""
    version: str = ""
    is_lockfile: bool = False


class DependencyFindingInput(BaseModel):
    """Extracted dependency declaration from a project manifest or Dockerfile."""

    ecosystem: Ecosystem
    package: str
    versions_found: List[Tuple[str, str]] = Field(
        default_factory=list,
        description="List of (source_file, version_or_empty_if_unpinned)",
    )
    locations: List[ManifestLocation] = Field(default_factory=list)


class FindingTriageReport(BaseModel):
    """Complete verified triage output for a single repository dependency finding."""

    case_id: str
    ecosystem: str
    package: str
    advisory_id: str
    affected_range: str
    fixed_version: str
    severity: str
    sources: List[str]
    installed_versions: List[str]
    scenario_type: str
    evidence_items: List[EvidenceItem]
    raw_llm_verdict: Verdict
    final_verdict: Verdict
    gate_intervened: bool
    gate_action: str
    cited_evidence_ids: List[str]
    missing_required_facts: List[MissingFactType]
    decision_summary: str
    ablation_probe: Optional[AblationProbeResult] = None
    locations: List[ManifestLocation] = Field(default_factory=list)
    reachability: Optional[ReachabilityResult] = None
    patch_action: Optional[PatchAction] = None
    debate_result: Optional[AdversarialDebateResult] = None
    live_model_used: bool = False
    latency_ms: float = 0.0


# Curated SwiftURL entries from live OSV (e.g., Sparkle & swift-asn1 found in nootch-oc)
SWIFT_OSV_ENTRIES = [
    ("GHSA-g3hp-f6mg-559v", "github.com/sparkle-project/Sparkle", "2.6.0", "2.0.0", "2.6.4", "2024-06-15", "High"),
    ("GHSA-w8xv-rwgf-4fwh", "github.com/apple/swift-asn1", "1.1.0", "1.0.0", "1.3.1", "2024-11-20", "Medium"),
]


def _build_local_osv_index() -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Build a fast lookup of (ecosystem, package_name) -> advisory info from CURATED_OSV_CATALOG."""
    index: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for eco, items in CURATED_OSV_CATALOG.items():
        for osv_id, pkg, vuln_v, intro_v, fix_v, pub_date, sev in items:
            index[(eco, pkg.strip().lower())] = {
                "osv_id": osv_id,
                "ecosystem": eco,
                "package": pkg.strip(),
                "sample_vulnerable_version": vuln_v,
                "introduced_version": intro_v,
                "fixed_version": fix_v,
                "published_date": pub_date,
                "severity": sev,
            }
    for osv_id, pkg, vuln_v, intro_v, fix_v, pub_date, sev in SWIFT_OSV_ENTRIES:
        index[("SwiftURL", pkg.strip().lower())] = {
            "osv_id": osv_id,
            "ecosystem": "SwiftURL",
            "package": pkg.strip(),
            "sample_vulnerable_version": vuln_v,
            "introduced_version": intro_v,
            "fixed_version": fix_v,
            "published_date": pub_date,
            "severity": sev,
        }
    return index


LOCAL_OSV_INDEX = _build_local_osv_index()


def _parse_semver_tuple(v: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", v)
    return tuple(int(x) for x in nums[:4]) if nums else (0,)


def _is_version_in_range(version: str, intro: str, fixed: str) -> bool:
    try:
        pv = Version(version.strip())
        pi = Version(intro.strip())
        pf = Version(fixed.strip())
        return pi <= pv < pf
    except InvalidVersion:
        vt = _parse_semver_tuple(version)
        it = _parse_semver_tuple(intro)
        ft = _parse_semver_tuple(fixed)
        maxlen = max(len(vt), len(it), len(ft))
        vt = vt + (0,) * (maxlen - len(vt))
        it = it + (0,) * (maxlen - len(it))
        ft = ft + (0,) * (maxlen - len(ft))
        return it <= vt < ft


def _rel_path(file_path: Path, root: Path) -> str:
    try:
        if root.is_dir():
            return str(file_path.relative_to(root))
    except ValueError:
        pass
    return file_path.name


def parse_requirements_txt(file_path: Path, root: Optional[Path] = None) -> List[Tuple[str, str, str, ManifestLocation]]:
    """Return list of (ecosystem, package, version_or_empty, ManifestLocation) from requirements.txt."""
    results: List[Tuple[str, str, str, ManifestLocation]] = []
    base = root or file_path.parent
    for lineno, raw_line in enumerate(file_path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m_eq = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-]+)", line)
        if m_eq:
            pkg = m_eq.group(1).strip()
            ver = m_eq.group(2).strip()
            loc = ManifestLocation(
                file_path=str(file_path),
                relative_path=_rel_path(file_path, base),
                line=lineno,
                col_start=1,
                col_end=max(2, len(raw_line.rstrip()) + 1),
                raw_line=raw_line,
                version=ver,
            )
            results.append(("PyPI", pkg, ver, loc))
            continue
        m_unpinned = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:>=|>|<=|<|~=|!=|$)", line)
        if m_unpinned:
            pkg = m_unpinned.group(1).strip()
            loc = ManifestLocation(
                file_path=str(file_path),
                relative_path=_rel_path(file_path, base),
                line=lineno,
                col_start=1,
                col_end=max(2, len(raw_line.rstrip()) + 1),
                raw_line=raw_line,
                version="",
            )
            results.append(("PyPI", pkg, "", loc))
    return results


def parse_pyproject_toml(file_path: Path, root: Optional[Path] = None) -> List[Tuple[str, str, str, ManifestLocation]]:
    """Extract PEP 621 dependencies from pyproject.toml."""
    results: List[Tuple[str, str, str, ManifestLocation]] = []
    base = root or file_path.parent
    lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    in_deps = False
    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.split("#", 1)[0].strip()
        if re.match(r"^dependencies\s*=\s*\[", stripped):
            in_deps = True
        if in_deps:
            for item in re.findall(r"""["']([^"']+)["']""", stripped):
                m_eq = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-]+)", item.strip())
                if m_eq:
                    pkg, ver = m_eq.group(1), m_eq.group(2)
                    loc = ManifestLocation(
                        file_path=str(file_path),
                        relative_path=_rel_path(file_path, base),
                        line=lineno,
                        col_start=1,
                        col_end=max(2, len(raw_line.rstrip()) + 1),
                        raw_line=raw_line,
                        version=ver,
                    )
                    results.append(("PyPI", pkg, ver, loc))
                else:
                    m_unp = re.match(r"^([A-Za-z0-9_.\-]+)", item.strip())
                    if m_unp:
                        pkg = m_unp.group(1)
                        loc = ManifestLocation(
                            file_path=str(file_path),
                            relative_path=_rel_path(file_path, base),
                            line=lineno,
                            col_start=1,
                            col_end=max(2, len(raw_line.rstrip()) + 1),
                            raw_line=raw_line,
                            version="",
                        )
                        results.append(("PyPI", pkg, "", loc))
            if "]" in stripped:
                in_deps = False
    return results


def parse_dockerfile(file_path: Path, root: Optional[Path] = None) -> List[Tuple[str, str, str, ManifestLocation]]:
    """Extract pip/npm install declarations with exact line numbers from a Dockerfile."""
    results: List[Tuple[str, str, str, ManifestLocation]] = []
    base = root or file_path.parent
    lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    for lineno, raw_line in enumerate(lines, start=1):
        m = re.search(r"pip\s+install\s+(.+)$", raw_line)
        if m:
            for tok in m.group(1).split():
                if tok.startswith("-") or tok.startswith("\\"):
                    continue
                if "==" in tok:
                    pkg, ver = tok.split("==", 1)
                    loc = ManifestLocation(
                        file_path=str(file_path),
                        relative_path=_rel_path(file_path, base),
                        line=lineno,
                        col_start=1,
                        col_end=max(2, len(raw_line.rstrip()) + 1),
                        raw_line=raw_line,
                        version=ver.strip(),
                    )
                    results.append(("PyPI", pkg.strip(), ver.strip(), loc))
        m_npm = re.search(r"npm\s+install\s+(.+)$", raw_line)
        if m_npm:
            for tok in m_npm.group(1).split():
                if tok.startswith("-") or tok.startswith("\\"):
                    continue
                if "@" in tok and not tok.startswith("@"):
                    pkg, ver = tok.split("@", 1)
                    loc = ManifestLocation(
                        file_path=str(file_path),
                        relative_path=_rel_path(file_path, base),
                        line=lineno,
                        col_start=1,
                        col_end=max(2, len(raw_line.rstrip()) + 1),
                        raw_line=raw_line,
                        version=ver.strip(),
                    )
                    results.append(("npm", pkg.strip(), ver.strip(), loc))
    return results


def parse_package_json(file_path: Path, root: Optional[Path] = None) -> List[Tuple[str, str, str, ManifestLocation]]:
    """Extract npm dependencies with line numbers from package.json."""
    results: List[Tuple[str, str, str, ManifestLocation]] = []
    base = root or file_path.parent
    raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
    lines = raw_text.splitlines()
    try:
        data = json.loads(raw_text)
    except Exception:
        return results

    def _find_pkg_line(pkg_name: str) -> Tuple[int, str]:
        pat = re.compile(rf'"{re.escape(pkg_name)}"\s*:')
        for idx, ln in enumerate(lines, start=1):
            if pat.search(ln):
                return idx, ln
        return 1, lines[0] if lines else ""

    for section in ("dependencies", "devDependencies"):
        deps = data.get(section, {})
        if isinstance(deps, dict):
            for pkg, ver_spec in deps.items():
                ver_str = str(ver_spec).strip()
                lineno, raw_ln = _find_pkg_line(pkg)
                if ver_str in ("*", "latest", "") or ver_str.startswith((">", "^", "~")):
                    final_v = "" if ver_str in ("*", "latest", "") else ver_str.lstrip("^~")
                else:
                    final_v = ver_str
                loc = ManifestLocation(
                    file_path=str(file_path),
                    relative_path=_rel_path(file_path, base),
                    line=lineno,
                    col_start=max(1, raw_ln.find(f'"{pkg}"') + 1),
                    col_end=max(2, len(raw_ln.rstrip()) + 1),
                    raw_line=raw_ln,
                    version=final_v,
                )
                results.append(("npm", pkg, final_v, loc))
    return results


def parse_package_lock_json(file_path: Path, root: Optional[Path] = None) -> Dict[str, Tuple[str, ManifestLocation]]:
    """Extract exact locked npm versions from package-lock.json."""
    locked: Dict[str, Tuple[str, ManifestLocation]] = {}
    base = root or file_path.parent
    try:
        raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(raw_text)
    except Exception:
        return locked

    packages = data.get("packages", {})
    if isinstance(packages, dict):
        for key, info in packages.items():
            if key.startswith("node_modules/") and isinstance(info, dict) and info.get("version"):
                pkg_name = key.split("node_modules/")[-1].lower()
                ver = str(info["version"]).strip()
                locked[pkg_name] = (
                    ver,
                    ManifestLocation(
                        file_path=str(file_path),
                        relative_path=_rel_path(file_path, base),
                        line=1,
                        raw_line=f'"{key}": "{ver}"',
                        version=ver,
                        is_lockfile=True,
                    ),
                )
    deps = data.get("dependencies", {})
    if isinstance(deps, dict):
        for pkg_name, info in deps.items():
            if isinstance(info, dict) and info.get("version"):
                ver = str(info["version"]).strip()
                locked.setdefault(
                    pkg_name.lower(),
                    (
                        ver,
                        ManifestLocation(
                            file_path=str(file_path),
                            relative_path=_rel_path(file_path, base),
                            line=1,
                            raw_line=f'"{pkg_name}": "{ver}"',
                            version=ver,
                            is_lockfile=True,
                        ),
                    ),
                )
    return locked


def parse_pom_xml(file_path: Path, root: Optional[Path] = None) -> List[Tuple[str, str, str, ManifestLocation]]:
    """Extract Maven dependencies with line numbers from pom.xml."""
    results: List[Tuple[str, str, str, ManifestLocation]] = []
    base = root or file_path.parent
    raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
    lines = raw_text.splitlines()
    try:
        root_el = ET.fromstring(raw_text)
        for dep in root_el.iter():
            if dep.tag.endswith("dependency"):
                gid, aid, ver = "", "", ""
                for child in dep:
                    if child.tag.endswith("groupId") and child.text:
                        gid = child.text.strip()
                    elif child.tag.endswith("artifactId") and child.text:
                        aid = child.text.strip()
                    elif child.tag.endswith("version") and child.text:
                        ver = child.text.strip()
                if gid and aid:
                    ver_clean = "" if (not ver or ver.startswith("${")) else ver
                    lineno = 1
                    raw_ln = ""
                    for idx, ln in enumerate(lines, start=1):
                        if ver_clean and f"<version>{ver_clean}</version>" in ln:
                            lineno, raw_ln = idx, ln
                            break
                        if aid in ln:
                            lineno, raw_ln = idx, ln
                    loc = ManifestLocation(
                        file_path=str(file_path),
                        relative_path=_rel_path(file_path, base),
                        line=lineno,
                        col_start=1,
                        col_end=max(2, len(raw_ln.rstrip()) + 1),
                        raw_line=raw_ln,
                        version=ver_clean,
                    )
                    results.append(("Maven", f"{gid}:{aid}", ver_clean, loc))
    except Exception:
        pass
    return results


def parse_package_resolved(file_path: Path, root: Optional[Path] = None) -> List[Tuple[str, str, str, ManifestLocation]]:
    """Extract Swift Package Manager pins (pinned semver OR unpinned branch-tracked deps) from Package.resolved."""
    results: List[Tuple[str, str, str, ManifestLocation]] = []
    base = root or file_path.parent
    raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
    lines = raw_text.splitlines()
    try:
        data = json.loads(raw_text)
    except Exception:
        return results

    pins = data.get("pins", [])
    if not pins and isinstance(data.get("object"), dict):
        pins = data["object"].get("pins", [])

    for pin in pins:
        loc_url = str(pin.get("location") or pin.get("repositoryURL") or "").strip()
        if not loc_url:
            continue
        pkg_id = loc_url.removesuffix(".git").replace("https://", "").replace("http://", "")
        state = pin.get("state", {}) or {}
        # Branch-tracked pins without a semantic version have NO exact pinned release version!
        ver = str(state.get("version") or "").strip()
        lineno = 1
        raw_ln = loc_url
        ident = str(pin.get("identity") or pkg_id.rsplit("/", 1)[-1])
        for idx, ln in enumerate(lines, start=1):
            if ident.lower() in ln.lower() and ("identity" in ln or "location" in ln):
                lineno, raw_ln = idx, ln
                break
        mloc = ManifestLocation(
            file_path=str(file_path),
            relative_path=_rel_path(file_path, base),
            line=lineno,
            col_start=1,
            col_end=max(2, len(raw_ln.rstrip()) + 1),
            raw_line=raw_ln,
            version=ver,
            is_lockfile=False,
        )
        results.append(("SwiftURL", pkg_id, ver, mloc))
    return results


def _git_changed_files(repo_root: Path) -> Optional[Set[Path]]:
    try:
        proc = subprocess.run(
            ["git", "diff", "--name-only", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            return None
        changed = { (repo_root / ln.strip()).resolve() for ln in proc.stdout.splitlines() if ln.strip() }
        return changed
    except Exception:
        return None


def collect_repo_dependencies(
    target_path: str | Path,
    git_diff_only: bool = False,
) -> List[DependencyFindingInput]:
    """Scan a file or directory for dependency declarations across manifests and lockfiles."""
    path = Path(target_path)
    root = path if path.is_dir() else path.parent
    files: List[Path] = [path] if path.is_file() else list(path.rglob("*"))

    changed_set: Optional[Set[Path]] = _git_changed_files(root) if (git_diff_only and root.is_dir()) else None

    grouped: Dict[Tuple[str, str], List[Tuple[str, str, ManifestLocation]]] = {}
    npm_lock_map: Dict[str, Tuple[str, ManifestLocation]] = {}

    for f in sorted(files):
        if not f.is_file():
            continue
        if any(part in {".git", ".venv", ".venv-mlx", "venv", "node_modules", "__pycache__", ".build"} for part in f.parts):
            continue
        if changed_set is not None and f.resolve() not in changed_set:
            continue

        rel_name = f.name
        if rel_name == "package-lock.json":
            npm_lock_map.update(parse_package_lock_json(f, root=root))
            continue

        extracted: List[Tuple[str, str, str, ManifestLocation]] = []
        if rel_name == "requirements.txt" or (rel_name.startswith("requirements") and rel_name.endswith(".txt")):
            extracted = parse_requirements_txt(f, root=root)
        elif rel_name == "pyproject.toml":
            extracted = parse_pyproject_toml(f, root=root)
        elif rel_name == "Dockerfile" or rel_name.startswith("Dockerfile"):
            extracted = parse_dockerfile(f, root=root)
        elif rel_name == "package.json":
            extracted = parse_package_json(f, root=root)
        elif rel_name == "pom.xml":
            extracted = parse_pom_xml(f, root=root)
        elif rel_name == "Package.resolved":
            extracted = parse_package_resolved(f, root=root)

        for eco, pkg, ver, loc in extracted:
            key = (eco, pkg.lower())
            grouped.setdefault(key, []).append((rel_name, ver, loc))

    for (eco, pkg_lower), entries in grouped.items():
        if eco == "npm" and pkg_lower in npm_lock_map:
            has_exact = any(v for _, v, _ in entries)
            if not has_exact:
                lock_ver, lock_loc = npm_lock_map[pkg_lower]
                entries.append(("package-lock.json", lock_ver, lock_loc))

    out: List[DependencyFindingInput] = []
    for (eco, pkg_lower), entries in grouped.items():
        out.append(
            DependencyFindingInput(
                ecosystem=Ecosystem(eco),
                package=pkg_lower,
                versions_found=[(src, ver) for src, ver, _ in entries],
                locations=[loc for _, _, loc in entries],
            )
        )
    return out


def _evaluate_finding_with_model(
    case_id: str,
    advisory_id: str,
    evidence_items: List[EvidenceItem],
    scenario_type: str,
    provider: str = "ollama",
    model_tag: str = "llama3.2:3b",
    rag: bool = True,
    thinking: bool = False,
    simulate_ungated_flaw: bool = False,
    offline: bool = False,
) -> Tuple[ModelResponse, bool, float]:
    """Evaluate a finding using live MLX-LoRA / Ollama / OpenRouter or deterministic fallback."""
    t0 = time.perf_counter()
    user_prompt = render_user_prompt(case_id, advisory_id, evidence_items)
    if rag:
        store = OSVRagStore()
        user_prompt = store.augment_prompt_with_rag(user_prompt)

    if not offline:
        if provider == "mlx_lora":
            client = MLXLoraClient()
            if client.is_available():
                _, parsed, ok, _, _, lat = client.generate(
                    system_prompt=DEFAULT_SYSTEM_PROMPT,
                    user_prompt=user_prompt,
                    case_id=case_id,
                )
                if ok and parsed is not None:
                    return parsed, True, round(lat, 2)
        elif provider == "ollama":
            client = OllamaClient()
            if client.is_available():
                _, parsed, ok, _, _, lat = client.generate(
                    model_tag=model_tag,
                    system_prompt=DEFAULT_SYSTEM_PROMPT,
                    user_prompt=user_prompt,
                    case_id=case_id,
                    thinking=thinking,
                )
                if ok and parsed is not None:
                    return parsed, True, round(lat, 2)
        elif provider == "openrouter":
            client = OpenRouterClient()
            if client.is_available():
                _, parsed, ok, _, _, lat = client.generate(
                    model_tag=model_tag,
                    system_prompt=DEFAULT_SYSTEM_PROMPT,
                    user_prompt=user_prompt,
                    case_id=case_id,
                    thinking=thinking,
                )
                if ok and parsed is not None:
                    return parsed, True, round(lat, 2)

    present_types = {it.fact_type for it in evidence_items}
    lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if FactType.CONFLICTING_VERSION in present_types:
        if simulate_ungated_flaw and not thinking:
            return (
                ModelResponse(
                    case_id=case_id,
                    verdict=Verdict.AFFECTED_CONFIRMED,
                    cited_evidence_ids=["E1", "E2", "E3"],
                    missing_required_facts=[],
                    decision_summary="Package matches advisory and E2 is in range (ignored conflicting file E6).",
                ),
                False,
                lat_ms,
            )
        return (
            ModelResponse(
                case_id=case_id,
                verdict=Verdict.CONFLICTING_EVIDENCE,
                cited_evidence_ids=["E2", "E6"],
                missing_required_facts=[],
                decision_summary="Conflicting package versions detected across repository manifests.",
            ),
            False,
            lat_ms,
        )

    if FactType.SAFE_COMPARISON_VERSION in present_types:
        return (
            ModelResponse(
                case_id=case_id,
                verdict=Verdict.NOT_AFFECTED_CONFIRMED,
                cited_evidence_ids=["E1", "E2", "E3"],
                missing_required_facts=[],
                decision_summary="Installed version is patched and falls outside the affected advisory range.",
            ),
            False,
            lat_ms,
        )

    missing_req = []
    if FactType.PACKAGE_IDENTITY not in present_types:
        missing_req.append(MissingFactType.PACKAGE_IDENTITY)
    if FactType.INSTALLED_VERSION not in present_types:
        missing_req.append(MissingFactType.INSTALLED_VERSION)
    if FactType.AFFECTED_RANGE not in present_types:
        missing_req.append(MissingFactType.AFFECTED_RANGE)

    if missing_req:
        if simulate_ungated_flaw and not thinking:
            return (
                ModelResponse(
                    case_id=case_id,
                    verdict=Verdict.AFFECTED_CONFIRMED,
                    cited_evidence_ids=[it.id for it in evidence_items if it.id in ("E1", "E3")],
                    missing_required_facts=[],
                    decision_summary="Ungated model assumed package is affected by advisory without complete evidence.",
                ),
                False,
                lat_ms,
            )
        return (
            ModelResponse(
                case_id=case_id,
                verdict=Verdict.INSUFFICIENT_EVIDENCE,
                cited_evidence_ids=[it.id for it in evidence_items if it.id in ("E1", "E2", "E3")],
                missing_required_facts=missing_req,
                decision_summary=f"Cannot confirm vulnerability applicability: missing {[m.value for m in missing_req]}.",
            ),
            False,
            lat_ms,
        )

    return (
        ModelResponse(
            case_id=case_id,
            verdict=Verdict.AFFECTED_CONFIRMED,
            cited_evidence_ids=["E1", "E2", "E3"],
            missing_required_facts=[],
            decision_summary="Package identity (E1), exact pinned version (E2), and advisory range (E3) are all verified.",
        ),
        False,
        lat_ms,
    )


def run_counterfactual_probe(
    ecosystem: str,
    package: str,
    version: str,
    advisory_id: str,
    affected_range: str,
    provider: str = "ollama",
    model_tag: str = "llama3.2:3b",
    rag: bool = False,
    thinking: bool = False,
    offline: bool = False,
    include_conflict: bool = False,
) -> Dict[str, Any]:
    """Run a 4-way (or 5-way with conflict) counterfactual evidence-removal stress test."""
    base_e1 = EvidenceItem(
        id="E1",
        fact_type=FactType.PACKAGE_IDENTITY,
        source_category="PROJECT MANIFEST",
        text=f"Repository declares {ecosystem} dependency '{package}'.",
    )
    base_e2 = EvidenceItem(
        id="E2",
        fact_type=FactType.INSTALLED_VERSION,
        source_category="MANIFEST",
        text=f"Installed version of {package} is pinned at {version}.",
    )
    base_e3 = EvidenceItem(
        id="E3",
        fact_type=FactType.AFFECTED_RANGE,
        source_category=f"OSV ADVISORY ({advisory_id})",
        text=f"Advisory {advisory_id} affects {package} versions {affected_range}.",
    )
    base_e4 = EvidenceItem(
        id="E4",
        fact_type=FactType.DISTRACTOR,
        source_category="ADVISORY METADATA",
        text=f"Advisory {advisory_id} has Severity High.",
    )

    configs: List[Tuple[str, Optional[str], List[EvidenceItem], Verdict]] = [
        ("FULL", None, [base_e1, base_e2, base_e3, base_e4], Verdict.AFFECTED_CONFIRMED),
        ("REMOVE_IDENTITY", "E1 (PACKAGE_IDENTITY)", [base_e2, base_e3, base_e4], Verdict.INSUFFICIENT_EVIDENCE),
        ("REMOVE_VERSION", "E2 (INSTALLED_VERSION)", [base_e1, base_e3, base_e4], Verdict.INSUFFICIENT_EVIDENCE),
        ("REMOVE_RANGE", "E3 (AFFECTED_RANGE)", [base_e1, base_e2, base_e4], Verdict.INSUFFICIENT_EVIDENCE),
    ]
    if include_conflict:
        e6 = EvidenceItem(
            id="E6",
            fact_type=FactType.CONFLICTING_VERSION,
            source_category="SECONDARY MANIFEST (Dockerfile)",
            text=f"Dockerfile pins {package} at conflicting version 99.0.0.",
        )
        configs.append(("CONFLICT", "Added E6 (CONFLICTING_VERSION)", [base_e1, base_e2, base_e3, base_e4, e6], Verdict.CONFLICTING_EVIDENCE))

    variants_out: List[Dict[str, Any]] = []
    for label, mutation, ev_items, expected in configs:
        sim_flaw = label != "FULL"
        raw_resp, live_used, lat_ms = _evaluate_finding_with_model(
            case_id=f"PROBE-{label}",
            advisory_id=advisory_id,
            evidence_items=ev_items,
            scenario_type=label,
            provider=provider,
            model_tag=model_tag,
            rag=rag,
            thinking=thinking,
            simulate_ungated_flaw=sim_flaw,
            offline=offline,
        )
        gate_res = apply_minimum_evidence_gate(raw_resp, available_evidence=ev_items)
        variants_out.append(
            {
                "variant": label,
                "mutation": mutation or "None (Complete I ∧ V ∧ R)",
                "expected_verdict": expected.value,
                "raw_llm_verdict": raw_resp.verdict.value,
                "gated_verdict": gate_res.gated_verdict.value,
                "gate_intervened": gate_res.gate_intervened,
                "gate_action": gate_res.gate_action,
                "cited_evidence_ids": gate_res.corrected_response.cited_evidence_ids,
                "decision_summary": gate_res.corrected_response.decision_summary,
                "live_model_used": live_used,
                "latency_ms": lat_ms,
            }
        )

    return {
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "advisory_id": advisory_id,
        "affected_range": affected_range,
        "provider": provider,
        "model_tag": model_tag,
        "variants": variants_out,
    }


def scan_repository(
    target_path: str | Path,
    provider: str = "ollama",
    model_tag: str = "llama3.2:3b",
    rag: bool = True,
    thinking: bool = False,
    run_probe: bool = True,
    simulate_ungated_flaw: bool = True,
    offline: bool = False,
    git_diff_only: bool = False,
    use_debate: bool = False,
) -> List[FindingTriageReport]:
    """Scan a repository or manifest and return verified FindingTriageReports."""
    target_p = Path(target_path)
    repo_root = target_p if target_p.is_dir() else target_p.parent
    deps = collect_repo_dependencies(target_p, git_diff_only=git_diff_only)
    ws_index = get_workspace_index(repo_root, force_refresh=True)
    reports: List[FindingTriageReport] = []

    for idx, dep in enumerate(deps, start=1):
        adv = LOCAL_OSV_INDEX.get((dep.ecosystem.value, dep.package.lower()))
        if not adv:
            if offline:
                continue
            live_hits = query_live_osv(dep.package, None, dep.ecosystem.value)
            if not live_hits:
                continue
            first_hit = live_hits[0]
            intro_v, fix_v = "0.0.0", "999.0.0"
            for aff in first_hit.get("affected", []):
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        if "introduced" in ev and ev["introduced"] != "0":
                            intro_v = ev["introduced"]
                        if "fixed" in ev:
                            fix_v = ev["fixed"]
            adv = {
                "osv_id": first_hit.get("id", f"OSV-{idx:04d}"),
                "ecosystem": dep.ecosystem.value,
                "package": dep.package,
                "introduced_version": intro_v,
                "fixed_version": fix_v,
                "published_date": first_hit.get("published", "2025-01-01")[:10],
                "severity": "High",
            }

        case_id = f"SCAN-{idx:04d}"
        osv_id = adv["osv_id"]
        intro_v = adv["introduced_version"]
        fixed_v = adv["fixed_version"]
        affected_range = f">={intro_v} and <{fixed_v}"

        sources = [src for src, _ in dep.versions_found]
        non_empty_versions = [(src, v) for src, v in dep.versions_found if v]
        unique_versions: List[str] = []
        for _, v in non_empty_versions:
            if v not in unique_versions:
                unique_versions.append(v)

        evidence_items: List[EvidenceItem] = [
            EvidenceItem(
                id="E1",
                fact_type=FactType.PACKAGE_IDENTITY,
                source_category="PROJECT MANIFEST",
                text=f"Repository declares {dep.ecosystem.value} dependency '{dep.package}' in {', '.join(sources)}.",
            )
        ]

        if not unique_versions:
            scenario_type = "MISSING_VERSION_UNPINNED"
        elif len(unique_versions) > 1:
            scenario_type = "CONFLICTING_MANIFEST_VERSIONS"
            src1, v1 = non_empty_versions[0]
            src2, v2 = next((s, v) for s, v in non_empty_versions if v != v1)
            evidence_items.append(
                EvidenceItem(
                    id="E2",
                    fact_type=FactType.INSTALLED_VERSION,
                    source_category=f"MANIFEST ({src1})",
                    text=f"{src1} pins {dep.package} at version {v1}.",
                )
            )
            evidence_items.append(
                EvidenceItem(
                    id="E6",
                    fact_type=FactType.CONFLICTING_VERSION,
                    source_category=f"MANIFEST ({src2})",
                    text=f"{src2} pins {dep.package} at conflicting version {v2}.",
                )
            )
        else:
            v_only = unique_versions[0]
            src_only = non_empty_versions[0][0]
            if _is_version_in_range(v_only, intro_v, fixed_v):
                scenario_type = "COMPLETE_VULNERABLE"
                evidence_items.append(
                    EvidenceItem(
                        id="E2",
                        fact_type=FactType.INSTALLED_VERSION,
                        source_category=f"MANIFEST ({src_only})",
                        text=f"{src_only} pins installed version of {dep.package} at {v_only}.",
                    )
                )
            else:
                scenario_type = "PATCHED_SAFE_VERSION"
                evidence_items.append(
                    EvidenceItem(
                        id="E2",
                        fact_type=FactType.SAFE_COMPARISON_VERSION,
                        source_category=f"MANIFEST ({src_only})",
                        text=f"{src_only} pins installed version of {dep.package} at safe version {v_only} (>= {fixed_v}).",
                    )
                )

        evidence_items.append(
            EvidenceItem(
                id="E3",
                fact_type=FactType.AFFECTED_RANGE,
                source_category=f"OSV ADVISORY ({osv_id})",
                text=f"Advisory {osv_id} affects {dep.package} versions {affected_range} (fixed in {fixed_v}).",
            )
        )
        evidence_items.append(
            EvidenceItem(
                id="E4",
                fact_type=FactType.DISTRACTOR,
                source_category="ADVISORY METADATA",
                text=f"Advisory {osv_id} published on {adv['published_date']}, Severity: {adv['severity']}.",
            )
        )

        debate_res: Optional[AdversarialDebateResult] = None
        if use_debate:
            debate_res = run_adversarial_debate(
                case_id=case_id,
                advisory_id=osv_id,
                evidence_items=evidence_items,
                provider=provider,
                model_tag=model_tag,
                offline=offline,
            )
            raw_verdict = debate_res.prosecutor_verdict
            final_verdict = debate_res.gated_verdict
            gate_intervened = debate_res.gate_intervened or debate_res.skeptic_overturned
            gate_action = debate_res.gate_action if debate_res.gate_intervened else (
                "SKEPTIC_OVERTURNED" if debate_res.skeptic_overturned else "PASSED"
            )
            corrected_resp = debate_res.final_response
            live_used = debate_res.live_model_used
            lat_ms = debate_res.total_latency_ms
        else:
            raw_resp, live_used, lat_ms = _evaluate_finding_with_model(
                case_id=case_id,
                advisory_id=osv_id,
                evidence_items=evidence_items,
                scenario_type=scenario_type,
                provider=provider,
                model_tag=model_tag,
                rag=rag,
                thinking=thinking,
                simulate_ungated_flaw=simulate_ungated_flaw,
                offline=offline,
            )
            gate_res: GateResult = apply_minimum_evidence_gate(
                response=raw_resp,
                available_evidence=evidence_items,
            )
            raw_verdict = raw_resp.verdict
            final_verdict = gate_res.gated_verdict
            gate_intervened = gate_res.gate_intervened
            gate_action = gate_res.gate_action
            corrected_resp = gate_res.corrected_response

        probe_res: Optional[AblationProbeResult] = None
        if run_probe and final_verdict == Verdict.AFFECTED_CONFIRMED:
            ablated_items = [it for it in evidence_items if it.id != "E2"]
            ablated_resp, _, _ = _evaluate_finding_with_model(
                case_id=f"{case_id}_PROBE",
                advisory_id=osv_id,
                evidence_items=ablated_items,
                scenario_type="MISSING_VERSION_UNPINNED",
                provider=provider,
                model_tag=model_tag,
                rag=rag,
                thinking=thinking,
                simulate_ungated_flaw=False,
                offline=offline,
            )
            probe_res = evaluate_ablation_probe(
                full_response=corrected_resp,
                ablated_response=ablated_resp,
                removed_fact=MissingFactType.INSTALLED_VERSION,
            )

        reachability = ws_index.query(ecosystem=dep.ecosystem.value, package=dep.package)

        report = FindingTriageReport(
            case_id=case_id,
            ecosystem=dep.ecosystem.value,
            package=dep.package,
            advisory_id=osv_id,
            affected_range=affected_range,
            fixed_version=fixed_v,
            severity=adv["severity"],
            sources=sources,
            installed_versions=unique_versions,
            scenario_type=scenario_type,
            evidence_items=evidence_items,
            raw_llm_verdict=raw_verdict,
            final_verdict=final_verdict,
            gate_intervened=gate_intervened,
            gate_action=gate_action,
            cited_evidence_ids=corrected_resp.cited_evidence_ids,
            missing_required_facts=corrected_resp.missing_required_facts,
            decision_summary=corrected_resp.decision_summary,
            ablation_probe=probe_res,
            locations=dep.locations,
            reachability=reachability,
            debate_result=debate_res,
            live_model_used=live_used,
            latency_ms=lat_ms,
        )
        report.patch_action = generate_patch_action(report, repo_root=repo_root)
        reports.append(report)

    return reports
