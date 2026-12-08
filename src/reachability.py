"""Single-pass parallel AST & static code reachability analyzer for Python, JS/TS, Java, and Swift."""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import re
from pathlib import Path
from typing import Dict, List, Literal, Optional, Set, Tuple
from pydantic import BaseModel, Field


SKIP_DIRS: Set[str] = {
    ".git",
    ".venv",
    ".venv-mlx",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".build",
    "out",
    "target",
    "DerivedData",
}

PACKAGE_TO_MODULES: Dict[str, List[str]] = {
    "pyyaml": ["yaml"],
    "pillow": ["PIL"],
    "scikit-learn": ["sklearn"],
    "python-jose": ["jose"],
    "python-dotenv": ["dotenv"],
    "beautifulsoup4": ["bs4"],
    "urllib3": ["urllib3"],
    "requests": ["requests"],
    "flask": ["flask"],
    "cryptography": ["cryptography"],
    "werkzeug": ["werkzeug"],
    "jinja2": ["jinja2"],
    "aiohttp": ["aiohttp"],
    "pydantic": ["pydantic"],
    "axios": ["axios"],
    "lodash": ["lodash"],
    "express": ["express"],
    "jsonwebtoken": ["jsonwebtoken"],
    "minimist": ["minimist"],
    "semver": ["semver"],
    "minimatch": ["minimatch"],
    "postcss": ["postcss"],
    "braces": ["braces"],
    "esbuild": ["esbuild"],
    # SwiftURL / SwiftPM real mappings (e.g., nootch-oc)
    "github.com/sparkle-project/sparkle": ["Sparkle"],
    "sparkle": ["Sparkle"],
    "github.com/apple/swift-asn1": ["SwiftASN1"],
    "swift-asn1": ["SwiftASN1"],
    "github.com/vapor/jwt-kit": ["JWTKit"],
    "jwt-kit": ["JWTKit"],
    "github.com/airbnb/lottie-spm": ["Lottie"],
    "lottie-spm": ["Lottie"],
    "github.com/sindresorhus/defaults": ["Defaults"],
    "defaults": ["Defaults"],
    "github.com/lo-cafe/codeeditor": ["CodeEditor"],
    "codeeditor": ["CodeEditor"],
    "github.com/lo-cafe/richtextkit": ["RichTextKit"],
    "richtextkit": ["RichTextKit"],
    "github.com/lo-cafe/settings": ["Settings"],
    "settings": ["Settings"],
    "github.com/sindresorhus/launchatlogin-modern": ["LaunchAtLogin"],
    "launchatlogin-modern": ["LaunchAtLogin"],
    "github.com/apple/swift-crypto": ["Crypto"],
    "swift-crypto": ["Crypto"],
    "github.com/apple/swift-certificates": ["X509"],
    "swift-certificates": ["X509"],
    "github.com/malcommac/swiftdate": ["SwiftDate"],
    "swiftdate": ["SwiftDate"],
    "github.com/apple/swift-algorithms": ["Algorithms"],
    "swift-algorithms": ["Algorithms"],
}


class CodeLocation(BaseModel):
    """Exact source code location where a dependency is imported or invoked."""

    file: str
    line: int
    symbol: str
    snippet: str


class ReachabilityResult(BaseModel):
    """Static reachability status for a declared package in a repository."""

    package: str
    status: Literal["REACHABLE_DIRECT", "DECLARED_ONLY", "NO_SOURCE_SCANNED"]
    imported_modules: List[str] = Field(default_factory=list)
    call_sites: List[CodeLocation] = Field(default_factory=list)


def _candidate_modules(ecosystem: str, package: str) -> List[str]:
    pkg_low = package.strip().lower().removesuffix(".git")
    if pkg_low in PACKAGE_TO_MODULES:
        return PACKAGE_TO_MODULES[pkg_low]
    if ecosystem.lower() == "swifturl":
        tail = pkg_low.rsplit("/", 1)[-1]
        if tail in PACKAGE_TO_MODULES:
            return PACKAGE_TO_MODULES[tail]
        return [tail, tail.replace("-", ""), tail.replace("-", "_")]
    if ecosystem.lower() == "maven" and ":" in pkg_low:
        group, artifact = pkg_low.split(":", 1)
        return [group, artifact, artifact.replace("-", ".")]
    normalized = pkg_low.replace("-", "_")
    if normalized != pkg_low:
        return [pkg_low, normalized]
    return [pkg_low]


def _should_skip(path: Path) -> bool:
    return any(part in SKIP_DIRS for part in path.parts)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _parse_single_python_file(args: Tuple[Path, Path]) -> Dict[str, List[CodeLocation]]:
    py_file, repo_root = args
    found: Dict[str, List[CodeLocation]] = {}
    try:
        source = py_file.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source, filename=str(py_file))
    except Exception:
        return found

    lines = source.splitlines()
    rel = str(py_file.relative_to(repo_root)) if repo_root.is_dir() else py_file.name
    alias_to_mod: Dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0].lower()
                local_name = alias.asname or alias.name.split(".", 1)[0]
                alias_to_mod[local_name] = top
                lineno = getattr(node, "lineno", 1)
                snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""
                found.setdefault(top, []).append(
                    CodeLocation(file=rel, line=lineno, symbol=f"import {alias.name}", snippet=snippet)
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0].lower()
            lineno = getattr(node, "lineno", 1)
            snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""
            for alias in node.names:
                alias_to_mod[alias.asname or alias.name] = top
            found.setdefault(top, []).append(
                CodeLocation(file=rel, line=lineno, symbol=f"from {node.module}", snippet=snippet)
            )

    if alias_to_mod:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                cname = _call_name(node.func)
                root_sym = cname.split(".", 1)[0]
                if root_sym in alias_to_mod:
                    mod_key = alias_to_mod[root_sym]
                    lineno = getattr(node, "lineno", 1)
                    snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""
                    found.setdefault(mod_key, []).append(
                        CodeLocation(file=rel, line=lineno, symbol=f"{cname}()", snippet=snippet)
                    )
    return found


def _parse_single_js_file(args: Tuple[Path, Path]) -> Dict[str, List[CodeLocation]]:
    js_file, repo_root = args
    found: Dict[str, List[CodeLocation]] = {}
    try:
        lines = js_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return found
    rel = str(js_file.relative_to(repo_root)) if repo_root.is_dir() else js_file.name
    es_re = re.compile(r"""import\s+(.+?)\s+from\s+['"]([^'"./][^'"]*)['"]""")
    req_re = re.compile(r"""(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"]([^'"./][^'"]*)['"]\s*\)""")
    bare_re = re.compile(r"""require\(\s*['"]([^'"./][^'"]*)['"]\s*\)""")

    alias_to_pkg: Dict[str, str] = {}
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        m_es = es_re.search(line)
        m_req = req_re.search(line)
        if m_es:
            pkg = m_es.group(2).split("/", 1)[0].lower()
            ident = m_es.group(1).strip().split()[0].strip("{},*")
            if ident:
                alias_to_pkg[ident] = pkg
            found.setdefault(pkg, []).append(CodeLocation(file=rel, line=lineno, symbol=f"import {pkg}", snippet=stripped))
        elif m_req:
            pkg = m_req.group(2).split("/", 1)[0].lower()
            alias_to_pkg[m_req.group(1)] = pkg
            found.setdefault(pkg, []).append(CodeLocation(file=rel, line=lineno, symbol=f"require('{pkg}')", snippet=stripped))
        elif bare_re.search(line):
            pkg = bare_re.search(line).group(1).split("/", 1)[0].lower()  # type: ignore[union-attr]
            found.setdefault(pkg, []).append(CodeLocation(file=rel, line=lineno, symbol=f"require('{pkg}')", snippet=stripped))
        elif alias_to_pkg:
            for alias, pkg in alias_to_pkg.items():
                if re.search(rf"\b{re.escape(alias)}\s*(?:\.|\()", line):
                    found.setdefault(pkg, []).append(
                        CodeLocation(file=rel, line=lineno, symbol=f"{alias}.call()", snippet=stripped)
                    )
                    break
    return found


def _parse_single_swift_file(args: Tuple[Path, Path]) -> Dict[str, List[CodeLocation]]:
    sf, repo_root = args
    found: Dict[str, List[CodeLocation]] = {}
    try:
        lines = sf.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return found
    rel = str(sf.relative_to(repo_root)) if repo_root.is_dir() else sf.name
    imp_re = re.compile(r"^\s*(?:@preconcurrency\s+)?(?:@_exported\s+)?import\s+(?:class|struct|enum|func|protocol\s+)?([A-Za-z_][A-Za-z0-9_]*)")
    for lineno, line in enumerate(lines, start=1):
        m = imp_re.match(line)
        if m:
            mod = m.group(1)
            found.setdefault(mod.lower(), []).append(
                CodeLocation(file=rel, line=lineno, symbol=f"import {mod}", snippet=line.strip())
            )
    return found


def _parse_single_java_file(args: Tuple[Path, Path]) -> Dict[str, List[CodeLocation]]:
    jf, repo_root = args
    found: Dict[str, List[CodeLocation]] = {}
    try:
        lines = jf.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return found
    rel = str(jf.relative_to(repo_root)) if repo_root.is_dir() else jf.name
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("import "):
            mod = stripped.removeprefix("import ").rstrip(";").strip()
            found.setdefault(mod.lower(), []).append(CodeLocation(file=rel, line=lineno, symbol=mod, snippet=stripped))
    return found


class WorkspaceImportIndex:
    """Single-pass O(files) parallel import & call-site index across Python, JS/TS, Java, and Swift."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root
        self.file_counts: Dict[str, int] = {"py": 0, "js": 0, "java": 0, "swift": 0}
        self.by_lang_mod: Dict[str, Dict[str, List[CodeLocation]]] = {
            "py": {},
            "js": {},
            "java": {},
            "swift": {},
        }
        self._build_index()

    def _build_index(self) -> None:
        py_files: List[Path] = []
        js_files: List[Path] = []
        java_files: List[Path] = []
        swift_files: List[Path] = []

        if self.repo_root.is_dir():
            for p in self.repo_root.rglob("*"):
                if not p.is_file() or _should_skip(p):
                    continue
                suf = p.suffix.lower()
                if suf == ".py":
                    py_files.append(p)
                elif suf in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
                    js_files.append(p)
                elif suf == ".java":
                    java_files.append(p)
                elif suf == ".swift":
                    swift_files.append(p)

        self.file_counts = {
            "py": len(py_files),
            "js": len(js_files),
            "java": len(java_files),
            "swift": len(swift_files),
        }

        with ThreadPoolExecutor(max_workers=8) as pool:
            for lang, flist, fn in [
                ("py", py_files, _parse_single_python_file),
                ("js", js_files, _parse_single_js_file),
                ("swift", swift_files, _parse_single_swift_file),
                ("java", java_files, _parse_single_java_file),
            ]:
                if not flist:
                    continue
                for partial in pool.map(fn, [(f, self.repo_root) for f in flist]):
                    for mod_key, locs in partial.items():
                        self.by_lang_mod[lang].setdefault(mod_key, []).extend(locs)

        for lang in self.by_lang_mod:
            for mod_key in self.by_lang_mod[lang]:
                # Deduplicate & sort deterministically
                uniq: Dict[Tuple[str, int, str], CodeLocation] = {}
                for loc in self.by_lang_mod[lang][mod_key]:
                    uniq[(loc.file, loc.line, loc.symbol)] = loc
                self.by_lang_mod[lang][mod_key] = sorted(uniq.values(), key=lambda c: (c.file, c.line))

    def query(self, ecosystem: str, package: str) -> ReachabilityResult:
        eco = ecosystem.strip().lower()
        lang_map = {"pypi": "py", "npm": "js", "maven": "java", "swifturl": "swift"}
        lang = lang_map.get(eco)
        if not lang or self.file_counts.get(lang, 0) == 0:
            return ReachabilityResult(package=package, status="NO_SOURCE_SCANNED")

        candidates = [c.lower() for c in _candidate_modules(ecosystem, package)]
        hits: List[CodeLocation] = []
        mods: Set[str] = set()

        lang_index = self.by_lang_mod[lang]
        if lang == "java":
            for mod_key, locs in lang_index.items():
                if any(c in mod_key for c in candidates if len(c) >= 3):
                    mods.add(mod_key)
                    hits.extend(locs)
        else:
            for cand in candidates:
                if cand in lang_index:
                    mods.add(cand)
                    hits.extend(lang_index[cand])

        hits.sort(key=lambda c: (c.file, c.line))
        status: Literal["REACHABLE_DIRECT", "DECLARED_ONLY", "NO_SOURCE_SCANNED"] = (
            "REACHABLE_DIRECT" if hits else "DECLARED_ONLY"
        )
        return ReachabilityResult(
            package=package,
            status=status,
            imported_modules=sorted(mods),
            call_sites=hits,
        )


_INDEX_CACHE: Dict[str, WorkspaceImportIndex] = {}


def get_workspace_index(target_path: str | Path, force_refresh: bool = False) -> WorkspaceImportIndex:
    root = Path(target_path).resolve()
    if root.is_file():
        root = root.parent
    key = str(root)
    if force_refresh or key not in _INDEX_CACHE:
        _INDEX_CACHE[key] = WorkspaceImportIndex(root)
    return _INDEX_CACHE[key]


def analyze_package_reachability(
    target_path: str | Path,
    ecosystem: str,
    package: str,
) -> ReachabilityResult:
    """Analyze static code reachability using the single-pass parallel workspace index."""
    idx = get_workspace_index(target_path)
    return idx.query(ecosystem=ecosystem, package=package)
