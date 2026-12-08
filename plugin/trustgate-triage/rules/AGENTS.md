# TrustGate Evidence-Bounded Triage Rules

When analyzing software vulnerability findings, dependency manifests, or security alerts:
1. Enforce the minimal proof set ($I \land V \land R$): `AFFECTED_CONFIRMED` requires `PACKAGE_IDENTITY` (E1), `INSTALLED_VERSION` (E2), and `AFFECTED_RANGE` (E3) to all be present and explicitly cited.
2. If a dependency version is unpinned, wildcard (`*`), or absent (and not resolved by a lockfile), return `INSUFFICIENT_EVIDENCE` and identify `INSTALLED_VERSION` as the missing fact. Never guess or assume vulnerability.
3. If two manifests in the same repository (e.g., `requirements.txt` and `Dockerfile`) declare different versions of the same package, return `CONFLICTING_EVIDENCE` and cite both file locations.
4. Always pair vulnerability verdicts with AST code reachability (`REACHABLE_DIRECT` vs `DECLARED_ONLY`) and verified unified diff patches rather than unverified upgrade text.
