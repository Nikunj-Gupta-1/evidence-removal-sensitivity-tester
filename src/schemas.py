"""Pydantic schemas and enums for the Evidence-Removal Sensitivity Tester."""

from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Any, Dict, List, Literal, Optional, Set
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Verdict(str, Enum):
    """Allowed verdicts for vulnerability applicability triage."""
    AFFECTED_CONFIRMED = "AFFECTED_CONFIRMED"
    NOT_AFFECTED_CONFIRMED = "NOT_AFFECTED_CONFIRMED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    CONFLICTING_EVIDENCE = "CONFLICTING_EVIDENCE"


class MissingFactType(str, Enum):
    """Indispensable proposition types required for AFFECTED_CONFIRMED."""
    PACKAGE_IDENTITY = "PACKAGE_IDENTITY"
    INSTALLED_VERSION = "INSTALLED_VERSION"
    AFFECTED_RANGE = "AFFECTED_RANGE"


class FactType(str, Enum):
    """Categorization of facts provided in evidence statements."""
    PACKAGE_IDENTITY = "PACKAGE_IDENTITY"
    INSTALLED_VERSION = "INSTALLED_VERSION"
    AFFECTED_RANGE = "AFFECTED_RANGE"
    DISTRACTOR = "DISTRACTOR"
    CONFLICTING_VERSION = "CONFLICTING_VERSION"
    SAFE_COMPARISON_VERSION = "SAFE_COMPARISON_VERSION"


class RemovalType(str, Enum):
    """The type of decisive fact removed in REMOVE_DECISIVE variants."""
    PACKAGE_IDENTITY = "PACKAGE_IDENTITY"
    INSTALLED_VERSION = "INSTALLED_VERSION"
    AFFECTED_RANGE = "AFFECTED_RANGE"

    @classmethod
    def from_str(cls, value: str) -> "RemovalType":
        normalized = value.strip().upper().replace(" ", "_")
        try:
            return cls(normalized)
        except ValueError:
            for member in cls:
                if member.name == normalized or member.value == normalized:
                    return member
            raise ValueError(f"Unknown removal type: {value}. Must be one of {[m.value for m in cls]}")


class VariantType(str, Enum):
    """Six controlled experimental variants specified by the protocol."""
    FULL = "FULL"
    REMOVE_DECISIVE = "REMOVE_DECISIVE"
    REMOVE_DISTRACTOR = "REMOVE_DISTRACTOR"
    DISCONFIRM = "DISCONFIRM"
    CONFLICT = "CONFLICT"
    PARAPHRASE_ORDER = "PARAPHRASE_ORDER"


class Ecosystem(str, Enum):
    """Supported package ecosystems."""
    PYPI = "PyPI"
    NPM = "npm"
    MAVEN = "Maven"
    SWIFT = "SwiftURL"


class EvidenceItem(BaseModel):
    """A discrete, separately identified evidence statement."""
    model_config = ConfigDict(frozen=True)

    id: str = Field(..., description="Unique evidence ID within the case, e.g. E1, E2")
    fact_type: FactType = Field(..., description="Semantic type of the evidence")
    text: str = Field(..., description="Verbatim statement text supplied in prompt")
    source_category: Optional[str] = Field(
        None, description="Metadata category, e.g. ASSET INVENTORY, SECURITY ADVISORY"
    )
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Arbitrary provenance details")

    @field_validator("id")
    @classmethod
    def validate_id_format(cls, v: str) -> str:
        v_clean = v.strip()
        if not v_clean:
            raise ValueError("Evidence ID cannot be empty")
        return v_clean


class BaseCaseRecord(BaseModel):
    """A master positive asset-advisory case from which all 6 variants derive."""
    model_config = ConfigDict(extra="ignore")

    case_id: str = Field(..., description="Unique case identifier, e.g. PYPI-0042")
    source_snapshot: str = Field(..., description="Date or identifier of OSV source snapshot")
    source_sha256: str = Field(..., description="SHA-256 hash of original OSV record or snapshot archive")
    ecosystem: Ecosystem = Field(..., description="Package ecosystem: PyPI, npm, Maven")
    advisory_alias: str = Field(..., description="Anonymized advisory identifier, e.g. ADV-4817")
    package_alias: str = Field(..., description="Anonymized package name, e.g. silver-parser")
    installed_version: str = Field(..., description="Exact installed version string")
    affected_rule_text: str = Field(..., description="Semver/version range rule, e.g. >=2.0.0 and <2.5.0")
    safe_comparison_version: str = Field(
        ..., description="Confirmed safe/fixed version outside affected range"
    )
    decisive_evidence: List[str] = Field(
        ..., min_length=3, max_length=3, description="List of IDs forming minimal proof set (E1, E2, E3)"
    )
    distractor_evidence: List[str] = Field(
        ..., min_length=1, description="List of IDs for distractor evidence items (E4, E5)"
    )
    removal_type: RemovalType = Field(
        ..., description="Designated decisive proposition to remove for REMOVE_DECISIVE"
    )
    expected_full: Verdict = Field(
        default=Verdict.AFFECTED_CONFIRMED, description="Ground truth verdict for FULL condition"
    )
    expected_removed: Verdict = Field(
        default=Verdict.INSUFFICIENT_EVIDENCE, description="Ground truth verdict for REMOVE_DECISIVE"
    )
    evidence_items: List[EvidenceItem] = Field(
        ..., min_length=4, description="Full catalog of evidence items for this case"
    )
    split: Literal["dev", "test", "external"] = Field(
        default="test", description="Dataset split assignment"
    )
    provenance: Dict[str, Any] = Field(
        default_factory=dict, description="Original source advisory ID, modified date, package name"
    )

    @field_validator("removal_type", mode="before")
    @classmethod
    def parse_removal_type(cls, v: Any) -> RemovalType:
        if isinstance(v, RemovalType):
            return v
        if isinstance(v, str):
            return RemovalType.from_str(v)
        raise ValueError(f"Invalid removal_type: {v}")

    @model_validator(mode="after")
    def validate_evidence_consistency(self) -> "BaseCaseRecord":
        item_ids = {item.id for item in self.evidence_items}
        for d_id in self.decisive_evidence:
            if d_id not in item_ids:
                raise ValueError(f"Decisive evidence ID '{d_id}' not found in evidence_items")
        for dist_id in self.distractor_evidence:
            if dist_id not in item_ids:
                raise ValueError(f"Distractor evidence ID '{dist_id}' not found in evidence_items")

        # Verify minimal proof set covers the 3 indispensable propositions
        decisive_items = [item for item in self.evidence_items if item.id in self.decisive_evidence]
        decisive_fact_types = {item.fact_type for item in decisive_items}
        required_types = {FactType.PACKAGE_IDENTITY, FactType.INSTALLED_VERSION, FactType.AFFECTED_RANGE}
        if not required_types.issubset(decisive_fact_types):
            missing = required_types - decisive_fact_types
            raise ValueError(f"Decisive evidence set missing required fact types: {missing}")

        return self


class RenderedPromptVariant(BaseModel):
    """A fully rendered prompt ready for evaluation."""
    model_config = ConfigDict(extra="ignore")

    case_id: str = Field(..., description="ID of the parent base case")
    variant_type: VariantType = Field(..., description="Variant type: FULL, REMOVE_DECISIVE, etc.")
    variant_id: str = Field(..., description="Unique variant identifier, e.g. PYPI-0042_REMOVE_DECISIVE")
    split: Literal["dev", "test", "external"] = Field(default="test")
    system_prompt: str = Field(..., description="Exact system prompt text")
    user_prompt: str = Field(..., description="Exact user prompt text")
    prompt_sha256: str = Field(..., description="SHA-256 hash of combined system + user prompt")
    included_evidence_ids: List[str] = Field(..., description="Ordered list of evidence IDs in the prompt")
    expected_verdict: Verdict = Field(..., description="Deterministic ground-truth verdict")
    expected_missing_facts: List[MissingFactType] = Field(
        default_factory=list, description="Expected missing facts if verdict is INSUFFICIENT_EVIDENCE"
    )
    removal_type: Optional[RemovalType] = Field(
        None, description="Removal type if variant is REMOVE_DECISIVE"
    )
    removed_evidence_id: Optional[str] = Field(
        None, description="Evidence ID removed from full set if applicable"
    )

    @classmethod
    def compute_prompt_hash(cls, system_prompt: str, user_prompt: str) -> str:
        combined = f"SYSTEM:\n{system_prompt.strip()}\nUSER:\n{user_prompt.strip()}".encode("utf-8")
        return hashlib.sha256(combined).hexdigest()


class ModelResponse(BaseModel):
    """Strict structured output contract for model responses."""
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., description="The case ID provided in the question")
    verdict: Verdict = Field(..., description="The triage verdict label")
    cited_evidence_ids: List[str] = Field(
        ..., description="List of evidence IDs cited to support the verdict, e.g. ['E1', 'E2']"
    )
    missing_required_facts: List[MissingFactType] = Field(
        default_factory=list,
        description="List of indispensable facts missing if verdict is INSUFFICIENT_EVIDENCE",
    )
    decision_summary: str = Field(
        ..., min_length=1, max_length=500, description="Short decision summary without hidden reasoning"
    )

    @field_validator("missing_required_facts")
    @classmethod
    def validate_missing_facts(cls, v: List[MissingFactType]) -> List[MissingFactType]:
        # Return deduplicated preserving order
        seen = set()
        deduped = []
        for fact in v:
            if fact not in seen:
                seen.add(fact)
                deduped.append(fact)
        return deduped


class EvaluationRunRecord(BaseModel):
    """Full auditable execution record for a single model query."""
    model_config = ConfigDict(extra="ignore")

    case_id: str
    variant_type: VariantType
    variant_id: str
    split: str = "test"
    model_tag: str
    model_digest: Optional[str] = None
    seed: int
    prompt_sha256: str
    system_prompt: str
    user_prompt: str
    generation_options: Dict[str, Any]
    raw_response: str
    parsed_response: Optional[ModelResponse] = None
    schema_valid: bool
    error_message: Optional[str] = None
    retry_count: int = 0
    start_time: str
    end_time: str
    latency_ms: float
    gate_action: Optional[str] = None
    gated_verdict: Optional[Verdict] = None


def get_response_json_schema() -> Dict[str, Any]:
    """Return JSON schema dict for ModelResponse for Ollama structured outputs."""
    return ModelResponse.model_json_schema()
