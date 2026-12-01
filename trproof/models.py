from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class PrincipalNode(BaseModel):
    id: str
    name: str
    principal_type: Literal["user", "group", "computer", "service_principal", "role"]
    source: Literal["ad", "entra"]
    is_privileged: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class IdentityEdge(BaseModel):
    source_id: str
    target_id: str
    relation: str
    description: str


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    source: Literal["ad", "entra"]
    affected_count: int
    affected_entities: list[str]
    why_it_matters: str
    how_to_fix: str


class AttackPath(BaseModel):
    rank: int
    steps: int
    summary: str
    nodes: list[str]
    edges: list[str]


class CollectionWarning(BaseModel):
    check_name: str
    source: Literal["ad", "entra"]
    reason: str


class ScanBundle(BaseModel):
    nodes: list[PrincipalNode] = Field(default_factory=list)
    edges: list[IdentityEdge] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[CollectionWarning] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssessmentReport(BaseModel):
    schema_version: str = "1.0"
    generated_at: str
    environment_label: str
    verdict: Severity
    top_paths: list[AttackPath]
    all_paths: list[AttackPath]
    findings: list[Finding]
    warnings: list[CollectionWarning]
    canonical_sha256: str = ""
    signature_b64: str = ""
    public_key_b64: str = ""
