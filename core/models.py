from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
from hashlib import sha256
from typing import Any
from pydantic import BaseModel, Field, computed_field

class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class AssetType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    URL = "url"
    ENDPOINT = "endpoint"
    PARAMETER = "parameter"

class Target(BaseModel):
    root: str
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    authorized: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)

class Asset(BaseModel):
    type: AssetType
    value: str
    source: str
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        return sha256(f"{self.type.value}:{self.value.strip().lower()}".encode()).hexdigest()[:16]

class Finding(BaseModel):
    title: str
    category: str
    severity: Severity = Severity.INFO
    target: str
    source_tool: str
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    evidence: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @computed_field
    @property
    def fingerprint(self) -> str:
        return sha256(f"{self.category}:{self.target}:{self.title}".lower().encode()).hexdigest()[:16]

class ScanContext(BaseModel):
    target: Target
    profile: str = "normal"
    concurrency: int = 20
    rate_limit_rps: float = 10.0
    timeout_sec: float = 15.0
    assets: list[Asset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    artifacts: dict[str, Any] = Field(default_factory=dict)

class AdapterResult(BaseModel):
    adapter_name: str
    skipped: bool = False
    reason: str | None = None
    assets: list[Asset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    artifacts: dict[str, Any] = Field(default_factory=dict)
