"""Core domain models for AEGIS AV."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class RiskCategory(str, Enum):
    CLEAN = "CLEAN"
    INFORMATIONAL = "INFORMATIONAL"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH_RISK = "HIGH RISK"
    CONFIRMED_MALICIOUS = "CONFIRMED MALICIOUS"


class ScanMode(str, Enum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"
    REMOVABLE = "removable"
    REALTIME = "realtime"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class EvidenceItem(BaseModel):
    source: str  # e.g. "hash_db", "yara", "clamav", "static_pe", "heuristic", "behavioral", "ml", "defender"
    rule_id: str
    description: str
    severity_points: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    details: dict[str, Any] = Field(default_factory=dict)


class DetectionVerdict(BaseModel):
    file_path: str | None = None
    sha256: str | None = None
    threat_name: str | None = None
    category: RiskCategory = RiskCategory.CLEAN
    risk_score: int = Field(default=0, ge=0, le=100)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    primary_source: str = "none"
    evidence: list[EvidenceItem] = Field(default_factory=list)
    recommended_action: str = "none"
    deterministic_confirmed: bool = False
    scanned_at: str = Field(default_factory=utc_now_iso)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanJobRecord(BaseModel):
    scan_id: str
    mode: ScanMode
    status: ScanStatus
    targets: list[str]
    started_at: str
    finished_at: str | None = None
    files_total_estimate: int = 0
    files_scanned: int = 0
    threats_found: int = 0
    current_path: str | None = None
    eta_seconds: int | None = None
    error: str | None = None


class QuarantineRecord(BaseModel):
    quarantine_id: str
    original_path: str
    original_filename: str
    vault_path: str
    sha256: str
    file_size: int
    threat_name: str
    detection_source: str
    detection_reason: str
    risk_score: int
    quarantined_at: str
    status: str = "quarantined"  # quarantined | restored | deleted
    restored_at: str | None = None
    deleted_at: str | None = None


class SecurityEventRecord(BaseModel):
    event_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    module: str  # sentinel, fs_monitor, process_monitor, ransomware, persistence, network, defender, quarantine, scanner
    event_type: str
    severity: RiskCategory = RiskCategory.INFORMATIONAL
    title: str
    description: str
    target_path: str | None = None
    pid: int | None = None
    process_name: str | None = None
    sha256: str | None = None
    incident_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentRecord(BaseModel):
    incident_id: str
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    title: str
    category: RiskCategory
    risk_score: int
    confidence: float
    status: str = "open"  # open | contained | remediated | resolved | false_positive
    summary: str
    recommended_action: str
    actions_taken: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    indicators: dict[str, Any] = Field(default_factory=dict)


class DefenderStatus(BaseModel):
    available: bool
    service_status: str  # Running, Stopped, NotInstalled, Unknown
    service_start_type: str = "Unknown"
    antivirus_enabled: bool | None = None
    realtime_protection_enabled: bool | None = None
    behavior_monitor_enabled: bool | None = None
    antispyware_enabled: bool | None = None
    ioav_protection_enabled: bool | None = None
    signature_version: str | None = None
    engine_version: str | None = None
    product_version: str | None = None
    quick_scan_age_days: int | None = None
    full_scan_age_days: int | None = None
    mpcmdrun_available: bool = False
    error: str | None = None
    checked_at: str = Field(default_factory=utc_now_iso)
