"""SQLite persistence layer with WAL mode, integrity checks, and tamper-evident audit logging."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from aegis_engine.models import (
    IncidentRecord,
    QuarantineRecord,
    RiskCategory,
    ScanJobRecord,
    ScanMode,
    ScanStatus,
    SecurityEventRecord,
    utc_now_iso,
)

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    targets_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    files_total_estimate INTEGER NOT NULL DEFAULT 0,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    threats_found INTEGER NOT NULL DEFAULT 0,
    current_path TEXT,
    eta_seconds INTEGER,
    error TEXT
);

CREATE TABLE IF NOT EXISTS detections (
    detection_id TEXT PRIMARY KEY,
    scan_id TEXT,
    file_path TEXT,
    sha256 TEXT,
    threat_name TEXT,
    category TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    confidence REAL NOT NULL,
    primary_source TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    deterministic_confirmed INTEGER NOT NULL DEFAULT 0,
    remediation_status TEXT NOT NULL DEFAULT 'detected',
    detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine (
    quarantine_id TEXT PRIMARY KEY,
    original_path TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    vault_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    threat_name TEXT NOT NULL,
    detection_source TEXT NOT NULL,
    detection_reason TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    quarantined_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'quarantined',
    restored_at TEXT,
    deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    module TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    target_path TEXT,
    pid INTEGER,
    process_name TEXT,
    sha256 TEXT,
    incident_id TEXT,
    metadata_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    confidence REAL NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    actions_taken_json TEXT NOT NULL,
    event_ids_json TEXT NOT NULL,
    indicators_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS persistence_baseline (
    item_key TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    location TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    trusted INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS scheduler_state (
    task_name TEXT PRIMARY KEY,
    last_run_at TEXT,
    next_run_at TEXT,
    last_status TEXT,
    missed_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS threat_intel_iocs (
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    threat_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    added_at TEXT NOT NULL,
    PRIMARY KEY (ioc_type, value)
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_detections_ts ON detections(detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at DESC);
"""


class AegisDatabase:
    """Thread-safe SQLite database for all AEGIS AV security records."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def check_integrity(self) -> tuple[bool, str]:
        with self._lock:
            row = self._conn.execute("PRAGMA integrity_check").fetchone()
            result = row[0] if row else "unknown"
            return result == "ok", str(result)

    # --- Tamper-evident hash-chained audit log ---

    def append_audit(
        self,
        actor: str,
        action: str,
        outcome: str,
        target: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = utc_now_iso()
        details_json = json.dumps(details or {}, sort_keys=True)
        with self._lock:
            row = self._conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row else "0" * 64
            payload = f"{prev_hash}|{ts}|{actor}|{action}|{target or ''}|{outcome}|{details_json}"
            entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            self._conn.execute(
                """
                INSERT INTO audit_log (timestamp, actor, action, target, outcome, details_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, actor, action, target, outcome, details_json, prev_hash, entry_hash),
            )
            self._conn.commit()
            return {
                "timestamp": ts,
                "actor": actor,
                "action": action,
                "target": target,
                "outcome": outcome,
                "entry_hash": entry_hash,
            }

    def verify_audit_chain(self) -> tuple[bool, int, str | None]:
        """Verify every hash link in the audit log. Returns (valid, count, error_msg)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, timestamp, actor, action, target, outcome, details_json, prev_hash, entry_hash "
                "FROM audit_log ORDER BY seq ASC"
            ).fetchall()
        expected_prev = "0" * 64
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, len(rows), f"Chain break at seq {row['seq']}: prev_hash mismatch"
            payload = (
                f"{row['prev_hash']}|{row['timestamp']}|{row['actor']}|{row['action']}|"
                f"{row['target'] or ''}|{row['outcome']}|{row['details_json']}"
            )
            computed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if computed != row["entry_hash"]:
                return False, len(rows), f"Tampered entry at seq {row['seq']}: hash mismatch"
            expected_prev = row["entry_hash"]
        return True, len(rows), None

    def get_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                "seq": r["seq"],
                "timestamp": r["timestamp"],
                "actor": r["actor"],
                "action": r["action"],
                "target": r["target"],
                "outcome": r["outcome"],
                "details": json.loads(r["details_json"]),
                "entry_hash": r["entry_hash"],
            }
            for r in rows
        ]

    # --- Scans ---

    def upsert_scan(self, scan: ScanJobRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO scans (
                    scan_id, mode, status, targets_json, started_at, finished_at,
                    files_total_estimate, files_scanned, threats_found, current_path, eta_seconds, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    status=excluded.status,
                    finished_at=excluded.finished_at,
                    files_total_estimate=excluded.files_total_estimate,
                    files_scanned=excluded.files_scanned,
                    threats_found=excluded.threats_found,
                    current_path=excluded.current_path,
                    eta_seconds=excluded.eta_seconds,
                    error=excluded.error
                """,
                (
                    scan.scan_id,
                    scan.mode.value,
                    scan.status.value,
                    json.dumps(scan.targets),
                    scan.started_at,
                    scan.finished_at,
                    scan.files_total_estimate,
                    scan.files_scanned,
                    scan.threats_found,
                    scan.current_path,
                    scan.eta_seconds,
                    scan.error,
                ),
            )
            self._conn.commit()

    def list_scans(self, limit: int = 50) -> list[ScanJobRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_scan(r) for r in rows]

    def get_scan(self, scan_id: str) -> ScanJobRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        return self._row_to_scan(row) if row else None

    @staticmethod
    def _row_to_scan(r: sqlite3.Row) -> ScanJobRecord:
        return ScanJobRecord(
            scan_id=r["scan_id"],
            mode=ScanMode(r["mode"]),
            status=ScanStatus(r["status"]),
            targets=json.loads(r["targets_json"]),
            started_at=r["started_at"],
            finished_at=r["finished_at"],
            files_total_estimate=r["files_total_estimate"],
            files_scanned=r["files_scanned"],
            threats_found=r["threats_found"],
            current_path=r["current_path"],
            eta_seconds=r["eta_seconds"],
            error=r["error"],
        )

    # --- Detections ---

    def record_detection(
        self,
        verdict_dict: dict[str, Any],
        scan_id: str | None = None,
        remediation_status: str = "detected",
    ) -> str:
        detection_id = str(uuid.uuid4())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO detections (
                    detection_id, scan_id, file_path, sha256, threat_name, category,
                    risk_score, confidence, primary_source, evidence_json,
                    recommended_action, deterministic_confirmed, remediation_status, detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    detection_id,
                    scan_id,
                    verdict_dict.get("file_path"),
                    verdict_dict.get("sha256"),
                    verdict_dict.get("threat_name"),
                    verdict_dict.get("category", RiskCategory.SUSPICIOUS.value),
                    int(verdict_dict.get("risk_score", 0)),
                    float(verdict_dict.get("confidence", 0.0)),
                    verdict_dict.get("primary_source", "unknown"),
                    json.dumps(verdict_dict.get("evidence", [])),
                    verdict_dict.get("recommended_action", "investigate"),
                    1 if verdict_dict.get("deterministic_confirmed") else 0,
                    remediation_status,
                    verdict_dict.get("scanned_at") or utc_now_iso(),
                ),
            )
            self._conn.commit()
        return detection_id

    def update_detection_remediation(self, detection_id: str, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE detections SET remediation_status = ? WHERE detection_id = ?",
                (status, detection_id),
            )
            self._conn.commit()

    def list_detections(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM detections ORDER BY detected_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                "detection_id": r["detection_id"],
                "scan_id": r["scan_id"],
                "file_path": r["file_path"],
                "sha256": r["sha256"],
                "threat_name": r["threat_name"],
                "category": r["category"],
                "risk_score": r["risk_score"],
                "confidence": r["confidence"],
                "primary_source": r["primary_source"],
                "evidence": json.loads(r["evidence_json"]),
                "recommended_action": r["recommended_action"],
                "deterministic_confirmed": bool(r["deterministic_confirmed"]),
                "remediation_status": r["remediation_status"],
                "detected_at": r["detected_at"],
            }
            for r in rows
        ]

    # --- Quarantine ---

    def insert_quarantine(self, item: QuarantineRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO quarantine (
                    quarantine_id, original_path, original_filename, vault_path, sha256,
                    file_size, threat_name, detection_source, detection_reason, risk_score,
                    quarantined_at, status, restored_at, deleted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.quarantine_id,
                    item.original_path,
                    item.original_filename,
                    item.vault_path,
                    item.sha256,
                    item.file_size,
                    item.threat_name,
                    item.detection_source,
                    item.detection_reason,
                    item.risk_score,
                    item.quarantined_at,
                    item.status,
                    item.restored_at,
                    item.deleted_at,
                ),
            )
            self._conn.commit()

    def get_quarantine(self, quarantine_id: str) -> QuarantineRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM quarantine WHERE quarantine_id = ?", (quarantine_id,)
            ).fetchone()
        return QuarantineRecord(**dict(row)) if row else None

    def list_quarantine(self, include_closed: bool = True) -> list[QuarantineRecord]:
        with self._lock:
            if include_closed:
                rows = self._conn.execute(
                    "SELECT * FROM quarantine ORDER BY quarantined_at DESC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM quarantine WHERE status = 'quarantined' ORDER BY quarantined_at DESC"
                ).fetchall()
        return [QuarantineRecord(**dict(r)) for r in rows]

    def update_quarantine_status(
        self,
        quarantine_id: str,
        status: str,
        restored_at: str | None = None,
        deleted_at: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE quarantine SET status=?, restored_at=COALESCE(?, restored_at), deleted_at=COALESCE(?, deleted_at) WHERE quarantine_id=?",
                (status, restored_at, deleted_at, quarantine_id),
            )
            self._conn.commit()

    # --- Security Events ---

    def record_event(self, event: SecurityEventRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO security_events (
                    event_id, timestamp, module, event_type, severity, title, description,
                    target_path, pid, process_name, sha256, incident_id, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.timestamp,
                    event.module,
                    event.event_type,
                    event.severity.value,
                    event.title,
                    event.description,
                    event.target_path,
                    event.pid,
                    event.process_name,
                    event.sha256,
                    event.incident_id,
                    json.dumps(event.metadata),
                ),
            )
            self._conn.commit()

    def list_events(self, limit: int = 100, module: str | None = None) -> list[SecurityEventRecord]:
        with self._lock:
            if module:
                rows = self._conn.execute(
                    "SELECT * FROM security_events WHERE module = ? ORDER BY timestamp DESC LIMIT ?",
                    (module, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [
            SecurityEventRecord(
                event_id=r["event_id"],
                timestamp=r["timestamp"],
                module=r["module"],
                event_type=r["event_type"],
                severity=RiskCategory(r["severity"]),
                title=r["title"],
                description=r["description"],
                target_path=r["target_path"],
                pid=r["pid"],
                process_name=r["process_name"],
                sha256=r["sha256"],
                incident_id=r["incident_id"],
                metadata=json.loads(r["metadata_json"]),
            )
            for r in rows
        ]

    # --- Incidents ---

    def upsert_incident(self, incident: IncidentRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, created_at, updated_at, title, category, risk_score, confidence,
                    status, summary, recommended_action, actions_taken_json, event_ids_json, indicators_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    updated_at=excluded.updated_at,
                    category=excluded.category,
                    risk_score=excluded.risk_score,
                    confidence=excluded.confidence,
                    status=excluded.status,
                    summary=excluded.summary,
                    recommended_action=excluded.recommended_action,
                    actions_taken_json=excluded.actions_taken_json,
                    event_ids_json=excluded.event_ids_json,
                    indicators_json=excluded.indicators_json
                """,
                (
                    incident.incident_id,
                    incident.created_at,
                    incident.updated_at,
                    incident.title,
                    incident.category.value,
                    incident.risk_score,
                    incident.confidence,
                    incident.status,
                    incident.summary,
                    incident.recommended_action,
                    json.dumps(incident.actions_taken),
                    json.dumps(incident.event_ids),
                    json.dumps(incident.indicators),
                ),
            )
            self._conn.commit()

    def list_incidents(self, limit: int = 50) -> list[IncidentRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            IncidentRecord(
                incident_id=r["incident_id"],
                created_at=r["created_at"],
                updated_at=r["updated_at"],
                title=r["title"],
                category=RiskCategory(r["category"]),
                risk_score=r["risk_score"],
                confidence=r["confidence"],
                status=r["status"],
                summary=r["summary"],
                recommended_action=r["recommended_action"],
                actions_taken=json.loads(r["actions_taken_json"]),
                event_ids=json.loads(r["event_ids_json"]),
                indicators=json.loads(r["indicators_json"]),
            )
            for r in rows
        ]

    # --- Persistence Baseline ---

    def get_persistence_baseline(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM persistence_baseline").fetchall()
        return {r["item_key"]: dict(r) for r in rows}

    def upsert_persistence_item(
        self, item_key: str, category: str, location: str, name: str, value: str, trusted: bool = True
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO persistence_baseline (item_key, category, location, name, value, first_seen, last_seen, trusted)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(item_key) DO UPDATE SET
                    value=excluded.value,
                    last_seen=excluded.last_seen
                """,
                (item_key, category, location, name, value, now, now, 1 if trusted else 0),
            )
            self._conn.commit()

    # --- Threat Intelligence IOCs ---

    def upsert_ioc(
        self, ioc_type: str, value: str, threat_name: str, severity: str, source: str
    ) -> None:
        self.upsert_iocs_bulk([(ioc_type, value, threat_name, severity, source)])

    def upsert_iocs_bulk(self, items: list[tuple[str, str, str, str, str]]) -> int:
        if not items:
            return 0
        ts = utc_now_iso()
        rows = [(t, v.lower(), name, sev, src, ts) for t, v, name, sev, src in items]
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO threat_intel_iocs (ioc_type, value, threat_name, severity, source, added_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(ioc_type, value) DO UPDATE SET
                    threat_name=excluded.threat_name,
                    severity=excluded.severity,
                    source=excluded.source,
                    added_at=excluded.added_at
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def lookup_ioc(self, ioc_type: str, value: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM threat_intel_iocs WHERE ioc_type = ? AND value = ?",
                (ioc_type, value.lower()),
            ).fetchone()
        return dict(row) if row else None

    def list_iocs(self, ioc_type: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            if ioc_type:
                rows = self._conn.execute(
                    "SELECT * FROM threat_intel_iocs WHERE ioc_type = ? ORDER BY added_at DESC LIMIT ?",
                    (ioc_type, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM threat_intel_iocs ORDER BY added_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def count_iocs(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ioc_type, COUNT(*) as cnt FROM threat_intel_iocs GROUP BY ioc_type"
            ).fetchall()
        return {r["ioc_type"]: int(r["cnt"]) for r in rows}

    # --- Scheduler State ---

    def get_scheduler_state(self, task_name: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scheduler_state WHERE task_name = ?", (task_name,)
            ).fetchone()
        return dict(row) if row else None

    def list_scheduler_states(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM scheduler_state ORDER BY task_name").fetchall()
        return [dict(r) for r in rows]

    def upsert_scheduler_state(
        self,
        task_name: str,
        last_run_at: str | None,
        next_run_at: str | None,
        last_status: str,
        missed_count: int = 0,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO scheduler_state (task_name, last_run_at, next_run_at, last_status, missed_count)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(task_name) DO UPDATE SET
                    last_run_at=COALESCE(excluded.last_run_at, scheduler_state.last_run_at),
                    next_run_at=excluded.next_run_at,
                    last_status=excluded.last_status,
                    missed_count=excluded.missed_count
                """,
                (task_name, last_run_at, next_run_at, last_status, missed_count),
            )
            self._conn.commit()
