"""AEGIS SENTINEL — Autonomous Background Security Agent.

Orchestrates:
- Continuous observation (filesystem, processes, ransomware, persistence, network)
- Deep investigation & multi-event correlation
- Deterministic 5-tier risk policy
- Safe, auditable autonomous remediation (confirmed threats only)
- Windows Defender status inspection
- Scheduled autonomous scanning & threat intelligence refresh
"""

from __future__ import annotations

import logging
import threading
import uuid
from pathlib import Path
from typing import Any

from aegis_engine.compat import check_compatibility
from aegis_engine.config import AegisConfig, RuntimePaths, save_config
from aegis_engine.database import AegisDatabase
from aegis_engine.defender import WindowsDefenderBridge
from aegis_engine.models import (
    DetectionVerdict,
    RiskCategory,
    ScanMode,
    SecurityEventRecord,
    utc_now_iso,
)
from aegis_engine.notifications import DesktopNotifier
from aegis_engine.quarantine import QuarantineManager
from aegis_engine.scanners.clamav_scanner import ClamAVScanner
from aegis_engine.scanners.hash_scanner import HashScanner
from aegis_engine.scanners.heuristic import HeuristicScanner
from aegis_engine.scanners.ml_classifier import MLPEClassifierScanner
from aegis_engine.scanners.orchestrator import ScanOrchestrator
from aegis_engine.scanners.sigma_engine import SigmaEngine
from aegis_engine.scanners.static_pe import StaticPEScanner
from aegis_engine.scanners.yara_scanner import YaraScanner
from aegis_engine.scheduler import AegisScheduler
from aegis_engine.sentinel.etw_collector import WindowsEventCollector
from aegis_engine.sentinel.fs_monitor import FilesystemMonitor
from aegis_engine.sentinel.investigator import EventCorrelator, collect_file_forensics
from aegis_engine.sentinel.network_monitor import NetworkMonitor
from aegis_engine.sentinel.persistence import PersistenceInspector
from aegis_engine.sentinel.process_monitor import ProcessMonitor
from aegis_engine.sentinel.ransomware import RansomwareDefender
from aegis_engine.feeds import OpenSourceFeedSyncer
from aegis_engine.siem import SiemForwarder
from aegis_engine.threat_intel import ThreatIntelManager

logger = logging.getLogger(__name__)


class AegisSentinel:
    """Central autonomous security agent coordinating all AEGIS AV subsystems."""

    def __init__(self, paths: RuntimePaths, config: AegisConfig, db: AegisDatabase) -> None:
        self.paths = paths
        self.config = config
        self.db = db

        self.notifier = DesktopNotifier(enabled=config.protection.notifications_enabled)
        self.defender = WindowsDefenderBridge()
        self.quarantine = QuarantineManager(paths.quarantine_dir, db)
        self.threat_intel = ThreatIntelManager(paths, db)
        self.feed_syncer = OpenSourceFeedSyncer(paths, db)

        # Modular scanner layers
        self.hash_scanner = HashScanner(db)
        self.yara_scanner = YaraScanner(
            [paths.builtin_yara_dir, paths.ti_dir, self.feed_syncer.yara_cache_dir]
        )
        self.clamav_scanner = ClamAVScanner()
        self.static_pe_scanner = StaticPEScanner()
        self.heuristic_scanner = HeuristicScanner()
        self.ml_scanner = MLPEClassifierScanner(
            paths.ml_dir, enabled=config.protection.ml_scoring_enabled
        )

        self.scanner = ScanOrchestrator(
            db=db,
            config=config,
            plugins=[
                self.hash_scanner,
                self.yara_scanner,
                self.clamav_scanner,
                self.static_pe_scanner,
                self.heuristic_scanner,
                self.ml_scanner,
            ],
            on_threat_callback=self.handle_file_verdict,
        )

        self.ransomware = RansomwareDefender(
            protected_folders=config.protection.protected_folders,
            suspicious_extensions=self.threat_intel.suspicious_ransom_extensions or None,
        )
        self.process_monitor = ProcessMonitor(lolbas_catalog=self.feed_syncer.load_lolbas_catalog())
        self.persistence = PersistenceInspector(db)
        self.network_monitor = NetworkMonitor(db)
        self.sigma_engine = SigmaEngine([paths.builtin_sigma_dir, paths.ti_dir / "sigma_community"])
        self.etw_collector = WindowsEventCollector()
        self.siem = SiemForwarder(config.siem)
        self.correlator = EventCorrelator(db)

        ignore_prefixes = [str(paths.data_dir)]
        self.fs_monitor = FilesystemMonitor(
            directories=config.protection.monitored_directories,
            ignore_prefixes=ignore_prefixes,
            on_file_event=self._on_fs_event,
            on_removable_drive=self._on_removable_drive,
        )

        self.scheduler = AegisScheduler(
            db=db,
            config=config,
            trigger_scan_cb=self._scheduled_scan,
            trigger_ti_refresh_cb=self._scheduled_ti_refresh,
            trigger_startup_inspection_cb=self.run_startup_inspection,
        )

        self._running = False
        self._stop_event = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self.started_at: str | None = None

    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        self._stop_event.clear()
        self.started_at = utc_now_iso()
        self._running = True

        if self.config.protection.realtime_fs_monitoring:
            self.fs_monitor.start()
        self.scheduler.start()

        self._monitor_thread = threading.Thread(
            target=self._sentinel_loop, daemon=True, name="aegis-sentinel-loop"
        )
        self._monitor_thread.start()
        self.db.append_audit("sentinel", "agent_start", "running")

    def stop(self) -> None:
        self._stop_event.set()
        self._running = False
        self.fs_monitor.stop()
        self.scheduler.stop()
        if self._monitor_thread:
            self._monitor_thread.join(timeout=3)
        self.db.append_audit("sentinel", "agent_stop", "stopped")

    def update_config(self, new_config: AegisConfig) -> AegisConfig:
        self.config = new_config
        self.scanner.config = new_config
        self.scheduler.config = new_config
        self.notifier.enabled = new_config.protection.notifications_enabled
        self.ml_scanner.enabled = new_config.protection.ml_scoring_enabled
        self.siem.update_settings(new_config.siem)
        save_config(self.paths, new_config)
        self.db.append_audit("user", "update_config", "saved")
        return self.config

    # --- Event ingestion & autonomous policy ---

    def _on_fs_event(self, event_type: str, src_path: str, dest_path: str | None) -> None:
        target = dest_path or src_path

        # 1. Ransomware behavioral check
        if self.config.protection.ransomware_protection:
            rw_event = self.ransomware.observe_file_event(event_type, src_path, dest_path)
            if rw_event:
                self.ingest_security_event(rw_event)

        # 2. Real-time file scan on newly created / modified / moved files
        if event_type in ("created", "modified", "moved") and Path(target).is_file():
            try:
                self.scanner.scan_file(target)
            except Exception as exc:
                logger.debug("Realtime scan error for %s: %s", target, exc)

    def _on_removable_drive(self, mountpoint: str) -> None:
        if not self.config.scheduler.removable_drive_scan:
            return
        self.notifier.notify("removable", "AEGIS AV: Removable Drive Detected", f"Scanning {mountpoint}")
        try:
            self.scanner.start_scan(ScanMode.CUSTOM, [mountpoint])
        except RuntimeError:
            pass

    def handle_file_verdict(self, verdict: DetectionVerdict, scan_id: str | None = None) -> dict[str, Any]:
        """Apply deterministic autonomous policy to a file detection verdict."""
        actions_taken: list[str] = []
        forensics = collect_file_forensics(verdict.file_path) if verdict.file_path else {}

        event = SecurityEventRecord(
            event_id=str(uuid.uuid4()),
            module="scanner",
            event_type="threat_detected",
            severity=verdict.category,
            title=f"Threat Detected: {verdict.threat_name or verdict.category.value}",
            description=f"{verdict.file_path} classified as {verdict.category.value} (score {verdict.risk_score}) via {verdict.primary_source}",
            target_path=verdict.file_path,
            sha256=verdict.sha256,
            metadata={"forensics": forensics, "evidence": [e.model_dump() for e in verdict.evidence]},
        )
        incident = self.correlator.correlate(event)
        event.incident_id = incident.incident_id
        self.db.record_event(event)
        self.siem.forward_async(event)

        # Deterministic policy: ONLY auto-quarantine CONFIRMED MALICIOUS with non-ML confirmation
        if (
            verdict.category == RiskCategory.CONFIRMED_MALICIOUS
            and verdict.deterministic_confirmed
            and self.config.protection.autonomous_quarantine_confirmed
            and verdict.file_path
            and Path(verdict.file_path).is_file()
        ):
            try:
                qrec = self.quarantine.quarantine_file(
                    file_path=verdict.file_path,
                    threat_name=verdict.threat_name or "Confirmed.Malware",
                    detection_source=verdict.primary_source,
                    detection_reason="; ".join(e.description for e in verdict.evidence[:3]),
                    risk_score=verdict.risk_score,
                    actor="sentinel",
                )
                actions_taken.append(f"Quarantined file to vault ({qrec.quarantine_id})")
                incident.status = "remediated"
                incident.actions_taken.extend(actions_taken)
                self.db.upsert_incident(incident)
                self.notifier.notify(
                    "malware_remediated",
                    "AEGIS AV: Threat Quarantined",
                    f"{verdict.threat_name} was safely quarantined.",
                    severity="critical",
                )
            except Exception as exc:
                actions_taken.append(f"Quarantine failed: {exc}")
                self.notifier.notify(
                    "malware_detected",
                    "AEGIS AV: Confirmed Threat Requires Attention",
                    f"{verdict.threat_name} detected at {verdict.file_path}",
                    severity="critical",
                )
        elif verdict.category in (RiskCategory.HIGH_RISK, RiskCategory.SUSPICIOUS):
            self.notifier.notify(
                "suspicious_threat",
                f"AEGIS AV: {verdict.category.value} Item Detected",
                f"{verdict.threat_name or 'Suspicious file'} requires review.",
                severity="warning",
            )

        return {"incident_id": incident.incident_id, "actions_taken": actions_taken}

    def ingest_security_event(self, event: SecurityEventRecord) -> dict[str, Any]:
        """Correlate, persist, and apply deterministic response to behavioral/monitor events."""
        incident = self.correlator.correlate(event)
        event.incident_id = incident.incident_id
        self.db.record_event(event)
        self.siem.forward_async(event)

        actions_taken: list[str] = []
        if (
            event.severity == RiskCategory.CONFIRMED_MALICIOUS
            and event.pid
            and self.config.protection.autonomous_terminate_confirmed
        ):
            term = self.process_monitor.terminate_process_safely(event.pid)
            if term.get("terminated"):
                actions_taken.append(f"Terminated malicious process PID {event.pid} ({term.get('name')})")
                incident.status = "contained"
                incident.actions_taken.extend(actions_taken)
                self.db.upsert_incident(incident)

        if event.severity in (RiskCategory.CONFIRMED_MALICIOUS, RiskCategory.HIGH_RISK):
            self.notifier.notify(
                event.module,
                f"AEGIS AV: {event.title}",
                event.description,
                severity="critical" if event.severity == RiskCategory.CONFIRMED_MALICIOUS else "warning",
            )

        return {"incident_id": incident.incident_id, "actions_taken": actions_taken}

    # --- Periodic background inspection loop ---

    def _sentinel_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                if self.config.protection.process_monitoring:
                    for ev in self.process_monitor.scan_for_anomalies():
                        self.ingest_security_event(ev)

                if self.config.protection.network_monitoring:
                    for ev in self.network_monitor.scan_for_anomalies():
                        self.ingest_security_event(ev)

                if self.etw_collector.available and self.sigma_engine.available:
                    for raw_ev in self.etw_collector.poll_new_events():
                        for hit in self.sigma_engine.evaluate_event(raw_ev):
                            self.ingest_security_event(hit)
            except Exception as exc:
                logger.debug("Sentinel loop tick error: %s", exc)

            if self._stop_event.wait(10.0):
                break

    def run_startup_inspection(self) -> dict[str, Any]:
        result = self.persistence.inspect_all()
        for ev in self.persistence.generate_events(result):
            self.ingest_security_event(ev)
        self.db.append_audit(
            "sentinel",
            "startup_inspection",
            "completed",
            details={"total_items": result["total_items"], "new_items": len(result["new_items"])},
        )
        return result

    def _scheduled_scan(self, mode: ScanMode) -> None:
        self.scanner.start_scan(mode)

    def sync_open_source_feeds(self) -> dict[str, Any]:
        """Sync community YARA, LOLBAS, Feodo Tracker, and IPsum feeds and reload engines."""
        res = self.feed_syncer.sync_all()
        reloaded = self.yara_scanner.reload_rules()
        lolbas = self.feed_syncer.load_lolbas_catalog()
        self.process_monitor.set_lolbas_catalog(lolbas)
        res["yara_rule_files_active"] = reloaded
        res["lolbas_entries_active"] = len(lolbas)
        return res

    def _scheduled_ti_refresh(self) -> None:
        self.yara_scanner.reload_rules()
        self.db.append_audit("sentinel", "ti_refresh", "completed")

    # --- Honest Overall Protection Status ---

    def get_overview_status(self) -> dict[str, Any]:
        import psutil

        defender_status = self.defender.get_status()
        compat = check_compatibility()
        scans = self.db.list_scans(limit=10)
        active_scan = self.scanner.get_active_job()
        quarantined = self.db.list_quarantine(include_closed=False)
        detections = self.db.list_detections(limit=100)
        incidents = self.db.list_incidents(limit=20)
        open_critical = [
            i for i in incidents if i.status == "open" and i.category in (RiskCategory.CONFIRMED_MALICIOUS, RiskCategory.HIGH_RISK)
        ]

        # Honest status calculation (never a fake 100% score)
        warnings: list[str] = []
        if not defender_status.available:
            warnings.append("Windows Defender service is not running; kernel on-access protection is unavailable.")
        if not self.fs_monitor.running:
            warnings.append("Real-time filesystem monitor is paused.")
        if not self.clamav_scanner.available:
            warnings.append("Optional ClamAV engine is not installed.")

        if open_critical:
            protection_state = "AT_RISK"
            status_headline = f"{len(open_critical)} active high-risk/malicious incident(s) require attention"
        elif not defender_status.available or not self._running:
            protection_state = "DEGRADED"
            status_headline = "AEGIS Sentinel active, but Windows Defender on-access layer is inactive"
        else:
            protection_state = "PROTECTED"
            status_headline = "All core protection layers are operational"

        schedules = self.scheduler.get_schedule_overview()
        next_scan = None
        for s in schedules:
            if s["task_name"] in ("quick_scan_daily", "deep_scan_weekly") and s.get("next_run_at"):
                if next_scan is None or s["next_run_at"] < next_scan:
                    next_scan = s["next_run_at"]

        proc = psutil.Process()
        return {
            "protection_state": protection_state,
            "status_headline": status_headline,
            "warnings": warnings,
            "sentinel_running": self._running,
            "sentinel_started_at": self.started_at,
            "defender": defender_status.model_dump(),
            "compatibility": compat.model_dump(),
            "active_scan": active_scan.model_dump() if active_scan else None,
            "last_scan": scans[0].model_dump() if scans else None,
            "next_scheduled_scan": next_scan,
            "total_detections": len(detections),
            "quarantined_count": len(quarantined),
            "open_incidents_count": len([i for i in incidents if i.status == "open"]),
            "modules": {
                "hash_scanner": self.hash_scanner.available,
                "yara_scanner": self.yara_scanner.available,
                "clamav_scanner": self.clamav_scanner.available,
                "static_pe_scanner": self.static_pe_scanner.available,
                "heuristic_scanner": self.heuristic_scanner.available,
                "ml_classifier": self.ml_scanner.available,
                "fs_monitor": self.fs_monitor.running,
                "ransomware_defence": self.config.protection.ransomware_protection,
                "process_monitor": self.config.protection.process_monitoring,
                "persistence_monitor": self.config.protection.persistence_monitoring,
                "network_monitor": self.config.protection.network_monitoring,
                "sigma_engine": self.sigma_engine.available,
                "etw_event_log": self.etw_collector.available,
                "siem_forwarder": self.config.siem.enabled,
                "windows_defender": defender_status.available,
            },
            "system_health": {
                "cpu_percent": psutil.cpu_percent(interval=None),
                "memory_percent": psutil.virtual_memory().percent,
                "aegis_memory_mb": round(proc.memory_info().rss / (1024 * 1024), 1),
            },
        }
