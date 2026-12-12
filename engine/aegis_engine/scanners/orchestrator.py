"""Multi-layer scan orchestrator supporting Quick, Full, Custom, and Removable scans.

Features:
- Modular scanner pipeline (Hash, YARA, ClamAV, Static PE, Heuristic, ML)
- Deterministic 5-tier risk classification
- Pause / Resume / Cancel controls
- Non-overlapping scan enforcement
- CPU throttling & exclusion support
- Scan history persisted in SQLite
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Callable

from aegis_engine.config import AegisConfig
from aegis_engine.crypto_utils import sha256_file
from aegis_engine.database import AegisDatabase
from aegis_engine.models import (
    DetectionVerdict,
    EvidenceItem,
    RiskCategory,
    ScanJobRecord,
    ScanMode,
    ScanStatus,
    utc_now_iso,
)
from aegis_engine.scanners.base import ScanContext, ScannerPlugin
from aegis_engine.scanners.heuristic import SCRIPT_EXTENSIONS

logger = logging.getLogger(__name__)

MAX_SCAN_FILE_BYTES = 100 * 1024 * 1024  # 100 MB per file cap for local scanning


def classify_verdict(
    file_path: str,
    sha256: str | None,
    evidence: list[EvidenceItem],
    threat_name: str | None,
    deterministic_confirmed: bool,
    metadata: dict,
) -> DetectionVerdict:
    """Deterministic 5-tier risk classification policy.

    Invariant: ML-only evidence can NEVER produce CONFIRMED MALICIOUS or trigger autonomous deletion.
    """
    if not evidence:
        return DetectionVerdict(
            file_path=file_path,
            sha256=sha256,
            category=RiskCategory.CLEAN,
            risk_score=0,
            confidence=1.0,
            primary_source="multi_layer",
            evidence=[],
            recommended_action="none",
            deterministic_confirmed=False,
            metadata=metadata,
        )

    non_ml_evidence = [e for e in evidence if e.source != "ml_classifier"]
    total_score = min(sum(e.severity_points for e in evidence), 100)
    top_ev = max(evidence, key=lambda e: (e.severity_points, e.confidence))
    avg_conf = round(sum(e.confidence for e in evidence) / len(evidence), 3)

    if deterministic_confirmed and non_ml_evidence:
        category = RiskCategory.CONFIRMED_MALICIOUS
        score = max(total_score, 90)
        action = "quarantine_and_remediate"
    elif total_score >= 70 and non_ml_evidence:
        category = RiskCategory.HIGH_RISK
        score = total_score
        action = "isolate_and_investigate"
    elif total_score >= 35:
        category = RiskCategory.SUSPICIOUS
        score = total_score
        action = "investigate_and_prompt_user"
    else:
        category = RiskCategory.INFORMATIONAL
        score = total_score
        action = "log_only"

    return DetectionVerdict(
        file_path=file_path,
        sha256=sha256,
        threat_name=threat_name or (top_ev.rule_id if category != RiskCategory.CLEAN else None),
        category=category,
        risk_score=score,
        confidence=avg_conf,
        primary_source=top_ev.source,
        evidence=evidence,
        recommended_action=action,
        deterministic_confirmed=deterministic_confirmed and bool(non_ml_evidence),
        metadata=metadata,
    )


class ScanOrchestrator:
    """Coordinates file-level multi-layer scanning and asynchronous scan jobs."""

    def __init__(
        self,
        db: AegisDatabase,
        config: AegisConfig,
        plugins: list[ScannerPlugin],
        on_threat_callback: Callable[[DetectionVerdict, str | None], None] | None = None,
    ) -> None:
        self.db = db
        self.config = config
        self.plugins = plugins
        self.on_threat_callback = on_threat_callback

        self._job_lock = threading.Lock()
        self._active_job: ScanJobRecord | None = None
        self._pause_event = threading.Event()
        self._pause_event.set()  # set = not paused
        self._cancel_event = threading.Event()
        self._worker_thread: threading.Thread | None = None

    def get_active_job(self) -> ScanJobRecord | None:
        with self._job_lock:
            return self._active_job.model_copy() if self._active_job else None

    def _is_excluded(self, path: Path) -> bool:
        resolved = str(path.resolve()).lower()
        for ex in self.config.protection.exclusions:
            ex_norm = str(Path(ex).resolve()).lower()
            if resolved == ex_norm or resolved.startswith(ex_norm + os.sep):
                return True
        return False

    def scan_file(self, file_path: str | Path, scan_id: str | None = None) -> DetectionVerdict:
        """Scan a single file through all available modular scanner layers."""
        p = Path(file_path)
        if not p.is_file():
            return DetectionVerdict(
                file_path=str(p),
                category=RiskCategory.CLEAN,
                metadata={"skipped": "not_a_regular_file"},
            )

        if self._is_excluded(p):
            return DetectionVerdict(
                file_path=str(p),
                category=RiskCategory.CLEAN,
                metadata={"skipped": "user_excluded"},
            )

        try:
            st = p.stat()
            size = st.st_size
        except OSError as exc:
            return DetectionVerdict(
                file_path=str(p),
                category=RiskCategory.CLEAN,
                metadata={"skipped": f"stat_error: {exc}"},
            )

        if size == 0 or size > MAX_SCAN_FILE_BYTES:
            return DetectionVerdict(
                file_path=str(p),
                category=RiskCategory.CLEAN,
                metadata={"skipped": "size_out_of_bounds", "file_size": size},
            )

        try:
            with open(p, "rb") as f:
                head = f.read(4096)
            digest = sha256_file(p)
        except OSError as exc:
            return DetectionVerdict(
                file_path=str(p),
                category=RiskCategory.CLEAN,
                metadata={"skipped": f"read_error: {exc}"},
            )

        ext = p.suffix.lower()
        ctx = ScanContext(
            file_path=p,
            file_size=size,
            sha256=digest,
            extension=ext,
            head_bytes=head,
            is_pe=head[:2] == b"MZ",
            is_script=ext in SCRIPT_EXTENSIONS,
        )

        all_evidence: list[EvidenceItem] = []
        threat_name: str | None = None
        deterministic_confirmed = False
        combined_meta: dict = {"file_size": size, "extension": ext, "is_pe": ctx.is_pe}

        for plugin in self.plugins:
            if not plugin.available:
                continue
            try:
                res = plugin.scan(ctx)
                if res.evidence:
                    all_evidence.extend(res.evidence)
                if res.threat_name and not threat_name:
                    threat_name = res.threat_name
                if res.deterministic_confirmed:
                    deterministic_confirmed = True
                if res.metadata:
                    combined_meta[plugin.name] = res.metadata
            except Exception as exc:
                logger.debug("Plugin %s failed on %s: %s", plugin.name, p, exc)

        verdict = classify_verdict(
            file_path=str(p),
            sha256=digest,
            evidence=all_evidence,
            threat_name=threat_name,
            deterministic_confirmed=deterministic_confirmed,
            metadata=combined_meta,
        )

        if verdict.category in (
            RiskCategory.SUSPICIOUS,
            RiskCategory.HIGH_RISK,
            RiskCategory.CONFIRMED_MALICIOUS,
        ):
            self.db.record_detection(verdict.model_dump(), scan_id=scan_id)
            if self.on_threat_callback:
                try:
                    self.on_threat_callback(verdict, scan_id)
                except Exception as exc:
                    logger.error("Threat callback error: %s", exc)

        return verdict

    def resolve_targets_for_mode(self, mode: ScanMode, custom_paths: list[str] | None = None) -> list[str]:
        if mode == ScanMode.CUSTOM:
            if not custom_paths:
                raise ValueError("Custom scan requires at least one target path.")
            return [str(Path(p).resolve()) for p in custom_paths if Path(p).exists()]

        if mode == ScanMode.QUICK:
            home = Path.home()
            candidates = [
                home / "Downloads",
                home / "Desktop",
                Path(os.environ.get("TEMP", str(home / "AppData" / "Local" / "Temp"))),
                Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "Startup",
            ]
            return [str(p) for p in candidates if p.exists()]

        if mode == ScanMode.REMOVABLE:
            import psutil

            drives = []
            for part in psutil.disk_partitions(all=False):
                if "removable" in part.opts.lower():
                    drives.append(part.mountpoint)
            return drives

        if mode == ScanMode.FULL:
            home = Path.home()
            candidates = [home, Path(r"C:\ProgramData")]
            return [str(p) for p in candidates if p.exists()]

        return []

    def start_scan(self, mode: ScanMode, targets: list[str] | None = None) -> ScanJobRecord:
        """Start an asynchronous scan job, preventing overlapping scans."""
        with self._job_lock:
            if self._active_job and self._active_job.status in (ScanStatus.RUNNING, ScanStatus.PAUSED):
                raise RuntimeError(f"A scan ({self._active_job.scan_id}) is already in progress.")

            resolved_targets = self.resolve_targets_for_mode(mode, targets)
            job = ScanJobRecord(
                scan_id=str(uuid.uuid4()),
                mode=mode,
                status=ScanStatus.RUNNING,
                targets=resolved_targets,
                started_at=utc_now_iso(),
            )
            self._active_job = job
            self._cancel_event.clear()
            self._pause_event.set()
            self.db.upsert_scan(job)
            self.db.append_audit("scanner", f"start_scan:{mode.value}", "started", target=",".join(resolved_targets))

        self._worker_thread = threading.Thread(
            target=self._run_scan_worker,
            args=(job.scan_id,),
            daemon=True,
            name=f"aegis-scan-{job.scan_id[:8]}",
        )
        self._worker_thread.start()
        return job

    def pause_scan(self) -> ScanJobRecord | None:
        with self._job_lock:
            if self._active_job and self._active_job.status == ScanStatus.RUNNING:
                self._pause_event.clear()
                self._active_job.status = ScanStatus.PAUSED
                self.db.upsert_scan(self._active_job)
                return self._active_job.model_copy()
        return None

    def resume_scan(self) -> ScanJobRecord | None:
        with self._job_lock:
            if self._active_job and self._active_job.status == ScanStatus.PAUSED:
                self._active_job.status = ScanStatus.RUNNING
                self._pause_event.set()
                self.db.upsert_scan(self._active_job)
                return self._active_job.model_copy()
        return None

    def cancel_scan(self) -> ScanJobRecord | None:
        with self._job_lock:
            if self._active_job and self._active_job.status in (ScanStatus.RUNNING, ScanStatus.PAUSED):
                self._cancel_event.set()
                self._pause_event.set()
                return self._active_job.model_copy()
        return None

    def _enumerate_files(
        self,
        targets: list[str],
        mode: ScanMode = ScanMode.CUSTOM,
        max_files: int = 250_000,
    ) -> list[Path]:
        files: list[Path] = []
        skip_dirs = {"$recycle.bin", "system volume information"}
        if mode == ScanMode.QUICK:
            # Skip massive developer dependency caches during Quick Scans so they finish in seconds
            skip_dirs |= {"node_modules", ".venv", "venv", ".git", "__pycache__", "target", ".pytest_cache"}

        for t in targets:
            p = Path(t)
            if p.is_file():
                files.append(p)
            elif p.is_dir():
                for root, dirs, filenames in os.walk(p, onerror=lambda _: None):
                    if self._cancel_event.is_set():
                        return files
                    dirs[:] = [d for d in dirs if d.lower() not in skip_dirs]
                    for fn in filenames:
                        files.append(Path(root) / fn)
                        if len(files) % 500 == 0 and self._active_job:
                            with self._job_lock:
                                self._active_job.files_total_estimate = len(files)
                        if len(files) >= max_files:
                            return files
        return files

    def _run_scan_worker(self, scan_id: str) -> None:
        start_ts = time.monotonic()
        try:
            job = self._active_job
            assert job is not None
            files = self._enumerate_files(job.targets, mode=job.mode)
            with self._job_lock:
                job.files_total_estimate = len(files)
                self.db.upsert_scan(job)

            throttle_sleep = max(0.0, (100 - self.config.protection.cpu_throttle_percent) * 0.0005)

            for idx, fp in enumerate(files, start=1):
                if self._cancel_event.is_set():
                    with self._job_lock:
                        job.status = ScanStatus.CANCELLED
                        job.finished_at = utc_now_iso()
                        job.current_path = None
                        self.db.upsert_scan(job)
                        self.db.append_audit("scanner", "cancel_scan", "cancelled", target=scan_id)
                    return

                self._pause_event.wait()

                with self._job_lock:
                    job.current_path = str(fp)

                verdict = self.scan_file(fp, scan_id=scan_id)

                elapsed = max(time.monotonic() - start_ts, 0.01)
                rate = idx / elapsed
                remaining = max(len(files) - idx, 0)
                eta = int(remaining / rate) if rate > 0 else None

                with self._job_lock:
                    job.files_scanned = idx
                    job.eta_seconds = eta
                    if verdict.category in (
                        RiskCategory.SUSPICIOUS,
                        RiskCategory.HIGH_RISK,
                        RiskCategory.CONFIRMED_MALICIOUS,
                    ):
                        job.threats_found += 1
                    if idx % 20 == 0 or idx == len(files):
                        self.db.upsert_scan(job)

                if throttle_sleep > 0:
                    time.sleep(throttle_sleep)

            with self._job_lock:
                job.status = ScanStatus.COMPLETED
                job.finished_at = utc_now_iso()
                job.current_path = None
                job.eta_seconds = 0
                self.db.upsert_scan(job)
                self.db.append_audit(
                    "scanner",
                    f"complete_scan:{job.mode.value}",
                    "completed",
                    target=scan_id,
                    details={"files_scanned": job.files_scanned, "threats_found": job.threats_found},
                )
        except Exception as exc:
            logger.exception("Scan %s failed", scan_id)
            with self._job_lock:
                if self._active_job:
                    self._active_job.status = ScanStatus.FAILED
                    self._active_job.error = str(exc)
                    self._active_job.finished_at = utc_now_iso()
                    self.db.upsert_scan(self._active_job)
