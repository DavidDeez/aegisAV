"""Authenticated Local FastAPI IPC Server for AEGIS AV.

Security controls:
- Binds strictly to 127.0.0.1 (never exposed to the LAN/internet).
- Requires Bearer token authentication matching the ACL-restricted ipc.token file.
- Strict Pydantic input validation and safe path checks.
"""

from __future__ import annotations

import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from aegis_engine import __version__
from aegis_engine.config import (
    AegisConfig,
    RuntimePaths,
    load_or_create_config,
    load_or_create_ipc_token,
)
from aegis_engine.crypto_utils import validate_scan_path
from aegis_engine.database import AegisDatabase
from aegis_engine.models import ScanMode, utc_now_iso
from aegis_engine.reports import SecurityReportGenerator
from aegis_engine.sentinel.agent import AegisSentinel


class StartScanRequest(BaseModel):
    mode: ScanMode
    targets: list[str] | None = None


class ScanFileRequest(BaseModel):
    file_path: str


class QuarantineActionRequest(BaseModel):
    confirm: bool = False
    restore_to: str | None = None


class QuarantineManualRequest(BaseModel):
    file_path: str
    threat_name: str = "User.Quarantined"
    reason: str = "Manual quarantine from AEGIS UI"


class BlockIpRequest(BaseModel):
    ip: str
    reason: str = "Manual block from Network Monitor"


class ImportTIPackageRequest(BaseModel):
    package_path: str
    expected_sha256: str = Field(min_length=64, max_length=64)


class DefenderScanRequest(BaseModel):
    scan_type: str = "QuickScan"


class TerminateProcessRequest(BaseModel):
    confirm: bool = False


def create_app(
    data_dir: Path | None = None,
    start_sentinel: bool = True,
) -> FastAPI:
    paths = RuntimePaths(data_dir=data_dir)
    config = load_or_create_config(paths)
    ipc_token = load_or_create_ipc_token(paths)
    db = AegisDatabase(paths.db_path)
    sentinel = AegisSentinel(paths=paths, config=config, db=db)
    reporter = SecurityReportGenerator(sentinel)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if start_sentinel:
            sentinel.start()
        try:
            yield
        finally:
            sentinel.stop()
            db.close()

    app = FastAPI(
        title="AEGIS AV Local Engine IPC",
        version=__version__,
        lifespan=lifespan,
    )

    # Allow local Tauri webview, local Vite dev server, and hosted Cloudflare Workers console
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:1420",
            "http://127.0.0.1:1420",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
            "https://aegisav.davidolukayode2.workers.dev",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Attach handles for tests/introspection
    app.state.paths = paths
    app.state.db = db
    app.state.sentinel = sentinel
    app.state.ipc_token = ipc_token

    def verify_auth(authorization: str | None = Header(default=None)) -> None:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid Bearer token",
            )
        provided = authorization.removeprefix("Bearer ").strip()
        if not secrets.compare_digest(provided, ipc_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid IPC authentication token",
            )

    # Unauthenticated lightweight health probe (no sensitive data)
    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "product": "AEGIS AV", "version": __version__, "sentinel_running": sentinel.running}

    # --- Overview & Protection ---

    @app.get("/api/overview", dependencies=[Depends(verify_auth)])
    def get_overview() -> dict[str, Any]:
        return sentinel.get_overview_status()

    @app.get("/api/defender/status", dependencies=[Depends(verify_auth)])
    def get_defender_status() -> dict[str, Any]:
        return {
            "status": sentinel.defender.get_status().model_dump(),
            "recent_threats": sentinel.defender.get_detected_threats(limit=25),
        }

    @app.post("/api/defender/scan", dependencies=[Depends(verify_auth)])
    def trigger_defender_scan(req: DefenderScanRequest) -> dict[str, Any]:
        try:
            res = sentinel.defender.trigger_scan(req.scan_type)
            db.append_audit("user", f"defender_scan:{req.scan_type}", "triggered" if res.get("triggered") else "failed", details=res)
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # --- Scan Center ---

    @app.get("/api/scans", dependencies=[Depends(verify_auth)])
    def list_scans() -> dict[str, Any]:
        active = sentinel.scanner.get_active_job()
        return {
            "active_scan": active.model_dump() if active else None,
            "history": [s.model_dump() for s in db.list_scans(limit=50)],
            "schedules": sentinel.scheduler.get_schedule_overview(),
        }

    @app.post("/api/scans/start", dependencies=[Depends(verify_auth)])
    def start_scan(req: StartScanRequest) -> dict[str, Any]:
        validated_targets: list[str] | None = None
        if req.targets:
            validated_targets = []
            for t in req.targets:
                try:
                    validated_targets.append(str(validate_scan_path(t)))
                except (ValueError, FileNotFoundError) as exc:
                    raise HTTPException(status_code=400, detail=str(exc))
        try:
            job = sentinel.scanner.start_scan(req.mode, validated_targets)
            return job.model_dump()
        except (RuntimeError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    @app.post("/api/scans/pause", dependencies=[Depends(verify_auth)])
    def pause_scan() -> dict[str, Any]:
        job = sentinel.scanner.pause_scan()
        if not job:
            raise HTTPException(status_code=404, detail="No running scan to pause")
        return job.model_dump()

    @app.post("/api/scans/resume", dependencies=[Depends(verify_auth)])
    def resume_scan() -> dict[str, Any]:
        job = sentinel.scanner.resume_scan()
        if not job:
            raise HTTPException(status_code=404, detail="No paused scan to resume")
        return job.model_dump()

    @app.post("/api/scans/cancel", dependencies=[Depends(verify_auth)])
    def cancel_scan() -> dict[str, Any]:
        job = sentinel.scanner.cancel_scan()
        if not job:
            raise HTTPException(status_code=404, detail="No active scan to cancel")
        return job.model_dump()

    @app.post("/api/scans/file", dependencies=[Depends(verify_auth)])
    def scan_single_file(req: ScanFileRequest) -> dict[str, Any]:
        try:
            p = validate_scan_path(req.file_path)
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        verdict = sentinel.scanner.scan_file(p)
        return verdict.model_dump()

    # --- Threats, Events & Incidents ---

    @app.get("/api/threats", dependencies=[Depends(verify_auth)])
    def list_threats() -> dict[str, Any]:
        return {
            "detections": db.list_detections(limit=100),
            "incidents": [i.model_dump() for i in db.list_incidents(limit=50)],
            "events": [e.model_dump() for e in db.list_events(limit=100)],
        }

    # --- Threat Intelligence ---

    @app.get("/api/threat-intel", dependencies=[Depends(verify_auth)])
    def get_threat_intel() -> dict[str, Any]:
        return {
            "summary": sentinel.threat_intel.get_summary(
                yara_files=sentinel.yara_scanner.loaded_rule_files,
                clamav_available=sentinel.clamav_scanner.available,
            ),
            "lolbas_count": len(sentinel.process_monitor.lolbas_catalog),
            "sigma_rules_count": len(sentinel.sigma_engine.rules),
            "community_sources": [
                {"name": "Neo23x0/signature-base", "type": "YARA Rules", "url": "https://github.com/Neo23x0/signature-base"},
                {"name": "LOLBAS-Project/LOLBAS", "type": "Windows LOLBins Catalog", "url": "https://github.com/LOLBAS-Project/LOLBAS"},
                {"name": "abuse.ch Feodo Tracker", "type": "Botnet C2 IP Blocklist", "url": "https://feodotracker.abuse.ch/"},
                {"name": "stamparm/ipsum", "type": "High-Confidence Malicious IPs (L5+)", "url": "https://github.com/stamparm/ipsum"},
                {"name": "SigmaHQ/sigma", "type": "Windows Event/ETW Detection Rules", "url": "https://github.com/SigmaHQ/sigma"},
            ],
            "ml_model": {
                "available": sentinel.ml_scanner.available,
                "backend": sentinel.ml_scanner.runtime_backend,
                "metrics": sentinel.ml_scanner.metrics,
            },
            "iocs": db.list_iocs(limit=200),
        }

    @app.post("/api/threat-intel/sync", dependencies=[Depends(verify_auth)])
    def sync_threat_intel_feeds() -> dict[str, Any]:
        return sentinel.sync_open_source_feeds()

    @app.post("/api/threat-intel/import", dependencies=[Depends(verify_auth)])
    def import_ti(req: ImportTIPackageRequest) -> dict[str, Any]:
        try:
            return sentinel.threat_intel.import_verified_package(req.package_path, req.expected_sha256)
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/threat-intel/reload-yara", dependencies=[Depends(verify_auth)])
    def reload_yara() -> dict[str, Any]:
        count = sentinel.yara_scanner.reload_rules()
        return {"reloaded_files": count, "error": sentinel.yara_scanner.compile_error}

    # --- Process Monitor ---

    @app.get("/api/processes", dependencies=[Depends(verify_auth)])
    def list_processes() -> dict[str, Any]:
        return {"processes": sentinel.process_monitor.list_processes(limit=150)}

    @app.post("/api/processes/{pid}/terminate", dependencies=[Depends(verify_auth)])
    def terminate_process(pid: int, req: TerminateProcessRequest) -> dict[str, Any]:
        if not req.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation (confirm=true) required.")
        res = sentinel.process_monitor.terminate_process_safely(pid)
        db.append_audit("user", "terminate_process", "success" if res.get("terminated") else "failed", target=str(pid), details=res)
        return res

    # --- Persistence Monitor ---

    @app.get("/api/persistence", dependencies=[Depends(verify_auth)])
    def inspect_persistence() -> dict[str, Any]:
        return sentinel.persistence.inspect_all()

    # --- Network Monitor ---

    @app.get("/api/network", dependencies=[Depends(verify_auth)])
    def list_network() -> dict[str, Any]:
        return {"connections": sentinel.network_monitor.list_connections(limit=150)}

    @app.post("/api/network/block", dependencies=[Depends(verify_auth)])
    def block_ip(req: BlockIpRequest) -> dict[str, Any]:
        try:
            return sentinel.network_monitor.block_remote_ip(req.ip, req.reason)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid IP address: {exc}")

    @app.post("/api/network/unblock", dependencies=[Depends(verify_auth)])
    def unblock_ip(req: BlockIpRequest) -> dict[str, Any]:
        try:
            return sentinel.network_monitor.unblock_remote_ip(req.ip)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid IP address: {exc}")

    # --- Ransomware Defence ---

    @app.get("/api/ransomware", dependencies=[Depends(verify_auth)])
    def get_ransomware_status() -> dict[str, Any]:
        return sentinel.ransomware.get_status()

    # --- Quarantine ---

    @app.get("/api/quarantine", dependencies=[Depends(verify_auth)])
    def list_quarantine() -> dict[str, Any]:
        return {"items": [q.model_dump() for q in db.list_quarantine(include_closed=True)]}

    @app.post("/api/quarantine/file", dependencies=[Depends(verify_auth)])
    def manual_quarantine(req: QuarantineManualRequest) -> dict[str, Any]:
        try:
            p = validate_scan_path(req.file_path)
            rec = sentinel.quarantine.quarantine_file(
                p, req.threat_name, "manual", req.reason, risk_score=80, actor="user"
            )
            return rec.model_dump()
        except (ValueError, FileNotFoundError, PermissionError, IOError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/quarantine/{quarantine_id}/restore", dependencies=[Depends(verify_auth)])
    def restore_quarantine(quarantine_id: str, req: QuarantineActionRequest) -> dict[str, Any]:
        try:
            dest = sentinel.quarantine.restore_file(
                quarantine_id, confirm=req.confirm, restore_to=req.restore_to, actor="user"
            )
            return {"restored": True, "path": str(dest)}
        except (ValueError, KeyError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/quarantine/{quarantine_id}/delete", dependencies=[Depends(verify_auth)])
    def delete_quarantine(quarantine_id: str, req: QuarantineActionRequest) -> dict[str, Any]:
        try:
            sentinel.quarantine.delete_permanently(quarantine_id, confirm=req.confirm, actor="user")
            return {"deleted": True, "quarantine_id": quarantine_id}
        except (ValueError, KeyError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # --- Security Reports & Audit Log ---

    @app.get("/api/reports", dependencies=[Depends(verify_auth)])
    def get_security_report() -> dict[str, Any]:
        return reporter.build_report_data()

    @app.post("/api/reports/export", dependencies=[Depends(verify_auth)])
    def export_report() -> dict[str, Any]:
        ts = utc_now_iso().replace(":", "-").split(".")[0]
        md_path = paths.reports_dir / f"aegis_report_{ts}.md"
        json_path = paths.reports_dir / f"aegis_report_{ts}.json"
        _, saved_md = reporter.export_markdown(md_path)
        saved_json = reporter.export_json(json_path)
        db.append_audit("user", "export_report", "success", target=str(saved_md))
        return {"markdown_path": str(saved_md), "json_path": str(saved_json)}

    # --- Settings ---

    @app.get("/api/settings", dependencies=[Depends(verify_auth)])
    def get_settings() -> dict[str, Any]:
        return sentinel.config.model_dump()

    @app.put("/api/settings", dependencies=[Depends(verify_auth)])
    def put_settings(new_cfg: AegisConfig) -> dict[str, Any]:
        updated = sentinel.update_config(new_cfg)
        return updated.model_dump()

    @app.post("/api/siem/test", dependencies=[Depends(verify_auth)])
    def test_siem_forwarding() -> dict[str, Any]:
        import uuid
        from aegis_engine.models import RiskCategory, SecurityEventRecord

        ev = SecurityEventRecord(
            event_id=str(uuid.uuid4()),
            module="siem",
            event_type="siem_connectivity_test",
            severity=RiskCategory.INFORMATIONAL,
            title="AEGIS AV SIEM Connectivity Test",
            description="Verification event sent from AEGIS AV Enterprise EDR console.",
        )
        return sentinel.siem.forward_sync(ev)

    return app
