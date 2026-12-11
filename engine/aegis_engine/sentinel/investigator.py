"""Threat investigation artifact collector and multi-event correlation engine."""

from __future__ import annotations

import os
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psutil

from aegis_engine.crypto_utils import file_entropy, sha256_file
from aegis_engine.database import AegisDatabase
from aegis_engine.models import IncidentRecord, RiskCategory, SecurityEventRecord, utc_now_iso


def collect_file_forensics(file_path: str | Path) -> dict[str, Any]:
    """Collect comprehensive forensic metadata for a suspicious file."""
    p = Path(file_path)
    info: dict[str, Any] = {"path": str(p), "exists": p.exists()}
    if not p.is_file():
        return info

    try:
        st = p.stat()
        info.update(
            {
                "filename": p.name,
                "extension": p.suffix.lower(),
                "size_bytes": st.st_size,
                "created_at": datetime.fromtimestamp(st.st_ctime, timezone.utc).isoformat(),
                "modified_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                "sha256": sha256_file(p),
                "entropy": file_entropy(p),
            }
        )
    except OSError as exc:
        info["stat_error"] = str(exc)

    # Check Zone.Identifier ADS (Mark-of-the-Web) on Windows NTFS
    if os.name == "nt":
        ads = f"{p}:Zone.Identifier"
        try:
            if os.path.exists(ads):
                with open(ads, "r", encoding="utf-8", errors="ignore") as f:
                    info["zone_identifier"] = f.read(1024).strip()
        except OSError:
            pass

        # Check Authenticode signature via PowerShell Get-AuthenticodeSignature
        try:
            safe_p = str(p).replace("'", "''")
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"(Get-AuthenticodeSignature -FilePath '{safe_p}').Status.ToString()",
                ],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                info["authenticode_status"] = proc.stdout.strip()
        except Exception:
            pass

    return info


def collect_process_ancestry(pid: int) -> list[dict[str, Any]]:
    """Walk parent process chain up to 8 levels for investigation context."""
    chain: list[dict[str, Any]] = []
    curr_pid: int | None = pid
    seen: set[int] = set()
    for _ in range(8):
        if not curr_pid or curr_pid in seen:
            break
        seen.add(curr_pid)
        try:
            p = psutil.Process(curr_pid)
            chain.append(
                {
                    "pid": p.pid,
                    "ppid": p.ppid(),
                    "name": p.name(),
                    "exe": p.exe() if p.pid > 4 else None,
                    "cmdline": " ".join(p.cmdline())[:300],
                }
            )
            curr_pid = p.ppid()
        except Exception:
            break
    return chain


class EventCorrelator:
    """Correlates related security events within a sliding window into prioritized Incidents.

    Example chain:
      Suspicious file in Downloads -> PowerShell launch -> Registry persistence -> Outbound connection
      => Automatically linked into one escalated Incident.
    """

    def __init__(self, db: AegisDatabase, window_minutes: int = 15) -> None:
        self.db = db
        self.window = timedelta(minutes=window_minutes)
        self._recent_incidents: list[IncidentRecord] = []

    def correlate(self, event: SecurityEventRecord) -> IncidentRecord:
        now = datetime.now(timezone.utc)
        self._prune(now)

        matched = self._find_matching_incident(event)
        if matched:
            if event.event_id not in matched.event_ids:
                matched.event_ids.append(event.event_id)
            matched.updated_at = utc_now_iso()

            # Escalate priority when multiple distinct attack stages correlate
            stages = set(matched.indicators.get("modules", []))
            stages.add(event.module)
            matched.indicators["modules"] = sorted(stages)

            if event.target_path:
                matched.indicators.setdefault("paths", [])
                if event.target_path not in matched.indicators["paths"]:
                    matched.indicators["paths"].append(event.target_path)
            if event.sha256:
                matched.indicators.setdefault("hashes", [])
                if event.sha256 not in matched.indicators["hashes"]:
                    matched.indicators["hashes"].append(event.sha256)
            if event.pid:
                matched.indicators.setdefault("pids", [])
                if event.pid not in matched.indicators["pids"]:
                    matched.indicators["pids"].append(event.pid)

            # Multi-stage correlation raises risk score & severity
            boost = 15 * max(len(stages) - 1, 0)
            base_score = max(matched.risk_score, self._severity_to_score(event.severity))
            matched.risk_score = min(base_score + boost, 100)
            if len(stages) >= 3 and matched.category != RiskCategory.CONFIRMED_MALICIOUS:
                matched.category = RiskCategory.HIGH_RISK
                matched.recommended_action = "contain_and_investigate_multi_stage"
            elif event.severity == RiskCategory.CONFIRMED_MALICIOUS:
                matched.category = RiskCategory.CONFIRMED_MALICIOUS
                matched.recommended_action = "quarantine_and_remediate"

            matched.summary = (
                f"Correlated {len(matched.event_ids)} event(s) across modules {sorted(stages)}: "
                f"latest '{event.title}'"
            )
            self.db.upsert_incident(matched)
            return matched

        # Create new incident
        inc = IncidentRecord(
            incident_id=str(uuid.uuid4()),
            title=event.title,
            category=event.severity,
            risk_score=self._severity_to_score(event.severity),
            confidence=0.95 if event.severity == RiskCategory.CONFIRMED_MALICIOUS else 0.75,
            status="open",
            summary=event.description,
            recommended_action=self._recommended_action(event.severity),
            event_ids=[event.event_id],
            indicators={
                "modules": [event.module],
                "paths": [event.target_path] if event.target_path else [],
                "hashes": [event.sha256] if event.sha256 else [],
                "pids": [event.pid] if event.pid else [],
            },
        )
        self._recent_incidents.append(inc)
        self.db.upsert_incident(inc)
        return inc

    def _find_matching_incident(self, event: SecurityEventRecord) -> IncidentRecord | None:
        for inc in reversed(self._recent_incidents):
            ind = inc.indicators
            if event.sha256 and event.sha256 in ind.get("hashes", []):
                return inc
            if event.pid and event.pid in ind.get("pids", []):
                return inc
            if event.target_path and event.target_path in ind.get("paths", []):
                return inc
            # Also correlate rapid multi-module suspicious events within 2 minutes
            if event.module not in ind.get("modules", []) and event.severity in (
                RiskCategory.SUSPICIOUS,
                RiskCategory.HIGH_RISK,
                RiskCategory.CONFIRMED_MALICIOUS,
            ):
                try:
                    inc_dt = datetime.fromisoformat(inc.updated_at)
                    if datetime.now(timezone.utc) - inc_dt <= timedelta(minutes=2):
                        return inc
                except ValueError:
                    pass
        return None

    def _prune(self, now: datetime) -> None:
        kept: list[IncidentRecord] = []
        for inc in self._recent_incidents:
            try:
                if now - datetime.fromisoformat(inc.updated_at) <= self.window:
                    kept.append(inc)
            except ValueError:
                pass
        self._recent_incidents = kept

    @staticmethod
    def _severity_to_score(sev: RiskCategory) -> int:
        return {
            RiskCategory.CLEAN: 0,
            RiskCategory.INFORMATIONAL: 15,
            RiskCategory.SUSPICIOUS: 50,
            RiskCategory.HIGH_RISK: 80,
            RiskCategory.CONFIRMED_MALICIOUS: 95,
        }.get(sev, 25)

    @staticmethod
    def _recommended_action(sev: RiskCategory) -> str:
        return {
            RiskCategory.CLEAN: "none",
            RiskCategory.INFORMATIONAL: "log_only",
            RiskCategory.SUSPICIOUS: "investigate_and_prompt_user",
            RiskCategory.HIGH_RISK: "isolate_and_investigate",
            RiskCategory.CONFIRMED_MALICIOUS: "quarantine_and_remediate",
        }.get(sev, "investigate")
