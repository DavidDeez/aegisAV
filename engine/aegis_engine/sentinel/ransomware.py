"""Dedicated Ransomware Defence module.

Monitors sliding-window behavioral indicators:
- Rapid file modifications in protected user folders
- Mass file renaming to suspicious ransomware extensions
- Mass file deletions
- Abnormal file entropy spikes (encryption indicators)

Honesty guarantee:
- Never claims to automatically decrypt ransomware-encrypted files.
- Provides structured containment, evidence collection, and recovery guidance.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any

from aegis_engine.crypto_utils import file_entropy
from aegis_engine.models import RiskCategory, SecurityEventRecord, utc_now_iso

DEFAULT_RANSOM_EXTENSIONS = {
    ".locked",
    ".encrypted",
    ".crypt",
    ".crypted",
    ".cry",
    ".enc",
    ".wncry",
    ".wcry",
    ".lockbit",
    ".blackcat",
    ".akira",
    ".rhysida",
    ".aegis_sim_enc",
}

RECOVERY_GUIDANCE = [
    {
        "step": 1,
        "title": "Isolate the endpoint immediately",
        "detail": "Disconnect Ethernet and disable Wi-Fi to prevent lateral spread to network shares or cloud-synced folders.",
    },
    {
        "step": 2,
        "title": "Do NOT delete encrypted files or ransom notes yet",
        "detail": "Preserve forensic evidence, ransom notes, and AEGIS incident logs so the ransomware family can be identified.",
    },
    {
        "step": 3,
        "title": "Do NOT pay the ransom",
        "detail": "Payment does not guarantee decryption and funds criminal operations.",
    },
    {
        "step": 4,
        "title": "Verify offline backups and Volume Shadow Copies",
        "detail": "Before restoring from external backups, ensure the system is clean and confirm whether Windows Shadow Copies remain intact.",
    },
    {
        "step": 5,
        "title": "Check verified public decryptors (No More Ransom)",
        "detail": "Check nomoreransom.org using the exact ransomware family and file extension. AEGIS does not claim automatic decryption.",
    },
]


class RansomwareDefender:
    """Sliding-window behavioral detector for ransomware-like file activity."""

    def __init__(
        self,
        protected_folders: list[str],
        suspicious_extensions: set[str] | None = None,
        window_seconds: float = 15.0,
        modify_threshold: int = 12,
        rename_threshold: int = 6,
        delete_threshold: int = 10,
        high_entropy_threshold: float = 7.45,
    ) -> None:
        self.protected_folders = [str(Path(p).resolve()).lower() for p in protected_folders]
        self.suspicious_extensions = set(suspicious_extensions or DEFAULT_RANSOM_EXTENSIONS)
        self.window_seconds = window_seconds
        self.modify_threshold = modify_threshold
        self.rename_threshold = rename_threshold
        self.delete_threshold = delete_threshold
        self.high_entropy_threshold = high_entropy_threshold

        self._lock = threading.Lock()
        self._mod_events: deque[tuple[float, str, float]] = deque()
        self._rename_events: deque[tuple[float, str, str, bool]] = deque()
        self._delete_events: deque[tuple[float, str]] = deque()
        self._alerts: list[dict[str, Any]] = []
        self._last_alert_ts: float = 0.0

    def is_in_protected_folder(self, path: str) -> bool:
        try:
            pl = str(Path(path).resolve()).lower()
        except Exception:
            pl = path.lower()
        return any(pl.startswith(pf) for pf in self.protected_folders)

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._mod_events and self._mod_events[0][0] < cutoff:
            self._mod_events.popleft()
        while self._rename_events and self._rename_events[0][0] < cutoff:
            self._rename_events.popleft()
        while self._delete_events and self._delete_events[0][0] < cutoff:
            self._delete_events.popleft()

    def observe_file_event(
        self,
        event_type: str,
        src_path: str,
        dest_path: str | None = None,
        simulated_entropy: float | None = None,
        actor_pid: int | None = None,
        actor_name: str | None = None,
    ) -> SecurityEventRecord | None:
        """Process a filesystem event and return a SecurityEventRecord if ransomware behavior triggers."""
        target = dest_path or src_path
        if self.protected_folders and not self.is_in_protected_folder(target):
            # Still inspect suspicious extension renames anywhere
            if event_type != "moved" or Path(target).suffix.lower() not in self.suspicious_extensions:
                return None

        now = time.monotonic()
        with self._lock:
            self._prune(now)

            if event_type in ("modified", "created"):
                ent = simulated_entropy
                if ent is None:
                    try:
                        p = Path(target)
                        if p.is_file() and 512 <= p.stat().st_size <= 5 * 1024 * 1024:
                            ent = file_entropy(p, max_bytes=65536)
                        else:
                            ent = 0.0
                    except OSError:
                        ent = 0.0
                self._mod_events.append((now, target, ent))

            elif event_type == "moved" and dest_path:
                ext = Path(dest_path).suffix.lower()
                is_susp_ext = ext in self.suspicious_extensions
                self._rename_events.append((now, src_path, dest_path, is_susp_ext))

            elif event_type == "deleted":
                self._delete_events.append((now, src_path))

            return self._evaluate_locked(now, target, actor_pid, actor_name)

    def _evaluate_locked(
        self,
        now: float,
        latest_path: str,
        actor_pid: int | None,
        actor_name: str | None,
    ) -> SecurityEventRecord | None:
        mod_count = len(self._mod_events)
        high_ent_count = sum(1 for _, _, e in self._mod_events if e >= self.high_entropy_threshold)
        rename_count = len(self._rename_events)
        susp_ext_renames = sum(1 for _, _, _, is_susp in self._rename_events if is_susp)
        delete_count = len(self._delete_events)

        reasons: list[str] = []
        severity = RiskCategory.CLEAN

        if susp_ext_renames >= 3:
            reasons.append(f"{susp_ext_renames} files renamed to suspicious ransomware extension(s) in {self.window_seconds:.0f}s")
            severity = RiskCategory.CONFIRMED_MALICIOUS
        if high_ent_count >= 5 and mod_count >= self.modify_threshold:
            reasons.append(f"{mod_count} rapid modifications with {high_ent_count} high-entropy writes (>= {self.high_entropy_threshold})")
            severity = RiskCategory.CONFIRMED_MALICIOUS
        elif mod_count >= self.modify_threshold * 2:
            reasons.append(f"Burst of {mod_count} file modifications in protected folder within {self.window_seconds:.0f}s")
            severity = RiskCategory.HIGH_RISK
        if rename_count >= self.rename_threshold and not reasons:
            reasons.append(f"Rapid burst of {rename_count} file renames in {self.window_seconds:.0f}s")
            severity = RiskCategory.HIGH_RISK
        if delete_count >= self.delete_threshold:
            reasons.append(f"Mass deletion of {delete_count} files in protected folder within {self.window_seconds:.0f}s")
            if severity == RiskCategory.CLEAN:
                severity = RiskCategory.HIGH_RISK

        if not reasons:
            return None

        # Cooldown to avoid flooding identical alerts every millisecond
        if now - self._last_alert_ts < 5.0:
            return None
        self._last_alert_ts = now

        alert_record = {
            "timestamp": utc_now_iso(),
            "severity": severity.value,
            "reasons": reasons,
            "latest_path": latest_path,
            "mod_count": mod_count,
            "high_entropy_count": high_ent_count,
            "suspicious_renames": susp_ext_renames,
            "delete_count": delete_count,
            "actor_pid": actor_pid,
            "actor_name": actor_name,
        }
        self._alerts.append(alert_record)
        self._alerts = self._alerts[-50:]

        return SecurityEventRecord(
            event_id=str(uuid.uuid4()),
            module="ransomware",
            event_type="ransomware_behavior_detected",
            severity=severity,
            title="Ransomware-like File Activity Detected",
            description="; ".join(reasons),
            target_path=latest_path,
            pid=actor_pid,
            process_name=actor_name,
            metadata=alert_record,
        )

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": True,
                "protected_folders": self.protected_folders,
                "monitored_extensions_count": len(self.suspicious_extensions),
                "recent_alerts": list(reversed(self._alerts[-20:])),
                "recovery_guidance": RECOVERY_GUIDANCE,
            }
