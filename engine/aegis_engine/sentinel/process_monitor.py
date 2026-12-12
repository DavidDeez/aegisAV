"""Live Windows process monitoring, parent-child ancestry analysis, and safe termination."""

from __future__ import annotations

import os
import re
import uuid
from typing import Any

import psutil

from aegis_engine.models import RiskCategory, SecurityEventRecord

# Critical Windows OS processes that AEGIS must NEVER terminate
CRITICAL_SYSTEM_PROCESSES = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "winlogon.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "memory compression",
    "msmpeng.exe",
}

SUSPICIOUS_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    "acrobat.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
}

SUSPICIOUS_CHILDREN = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "wmic.exe",
}

SUSPICIOUS_CMDLINE_PATTERNS = [
    (re.compile(r"powershell.*(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,})", re.IGNORECASE), "encoded_powershell", RiskCategory.HIGH_RISK),
    (re.compile(r"powershell.*(-w(indowstyle)?\s+hidden).*(-ep\s+bypass|-executionpolicy\s+bypass)", re.IGNORECASE), "hidden_bypass_powershell", RiskCategory.HIGH_RISK),
    (re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.IGNORECASE), "shadow_copy_deletion", RiskCategory.CONFIRMED_MALICIOUS),
    (re.compile(r"certutil(\.exe)?\s+-urlcache\s+-split\s+-f", re.IGNORECASE), "certutil_download", RiskCategory.HIGH_RISK),
    (re.compile(r"mshta(\.exe)?\s+https?://", re.IGNORECASE), "mshta_remote_exec", RiskCategory.HIGH_RISK),
    (re.compile(r"regsvr32(\.exe)?\s+/s\s+/n\s+/u\s+/i:http", re.IGNORECASE), "regsvr32_squiblydoo", RiskCategory.HIGH_RISK),
]


class ProcessMonitor:
    """Inspects running Windows processes for suspicious ancestry, LOLBAS abuse, and command-line patterns."""

    def __init__(self, lolbas_catalog: dict[str, dict[str, Any]] | None = None) -> None:
        self._alerted_pids: set[int] = set()
        self.lolbas_catalog: dict[str, dict[str, Any]] = lolbas_catalog or {}

    def set_lolbas_catalog(self, catalog: dict[str, dict[str, Any]]) -> None:
        self.lolbas_catalog = catalog

    def list_processes(self, limit: int = 150) -> list[dict[str, Any]]:
        procs: list[dict[str, Any]] = []
        for p in psutil.process_iter(
            attrs=["pid", "ppid", "name", "username", "exe", "cmdline", "cpu_percent", "memory_info", "create_time"]
        ):
            try:
                info = p.info
                cmdline = " ".join(info.get("cmdline") or [])
                mem_mb = round((info["memory_info"].rss / (1024 * 1024)), 2) if info.get("memory_info") else 0.0
                risk = self._assess_process_info(info, cmdline)
                procs.append(
                    {
                        "pid": info["pid"],
                        "ppid": info["ppid"],
                        "name": info.get("name") or "unknown",
                        "username": info.get("username"),
                        "exe": info.get("exe"),
                        "cmdline": cmdline[:500],
                        "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 1),
                        "memory_mb": mem_mb,
                        "risk_category": risk["category"].value,
                        "risk_reasons": risk["reasons"],
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Sort risky processes first, then by memory usage
        severity_rank = {
            RiskCategory.CONFIRMED_MALICIOUS.value: 0,
            RiskCategory.HIGH_RISK.value: 1,
            RiskCategory.SUSPICIOUS.value: 2,
            RiskCategory.INFORMATIONAL.value: 3,
            RiskCategory.CLEAN.value: 4,
        }
        procs.sort(key=lambda x: (severity_rank.get(x["risk_category"], 5), -x["memory_mb"]))
        return procs[:limit]

    def _get_parent_name(self, ppid: int | None) -> str | None:
        if not ppid:
            return None
        try:
            return psutil.Process(ppid).name()
        except Exception:
            return None

    def _assess_process_info(self, info: dict[str, Any], cmdline: str) -> dict[str, Any]:
        reasons: list[str] = []
        highest = RiskCategory.CLEAN
        name_l = (info.get("name") or "").lower()
        exe_l = (info.get("exe") or "").lower()

        parent_name = self._get_parent_name(info.get("ppid"))
        parent_l = (parent_name or "").lower()

        # 1. Unusual parent-child spawn (e.g., Word/Excel spawning PowerShell/cmd or any LOLBAS binary)
        lolbas_entry = self.lolbas_catalog.get(name_l)
        if parent_l in SUSPICIOUS_PARENTS and (name_l in SUSPICIOUS_CHILDREN or lolbas_entry is not None):
            mitre = ", ".join(lolbas_entry.get("mitre_ids", [])[:3]) if lolbas_entry else ""
            suffix = f" [LOLBAS {mitre}]" if mitre else ""
            reasons.append(f"Suspicious parent-child chain: {parent_name} -> {info.get('name')}{suffix}")
            highest = RiskCategory.HIGH_RISK

        # 1b. LOLBAS binary invoked with remote HTTP/HTTPS URL in command line
        if lolbas_entry and cmdline and ("http://" in cmdline.lower() or "https://" in cmdline.lower()):
            cats = lolbas_entry.get("categories", [])
            if any(c in ("Download", "Execute", "AWL Bypass") for c in cats):
                mitre = ", ".join(lolbas_entry.get("mitre_ids", [])[:3])
                reasons.append(f"LOLBAS binary '{info.get('name')}' invoked with remote URL ({mitre or 'LOLBAS'})")
                if highest in (RiskCategory.CLEAN, RiskCategory.INFORMATIONAL):
                    highest = RiskCategory.SUSPICIOUS

        # 2. Suspicious command-line patterns
        if cmdline:
            for pattern, label, sev in SUSPICIOUS_CMDLINE_PATTERNS:
                if pattern.search(cmdline):
                    reasons.append(f"Suspicious command line ({label})")
                    if sev == RiskCategory.CONFIRMED_MALICIOUS:
                        highest = RiskCategory.CONFIRMED_MALICIOUS
                    elif highest != RiskCategory.CONFIRMED_MALICIOUS:
                        highest = RiskCategory.HIGH_RISK

        # 3. Running executable directly from Temp or Downloads with suspicious child name
        if exe_l and (r"\appdata\local\temp\\" in exe_l or r"\downloads\\" in exe_l):
            if name_l in SUSPICIOUS_CHILDREN:
                reasons.append(f"Renamed or relocated system utility running from {exe_l}")
                if highest == RiskCategory.CLEAN:
                    highest = RiskCategory.SUSPICIOUS

        return {"category": highest, "reasons": reasons, "parent_name": parent_name}

    def scan_for_anomalies(self) -> list[SecurityEventRecord]:
        """Inspect active processes and emit SecurityEventRecords for newly observed anomalies."""
        events: list[SecurityEventRecord] = []
        active_pids: set[int] = set()
        my_pid = os.getpid()

        for p in psutil.process_iter(attrs=["pid", "ppid", "name", "exe", "cmdline"]):
            try:
                info = p.info
                pid = info["pid"]
                active_pids.add(pid)
                if pid == my_pid or pid in self._alerted_pids:
                    continue
                cmdline = " ".join(info.get("cmdline") or [])
                assessment = self._assess_process_info(info, cmdline)
                if assessment["category"] in (
                    RiskCategory.SUSPICIOUS,
                    RiskCategory.HIGH_RISK,
                    RiskCategory.CONFIRMED_MALICIOUS,
                ):
                    self._alerted_pids.add(pid)
                    events.append(
                        SecurityEventRecord(
                            event_id=str(uuid.uuid4()),
                            module="process_monitor",
                            event_type="suspicious_process",
                            severity=assessment["category"],
                            title=f"Suspicious Process Activity: {info.get('name')}",
                            description="; ".join(assessment["reasons"]),
                            target_path=info.get("exe"),
                            pid=pid,
                            process_name=info.get("name"),
                            metadata={
                                "ppid": info.get("ppid"),
                                "parent_name": assessment.get("parent_name"),
                                "cmdline": cmdline[:500],
                                "reasons": assessment["reasons"],
                            },
                        )
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Clean up exited PIDs
        self._alerted_pids &= active_pids
        return events

    def terminate_process_safely(self, pid: int) -> dict[str, Any]:
        """Terminate a confirmed malicious process after checking critical OS process guardrails."""
        if pid <= 4 or pid == os.getpid():
            return {"terminated": False, "error": "Refusing to terminate kernel/system or self process."}
        try:
            proc = psutil.Process(pid)
            name = (proc.name() or "").lower()
            if name in CRITICAL_SYSTEM_PROCESSES:
                return {"terminated": False, "error": f"Refusing to terminate critical Windows process '{name}'."}
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except psutil.TimeoutExpired:
                proc.kill()
            return {"terminated": True, "pid": pid, "name": name}
        except psutil.NoSuchProcess:
            return {"terminated": False, "error": f"Process {pid} no longer exists."}
        except psutil.AccessDenied:
            return {"terminated": False, "error": f"Access denied terminating PID {pid} (elevation required)."}
        except Exception as exc:
            return {"terminated": False, "error": str(exc)}
