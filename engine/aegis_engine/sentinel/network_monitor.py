"""Network monitoring, process-to-connection mapping, IOC matching, and reversible Windows Firewall rules."""

from __future__ import annotations

import ipaddress
import os
import subprocess
import uuid
from typing import Any

import psutil

from aegis_engine.database import AegisDatabase
from aegis_engine.models import RiskCategory, SecurityEventRecord

# Ports commonly abused by C2 / reverse shells when initiated by script hosts
SUSPICIOUS_OUTBOUND_PORTS = {4444, 5555, 6666, 1337, 31337, 9001, 9050}
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe"}


def _is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)
    except ValueError:
        return False


class NetworkMonitor:
    """Monitors active network connections and integrates with Windows Firewall."""

    def __init__(self, db: AegisDatabase) -> None:
        self.db = db
        self._alerted_keys: set[str] = set()
        self._blocked_ips: set[str] = set()

    def list_connections(self, limit: int = 150) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            return []

        pid_cache: dict[int, tuple[str, str | None]] = {}
        for c in conns:
            pid = c.pid
            proc_name = "System"
            proc_exe = None
            if pid and pid > 0:
                if pid not in pid_cache:
                    try:
                        p = psutil.Process(pid)
                        pid_cache[pid] = (p.name(), p.exe())
                    except Exception:
                        pid_cache[pid] = (f"pid:{pid}", None)
                proc_name, proc_exe = pid_cache[pid]

            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            r_ip = c.raddr.ip if c.raddr else None
            r_port = c.raddr.port if c.raddr else None
            raddr = f"{r_ip}:{r_port}" if r_ip else ""

            risk = self._assess_connection(proc_name, r_ip, r_port)
            results.append(
                {
                    "pid": pid,
                    "process_name": proc_name,
                    "process_exe": proc_exe,
                    "local_address": laddr,
                    "remote_ip": r_ip,
                    "remote_port": r_port,
                    "remote_address": raddr,
                    "status": c.status,
                    "risk_category": risk["category"].value,
                    "risk_reason": risk["reason"],
                    "blocked": r_ip in self._blocked_ips if r_ip else False,
                }
            )

        rank = {
            RiskCategory.CONFIRMED_MALICIOUS.value: 0,
            RiskCategory.HIGH_RISK.value: 1,
            RiskCategory.SUSPICIOUS.value: 2,
            RiskCategory.CLEAN.value: 3,
        }
        results.sort(key=lambda x: (rank.get(x["risk_category"], 4), x["status"] != "ESTABLISHED"))
        return results[:limit]

    def _assess_connection(self, proc_name: str, remote_ip: str | None, remote_port: int | None) -> dict[str, Any]:
        if not remote_ip:
            return {"category": RiskCategory.CLEAN, "reason": None}

        # 1. Exact Threat Intel IP match (evidence-based, never blind blocking)
        ioc = self.db.lookup_ioc("ip", remote_ip)
        if ioc:
            return {
                "category": RiskCategory.HIGH_RISK,
                "reason": f"Matched threat intelligence IP indicator ({ioc['threat_name']})",
            }

        # 2. Script host making outbound connection to high-risk C2 port
        if proc_name.lower() in SCRIPT_HOSTS and remote_port in SUSPICIOUS_OUTBOUND_PORTS and _is_public_ip(remote_ip):
            return {
                "category": RiskCategory.HIGH_RISK,
                "reason": f"Script host '{proc_name}' connected to suspicious outbound port {remote_port}",
            }

        return {"category": RiskCategory.CLEAN, "reason": None}

    def scan_for_anomalies(self) -> list[SecurityEventRecord]:
        events: list[SecurityEventRecord] = []
        for conn in self.list_connections(limit=200):
            if conn["risk_category"] in (RiskCategory.SUSPICIOUS.value, RiskCategory.HIGH_RISK.value, RiskCategory.CONFIRMED_MALICIOUS.value):
                key = f"{conn['pid']}:{conn['remote_address']}"
                if key in self._alerted_keys:
                    continue
                self._alerted_keys.add(key)
                events.append(
                    SecurityEventRecord(
                        event_id=str(uuid.uuid4()),
                        module="network",
                        event_type="suspicious_outbound_connection",
                        severity=RiskCategory(conn["risk_category"]),
                        title=f"Suspicious Network Connection: {conn['process_name']} -> {conn['remote_address']}",
                        description=conn["risk_reason"] or "Suspicious outbound network activity",
                        target_path=conn.get("process_exe"),
                        pid=conn.get("pid"),
                        process_name=conn.get("process_name"),
                        metadata=conn,
                    )
                )
        return events

    def block_remote_ip(self, ip: str, reason: str = "User/Policy requested block") -> dict[str, Any]:
        """Add a reversible Windows Firewall outbound block rule for a validated IP address."""
        ipaddress.ip_address(ip)  # strict validation against command injection
        rule_name = f"AEGIS_AV_BLOCK_{ip.replace(':', '_')}"
        if os.name != "nt":
            return {"blocked": False, "error": "Windows Firewall requires Windows OS."}

        proc = subprocess.run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}",
                "dir=out",
                "action=block",
                f"remoteip={ip}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            self._blocked_ips.add(ip)
            self.db.append_audit("network", "firewall_block_ip", "success", target=ip, details={"rule": rule_name, "reason": reason})
            return {"blocked": True, "ip": ip, "rule_name": rule_name}

        err = (proc.stderr or proc.stdout).strip() or "Requires Administrator elevation to add Windows Firewall rules."
        self.db.append_audit("network", "firewall_block_ip", "failed", target=ip, details={"error": err})
        return {"blocked": False, "ip": ip, "error": err}

    def unblock_remote_ip(self, ip: str) -> dict[str, Any]:
        """Remove a previously created AEGIS Windows Firewall block rule."""
        ipaddress.ip_address(ip)
        rule_name = f"AEGIS_AV_BLOCK_{ip.replace(':', '_')}"
        if os.name != "nt":
            return {"unblocked": False, "error": "Windows Firewall requires Windows OS."}

        proc = subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            self._blocked_ips.discard(ip)
            self.db.append_audit("network", "firewall_unblock_ip", "success", target=ip, details={"rule": rule_name})
            return {"unblocked": True, "ip": ip, "rule_name": rule_name}
        return {"unblocked": False, "ip": ip, "error": (proc.stderr or proc.stdout).strip()}
