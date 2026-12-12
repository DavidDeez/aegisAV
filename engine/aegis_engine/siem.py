"""Enterprise SIEM forwarding (RFC 5424 Syslog, ArcSight CEF, and JSON Webhook).

Compatible with Splunk HEC, Elastic, Wazuh, Microsoft Sentinel, and standard Syslog collectors.
"""

from __future__ import annotations

import json
import logging
import socket
import threading
import urllib.request
from typing import Any

from aegis_engine.config import SiemSettings
from aegis_engine.models import RiskCategory, SecurityEventRecord

logger = logging.getLogger(__name__)

CEF_SEVERITY_MAP = {
    RiskCategory.CLEAN: 0,
    RiskCategory.INFORMATIONAL: 2,
    RiskCategory.SUSPICIOUS: 5,
    RiskCategory.HIGH_RISK: 8,
    RiskCategory.CONFIRMED_MALICIOUS: 10,
}


def format_cef(event: SecurityEventRecord) -> str:
    """Format a SecurityEventRecord as an ArcSight Common Event Format (CEF) string."""
    sev = CEF_SEVERITY_MAP.get(event.severity, 3)
    safe_title = event.title.replace("|", "\\|").replace("\n", " ")
    safe_desc = event.description.replace("=", "\\=").replace("\n", " ")[:400]
    ext_parts = [
        f"msg={safe_desc}",
        f"cat={event.module}",
        f"act={event.event_type}",
    ]
    if event.target_path:
        ext_parts.append(f"filePath={event.target_path.replace('=', '\\=')}")
    if event.sha256:
        ext_parts.append(f"fileHash={event.sha256}")
    if event.pid is not None:
        ext_parts.append(f"spid={event.pid}")
    if event.process_name:
        ext_parts.append(f"sproc={event.process_name}")
    return f"CEF:0|AEGIS|AEGIS AV|1.0.0|{event.event_type}|{safe_title}|{sev}|{' '.join(ext_parts)}"


def format_syslog_rfc5424(event: SecurityEventRecord, hostname: str | None = None) -> str:
    host = hostname or socket.gethostname()
    cef = format_cef(event)
    # Priority 134 = local0 (16*8) + info (6); 132 = warning; 130 = crit
    pri = 130 if event.severity == RiskCategory.CONFIRMED_MALICIOUS else 132 if event.severity == RiskCategory.HIGH_RISK else 134
    return f"<{pri}>1 {event.timestamp} {host} aegis-av - {event.event_id} - {cef}"


class SiemForwarder:
    """Non-blocking enterprise SIEM exporter (Syslog UDP/TCP + JSON Webhook)."""

    def __init__(self, settings: SiemSettings) -> None:
        self.settings = settings
        self.forwarded_count = 0
        self.failed_count = 0
        self.last_error: str | None = None

    def update_settings(self, settings: SiemSettings) -> None:
        self.settings = settings

    def forward_async(self, event: SecurityEventRecord) -> None:
        if not self.settings.enabled:
            return
        t = threading.Thread(target=self.forward_sync, args=(event,), daemon=True)
        t.start()

    def forward_sync(self, event: SecurityEventRecord) -> dict[str, Any]:
        if not self.settings.enabled:
            return {"sent": False, "reason": "siem_disabled"}

        results: dict[str, Any] = {"sent": False, "syslog": None, "webhook": None}
        if self.settings.syslog_host:
            results["syslog"] = self._send_syslog(event)
            if results["syslog"].get("ok"):
                results["sent"] = True
        if self.settings.webhook_url:
            results["webhook"] = self._send_webhook(event)
            if results["webhook"].get("ok"):
                results["sent"] = True

        if results["sent"]:
            self.forwarded_count += 1
        else:
            self.failed_count += 1
        return results

    def _send_syslog(self, event: SecurityEventRecord) -> dict[str, Any]:
        payload = format_syslog_rfc5424(event).encode("utf-8")
        host = self.settings.syslog_host
        port = self.settings.syslog_port
        try:
            if self.settings.syslog_protocol.lower() == "tcp":
                with socket.create_connection((host, port), timeout=5) as sock:
                    sock.sendall(payload + b"\n")
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(payload, (host, port))
            return {"ok": True, "protocol": self.settings.syslog_protocol, "target": f"{host}:{port}"}
        except Exception as exc:
            self.last_error = str(exc)
            return {"ok": False, "error": str(exc)}

    def _send_webhook(self, event: SecurityEventRecord) -> dict[str, Any]:
        url = self.settings.webhook_url
        if not url.startswith(("http://", "https://")):
            return {"ok": False, "error": "Webhook URL must start with http:// or https://"}
        body = json.dumps(
            {
                "source": "AEGIS AV",
                "cef": format_cef(event),
                "event": event.model_dump(),
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "AEGIS-AV-SIEM/1.0"}
        if self.settings.webhook_bearer_token:
            headers["Authorization"] = f"Bearer {self.settings.webhook_bearer_token}"
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=8) as resp:
                return {"ok": 200 <= resp.status < 300, "status_code": resp.status}
        except Exception as exc:
            self.last_error = str(exc)
            return {"ok": False, "error": str(exc)}
