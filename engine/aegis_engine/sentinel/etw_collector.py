"""Windows Event Log & ETW Telemetry Collector for AEGIS AV.

Incrementally tails high-value Windows Event Log / ETW channels:
- Microsoft-Windows-PowerShell/Operational (Event ID 4104 ScriptBlock logging)
- System (Event ID 7045 New Service Installation)
- Microsoft-Windows-Windows Defender/Operational (Event ID 1116/1117 Threat Detection)
- Microsoft-Windows-TaskScheduler/Operational (Event ID 106 Scheduled Task Registration)

Tracks per-channel EventRecordID watermarks so events are evaluated exactly once
by the Sigma Detection Engine.
"""

from __future__ import annotations

import logging
import os
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

logger = logging.getLogger(__name__)

# (Windows Event Channel, Sigma logsource service name, XPath filter)
DEFAULT_CHANNELS: list[tuple[str, str, str]] = [
    (
        "Microsoft-Windows-PowerShell/Operational",
        "powershell",
        "*[System[(EventID=4104)]]",
    ),
    (
        "System",
        "system",
        "*[System[(EventID=7045)]]",
    ),
    (
        "Microsoft-Windows-Windows Defender/Operational",
        "windefend",
        "*[System[(EventID=1116 or EventID=1117)]]",
    ),
    (
        "Microsoft-Windows-TaskScheduler/Operational",
        "taskscheduler",
        "*[System[(EventID=106)]]",
    ),
]


def _parse_event_xml(xml_str: str, channel: str, service: str) -> dict[str, Any] | None:
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    sys_el = root.find("e:System", ns)
    if sys_el is None:
        return None

    def _text(parent: ET.Element, tag: str) -> str | None:
        el = parent.find(f"e:{tag}", ns)
        return el.text.strip() if el is not None and el.text else None

    event_id_str = _text(sys_el, "EventID")
    rec_id_str = _text(sys_el, "EventRecordID")
    if not event_id_str or not rec_id_str:
        return None

    exec_el = sys_el.find("e:Execution", ns)
    pid = int(exec_el.attrib["ProcessID"]) if exec_el is not None and "ProcessID" in exec_el.attrib else None

    record: dict[str, Any] = {
        "Channel": channel,
        "service": service,
        "EventID": int(event_id_str),
        "EventRecordID": int(rec_id_str),
        "ProcessId": pid,
    }

    ev_data = root.find("e:EventData", ns)
    data_chunks: list[str] = []
    if ev_data is not None:
        for data_el in ev_data.findall("e:Data", ns):
            name = data_el.attrib.get("Name")
            val = (data_el.text or "").strip()
            if name and val:
                record[name] = val
            if val:
                data_chunks.append(val)

    record["Message"] = " | ".join(data_chunks)[:2000]
    return record


class WindowsEventCollector:
    """Incrementally queries Windows Event Log / ETW channels via wevtutil."""

    def __init__(self, channels: list[tuple[str, str, str]] | None = None) -> None:
        self.channels = channels or DEFAULT_CHANNELS
        self._watermarks: dict[str, int] = {}
        self._initialized = False
        self.events_collected_total = 0

    @property
    def available(self) -> bool:
        return os.name == "nt"

    def initialize_watermarks(self) -> None:
        """Record the latest EventRecordID per channel so historical logs aren't re-alerted on startup."""
        if not self.available:
            self._initialized = True
            return
        for channel, service, xpath in self.channels:
            events = self._query_channel(channel, service, xpath, max_count=1)
            if events:
                self._watermarks[channel] = max(e["EventRecordID"] for e in events)
            else:
                self._watermarks[channel] = 0
        self._initialized = True

    def poll_new_events(self, max_per_channel: int = 15) -> list[dict[str, Any]]:
        """Fetch newly arrived events since the last watermark across all monitored channels."""
        if not self.available:
            return []
        if not self._initialized:
            self.initialize_watermarks()
            return []

        new_events: list[dict[str, Any]] = []
        for channel, service, xpath in self.channels:
            last_id = self._watermarks.get(channel, 0)
            events = self._query_channel(channel, service, xpath, max_count=max_per_channel)
            fresh = [e for e in events if e["EventRecordID"] > last_id]
            if fresh:
                self._watermarks[channel] = max(e["EventRecordID"] for e in fresh)
                fresh.sort(key=lambda e: e["EventRecordID"])
                new_events.extend(fresh)

        self.events_collected_total += len(new_events)
        return new_events

    @staticmethod
    def _query_channel(channel: str, service: str, xpath: str, max_count: int = 10) -> list[dict[str, Any]]:
        try:
            proc = subprocess.run(
                [
                    "wevtutil",
                    "qe",
                    channel,
                    f"/q:{xpath}",
                    f"/c:{max_count}",
                    "/rd:true",
                    "/f:xml",
                ],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []

            wrapped = f"<Events>{proc.stdout}</Events>"
            root = ET.fromstring(wrapped)
            parsed: list[dict[str, Any]] = []
            for child in root:
                xml_chunk = ET.tostring(child, encoding="unicode")
                item = _parse_event_xml(xml_chunk, channel, service)
                if item:
                    parsed.append(item)
            return parsed
        except Exception as exc:
            logger.debug("wevtutil query failed for %s: %s", channel, exc)
            return []
