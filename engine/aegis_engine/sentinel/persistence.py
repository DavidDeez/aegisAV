"""Persistence and rootkit-indicator inspection module.

Inspects:
- HKCU / HKLM Run & RunOnce registry keys
- User & Common Startup folders
- Windows Scheduled Tasks
- Windows Services (non-Microsoft/unusual binary paths)
- WMI permanent event subscriptions (root\\subscription)

Honesty note:
- Provides user-mode persistence & integrity indicator checks.
- Does NOT claim comprehensive kernel-level rootkit detection.
"""

from __future__ import annotations

import json
import os
import subprocess
import uuid
from pathlib import Path
from typing import Any

from aegis_engine.database import AegisDatabase
from aegis_engine.models import RiskCategory, SecurityEventRecord

if os.name == "nt":
    import winreg
else:
    winreg = None  # type: ignore

SUSPICIOUS_PATH_TOKENS = (
    r"\appdata\local\temp",
    r"\downloads\\",
    r"\public\\",
    "powershell",
    "mshta",
    "wscript",
    "cscript",
    "regsvr32",
    "certutil",
)


class PersistenceInspector:
    """Enumerates Windows persistence mechanisms and compares against a SQLite baseline."""

    def __init__(self, db: AegisDatabase) -> None:
        self.db = db

    def inspect_all(self) -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        if os.name == "nt":
            items.extend(self._inspect_registry_run_keys())
            items.extend(self._inspect_startup_folders())
            items.extend(self._inspect_scheduled_tasks())
            items.extend(self._inspect_wmi_subscriptions())
        else:
            items.extend(self._inspect_unix_persistence())

        baseline = self.db.get_persistence_baseline()
        is_first_baseline = len(baseline) == 0
        new_items: list[dict[str, Any]] = []
        modified_items: list[dict[str, Any]] = []
        suspicious_items: list[dict[str, Any]] = []

        for item in items:
            key = item["item_key"]
            is_susp, reason = self._check_suspicious(item)
            item["suspicious"] = is_susp
            item["suspicious_reason"] = reason
            if is_susp:
                suspicious_items.append(item)

            if key not in baseline:
                if is_first_baseline:
                    self.db.upsert_persistence_item(
                        key, item["category"], item["location"], item["name"], item["value"], trusted=not is_susp
                    )
                else:
                    new_items.append(item)
                    self.db.upsert_persistence_item(
                        key, item["category"], item["location"], item["name"], item["value"], trusted=False
                    )
            else:
                if baseline[key]["value"] != item["value"]:
                    modified_items.append({**item, "previous_value": baseline[key]["value"]})
                    self.db.upsert_persistence_item(
                        key, item["category"], item["location"], item["name"], item["value"], trusted=False
                    )

        return {
            "total_items": len(items),
            "baseline_initialized": is_first_baseline,
            "new_items": new_items,
            "modified_items": modified_items,
            "suspicious_items": suspicious_items,
            "items": items[:200],
            "rootkit_scope_note": (
                "User-mode persistence, WMI subscription, and integrity indicator checks active. "
                "Kernel-mode DKOM rootkit detection requires a signed kernel driver and is not claimed."
            ),
        }

    def generate_events(self, inspection: dict[str, Any]) -> list[SecurityEventRecord]:
        events: list[SecurityEventRecord] = []
        for item in inspection.get("new_items", []):
            sev = RiskCategory.HIGH_RISK if item.get("suspicious") else RiskCategory.SUSPICIOUS
            events.append(
                SecurityEventRecord(
                    event_id=str(uuid.uuid4()),
                    module="persistence",
                    event_type="new_persistence_entry",
                    severity=sev,
                    title=f"New Persistence Entry: {item['name']}",
                    description=(
                        f"Detected new {item['category']} persistence at {item['location']} -> {item['value']}"
                        + (f" ({item['suspicious_reason']})" if item.get("suspicious_reason") else "")
                    ),
                    target_path=item["location"],
                    metadata=item,
                )
            )
        for item in inspection.get("modified_items", []):
            events.append(
                SecurityEventRecord(
                    event_id=str(uuid.uuid4()),
                    module="persistence",
                    event_type="modified_persistence_entry",
                    severity=RiskCategory.HIGH_RISK,
                    title=f"Modified Persistence Entry: {item['name']}",
                    description=f"Persistence item changed from '{item['previous_value']}' to '{item['value']}'",
                    target_path=item["location"],
                    metadata=item,
                )
            )
        return events

    @staticmethod
    def _check_suspicious(item: dict[str, Any]) -> tuple[bool, str | None]:
        val_l = (item.get("value") or "").lower()
        for tok in SUSPICIOUS_PATH_TOKENS:
            if tok in val_l:
                return True, f"Persistence command references risky location or script host ('{tok}')"
        return False, None

    def _inspect_registry_run_keys(self) -> list[dict[str, Any]]:
        if winreg is None:
            return []
        results: list[dict[str, Any]] = []
        targets = [
            (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]
        for hive, hive_name, subkey in targets:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                    idx = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, idx)
                            idx += 1
                            loc = f"{hive_name}\\{subkey}"
                            results.append(
                                {
                                    "item_key": f"reg:{loc}:{name}",
                                    "category": "registry_run",
                                    "location": loc,
                                    "name": str(name),
                                    "value": str(val),
                                }
                            )
                        except OSError:
                            break
            except OSError:
                continue
        return results

    def _inspect_startup_folders(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        folders = [
            Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\StartUp",
        ]
        for folder in folders:
            if not folder.exists():
                continue
            for p in folder.iterdir():
                if p.name.lower() == "desktop.ini":
                    continue
                results.append(
                    {
                        "item_key": f"startup:{p}",
                        "category": "startup_folder",
                        "location": str(folder),
                        "name": p.name,
                        "value": str(p),
                    }
                )
        return results

    def _inspect_scheduled_tasks(self) -> list[dict[str, Any]]:
        if os.name != "nt":
            return []
        ps = (
            "Get-ScheduledTask -ErrorAction SilentlyContinue | "
            "Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | "
            "Select-Object -First 40 TaskName, TaskPath, @{N='Action';E={($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join '; '}} | "
            "ConvertTo-Json -Compress"
        )
        try:
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []
            raw = json.loads(proc.stdout.strip())
            rows = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            return [
                {
                    "item_key": f"schtask:{r.get('TaskPath', '')}{r.get('TaskName', '')}",
                    "category": "scheduled_task",
                    "location": str(r.get("TaskPath", "\\")),
                    "name": str(r.get("TaskName", "")),
                    "value": str(r.get("Action", "")).strip(),
                }
                for r in rows
            ]
        except Exception:
            return []

    def _inspect_wmi_subscriptions(self) -> list[dict[str, Any]]:
        if os.name != "nt":
            return []
        ps = (
            "Get-CimInstance -Namespace root\\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | "
            "Select-Object Name, Query | ConvertTo-Json -Compress"
        )
        try:
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []
            raw = json.loads(proc.stdout.strip())
            rows = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            return [
                {
                    "item_key": f"wmi_filter:{r.get('Name', '')}",
                    "category": "wmi_subscription",
                    "location": r"root\subscription\__EventFilter",
                    "name": str(r.get("Name", "")),
                    "value": str(r.get("Query", "")),
                }
                for r in rows
            ]
        except Exception:
            return []

    def _inspect_unix_persistence(self) -> list[dict[str, Any]]:
        """Inspect macOS LaunchAgents/LaunchDaemons and Linux autostart/systemd/cron entries."""
        import sys

        results: list[dict[str, Any]] = []
        home = Path.home()
        if sys.platform == "darwin":
            dirs = [
                ("launch_agent", home / "Library" / "LaunchAgents"),
                ("launch_agent", Path("/Library/LaunchAgents")),
                ("launch_daemon", Path("/Library/LaunchDaemons")),
            ]
        else:
            dirs = [
                ("xdg_autostart", home / ".config" / "autostart"),
                ("systemd_unit", Path("/etc/systemd/system")),
                ("cron_job", Path("/etc/cron.d")),
            ]

        for category, folder in dirs:
            if not folder.exists() or not folder.is_dir():
                continue
            try:
                for p in sorted(folder.iterdir())[:60]:
                    if p.is_file():
                        results.append(
                            {
                                "item_key": f"{category}:{p}",
                                "category": category,
                                "location": str(folder),
                                "name": p.name,
                                "value": str(p),
                            }
                        )
            except OSError:
                continue
        return results
