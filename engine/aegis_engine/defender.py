"""Windows Defender integration via supported PowerShell & MpCmdRun interfaces.

Design principles:
- Never disables Windows Defender.
- Never adds exclusions to hide AEGIS files or create protection gaps.
- Never attempts to bypass Windows Security Center.
- Reports honest, verified operational state (including when WinDefend is stopped).
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any

from aegis_engine.models import DefenderStatus

MPCMDRUN_PATH = r"C:\Program Files\Windows Defender\MpCmdRun.exe"


def _run_powershell(script: str, timeout: int = 15) -> tuple[int, str, str]:
    if os.name != "nt":
        return 1, "", "Not running on Windows"
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "PowerShell command timed out"
    except Exception as exc:
        return 1, "", str(exc)


class WindowsDefenderBridge:
    """Inspects Windows Defender status and triggers supported Defender operations."""

    def get_status(self) -> DefenderStatus:
        mpcmdrun_exists = os.path.isfile(MPCMDRUN_PATH)

        # 1. Check WinDefend service state
        svc_rc, svc_out, svc_err = _run_powershell(
            "Get-Service -Name WinDefend -ErrorAction SilentlyContinue | "
            "Select-Object Status, StartType | ConvertTo-Json -Compress"
        )
        service_status = "NotInstalled"
        service_start_type = "Unknown"
        if svc_rc == 0 and svc_out:
            try:
                svc_data = json.loads(svc_out)
                # PowerShell 5.1 serializes enum values as integers or strings
                status_map = {1: "Stopped", 2: "StartPending", 3: "StopPending", 4: "Running"}
                start_map = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}
                raw_st = svc_data.get("Status")
                raw_start = svc_data.get("StartType")
                service_status = status_map.get(raw_st, str(raw_st)) if isinstance(raw_st, int) else str(raw_st)
                service_start_type = (
                    start_map.get(raw_start, str(raw_start)) if isinstance(raw_start, int) else str(raw_start)
                )
            except Exception:
                service_status = "Unknown"

        if service_status != "Running":
            return DefenderStatus(
                available=False,
                service_status=service_status,
                service_start_type=service_start_type,
                mpcmdrun_available=mpcmdrun_exists,
                error=(
                    f"Windows Defender service (WinDefend) is '{service_status}' "
                    f"(StartType: {service_start_type}). Real-time Defender protection is not active."
                ),
            )

        # 2. Query Get-MpComputerStatus when WinDefend is running
        ps_cmd = (
            "Get-MpComputerStatus | Select-Object "
            "AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, "
            "BehaviorMonitorEnabled, AntispywareEnabled, IoavProtectionEnabled, "
            "AntivirusSignatureVersion, AMEngineVersion, AMProductVersion, "
            "QuickScanAge, FullScanAge | ConvertTo-Json -Compress"
        )
        rc, out, err = _run_powershell(ps_cmd, timeout=20)
        if rc != 0 or not out:
            return DefenderStatus(
                available=False,
                service_status=service_status,
                service_start_type=service_start_type,
                mpcmdrun_available=mpcmdrun_exists,
                error=err or "Failed to query Get-MpComputerStatus",
            )

        try:
            data = json.loads(out)
            return DefenderStatus(
                available=True,
                service_status=service_status,
                service_start_type=service_start_type,
                antivirus_enabled=data.get("AntivirusEnabled"),
                realtime_protection_enabled=data.get("RealTimeProtectionEnabled"),
                behavior_monitor_enabled=data.get("BehaviorMonitorEnabled"),
                antispyware_enabled=data.get("AntispywareEnabled"),
                ioav_protection_enabled=data.get("IoavProtectionEnabled"),
                signature_version=data.get("AntivirusSignatureVersion"),
                engine_version=data.get("AMEngineVersion"),
                product_version=data.get("AMProductVersion"),
                quick_scan_age_days=data.get("QuickScanAge"),
                full_scan_age_days=data.get("FullScanAge"),
                mpcmdrun_available=mpcmdrun_exists,
            )
        except Exception as exc:
            return DefenderStatus(
                available=False,
                service_status=service_status,
                service_start_type=service_start_type,
                mpcmdrun_available=mpcmdrun_exists,
                error=f"Error parsing Defender status: {exc}",
            )

    def get_detected_threats(self, limit: int = 50) -> list[dict[str, Any]]:
        """Retrieve recent threat detections from Windows Defender."""
        ps_cmd = (
            f"Get-MpThreatDetection -ErrorAction SilentlyContinue | "
            f"Select-Object -First {int(limit)} "
            f"ThreatID, ProcessName, Resources, InitialDetectionTime, ActionSuccess, CleaningActionID "
            f"| ConvertTo-Json -Compress"
        )
        rc, out, _ = _run_powershell(ps_cmd, timeout=20)
        if rc != 0 or not out:
            return []
        try:
            parsed = json.loads(out)
            if isinstance(parsed, dict):
                return [parsed]
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []

    def trigger_scan(self, scan_type: str = "QuickScan") -> dict[str, Any]:
        """Trigger a supported Defender QuickScan or FullScan via MpCmdRun or Start-MpScan."""
        if scan_type not in ("QuickScan", "FullScan"):
            raise ValueError("scan_type must be 'QuickScan' or 'FullScan'")

        status = self.get_status()
        if not status.available:
            return {
                "triggered": False,
                "scan_type": scan_type,
                "error": status.error or "Windows Defender service is not running.",
            }

        if os.path.isfile(MPCMDRUN_PATH):
            flag = "1" if scan_type == "QuickScan" else "2"
            try:
                proc = subprocess.run(
                    [MPCMDRUN_PATH, "-Scan", "-ScanType", flag],
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                )
                return {
                    "triggered": True,
                    "scan_type": scan_type,
                    "exit_code": proc.returncode,
                    "output": (proc.stdout or proc.stderr).strip(),
                }
            except Exception as exc:
                return {"triggered": False, "scan_type": scan_type, "error": str(exc)}

        rc, out, err = _run_powershell(f"Start-MpScan -ScanType {scan_type}", timeout=300)
        return {
            "triggered": rc == 0,
            "scan_type": scan_type,
            "exit_code": rc,
            "output": out or err,
        }

    def scan_file(self, file_path: str) -> dict[str, Any]:
        """Run a targeted Defender custom scan on a single file via MpCmdRun.exe."""
        if not os.path.isfile(MPCMDRUN_PATH):
            return {"available": False, "detected": False, "error": "MpCmdRun.exe not found"}
        try:
            proc = subprocess.run(
                [MPCMDRUN_PATH, "-Scan", "-ScanType", "3", "-File", file_path, "-DisableRemediation"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            # MpCmdRun exit code 2 means threat detected; 0 means clean
            output = (proc.stdout + "\n" + proc.stderr).strip()
            return {
                "available": True,
                "exit_code": proc.returncode,
                "detected": proc.returncode == 2,
                "output": output,
            }
        except Exception as exc:
            return {"available": False, "detected": False, "error": str(exc)}
