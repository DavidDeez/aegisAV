"""Windows Background Service wrapper for AEGIS AV.

Supports:
1. Genuine Windows Service via pywin32 (win32serviceutil.ServiceFramework) when installed with Administrator privileges.
2. User-level boot/logon startup registration via Windows Task Scheduler (schtasks) for least-privilege operation.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading

import uvicorn

from aegis_engine.api import create_app
from aegis_engine.config import RuntimePaths, load_or_create_config

SERVICE_NAME = "AegisAVSentinel"
SERVICE_DISPLAY_NAME = "AEGIS AV Sentinel Security Service"
SERVICE_DESCRIPTION = (
    "Autonomous Endpoint Guard and Intelligent Security Antivirus background monitoring and scanning service."
)

logger = logging.getLogger(__name__)


def run_engine_server(host: str | None = None, port: int | None = None) -> None:
    paths = RuntimePaths()
    cfg = load_or_create_config(paths)
    bind_host = host or cfg.api_host
    bind_port = port or cfg.api_port
    app = create_app(data_dir=paths.data_dir, start_sentinel=True)
    uvicorn.run(app, host=bind_host, port=bind_port, log_level=cfg.log_level.lower())


def register_logon_task(python_exe: str | None = None) -> dict[str, object]:
    """Register a least-privilege logon Scheduled Task so AEGIS starts at boot/logon without admin."""
    if os.name != "nt":
        return {"registered": False, "error": "Windows only"}
    py = python_exe or sys.executable
    cmd = f'"{py}" -m aegis_engine.cli run'
    proc = subprocess.run(
        [
            "schtasks",
            "/Create",
            "/TN",
            "AEGIS_AV_Sentinel",
            "/TR",
            cmd,
            "/SC",
            "ONLOGON",
            "/F",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return {
        "registered": proc.returncode == 0,
        "task_name": "AEGIS_AV_Sentinel",
        "output": (proc.stdout or proc.stderr).strip(),
    }


def unregister_logon_task() -> dict[str, object]:
    if os.name != "nt":
        return {"removed": False, "error": "Windows only"}
    proc = subprocess.run(
        ["schtasks", "/Delete", "/TN", "AEGIS_AV_Sentinel", "/F"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return {"removed": proc.returncode == 0, "output": (proc.stdout or proc.stderr).strip()}


if os.name == "nt":
    try:
        import servicemanager  # type: ignore
        import win32event  # type: ignore
        import win32service  # type: ignore
        import win32serviceutil  # type: ignore

        class AegisWindowsService(win32serviceutil.ServiceFramework):
            _svc_name_ = SERVICE_NAME
            _svc_display_name_ = SERVICE_DISPLAY_NAME
            _svc_description_ = SERVICE_DESCRIPTION

            def __init__(self, args):
                super().__init__(args)
                self.stop_event = win32event.CreateEvent(None, 0, 0, None)
                self._server: uvicorn.Server | None = None

            def SvcStop(self):
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
                if self._server:
                    self._server.should_exit = True
                win32event.SetEvent(self.stop_event)

            def SvcDoRun(self):
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_INFORMATION_TYPE,
                    servicemanager.PYS_SERVICE_STARTED,
                    (self._svc_name_, ""),
                )
                paths = RuntimePaths()
                cfg = load_or_create_config(paths)
                app = create_app(data_dir=paths.data_dir, start_sentinel=True)
                uv_cfg = uvicorn.Config(
                    app, host=cfg.api_host, port=cfg.api_port, log_level=cfg.log_level.lower()
                )
                self._server = uvicorn.Server(uv_cfg)
                t = threading.Thread(target=self._server.run, daemon=True)
                t.start()
                win32event.WaitForSingleObject(self.stop_event, win32event.INFINITE)
                t.join(timeout=10)

    except ImportError:
        AegisWindowsService = None  # type: ignore
else:
    AegisWindowsService = None  # type: ignore
