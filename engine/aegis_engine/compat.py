"""Windows 10/11 x64 compatibility and capability inspection."""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import sys
from typing import Any

from pydantic import BaseModel

# Minimum supported Windows 10 build (1809 = 17763; 1909 = 18363; Win11 = 22000+)
MIN_SUPPORTED_WIN10_BUILD = 17763
WIN11_BUILD_THRESHOLD = 22000


class CompatibilityReport(BaseModel):
    supported: bool
    os_name: str
    os_version: str
    build_number: int
    windows_edition: str
    architecture: str
    is_64bit: bool
    is_admin: bool
    python_version: str
    clamav_available: bool
    clamav_path: str | None = None
    yara_available: bool
    pefile_available: bool
    ml_available: bool
    defender_cli_available: bool
    warnings: list[str]
    blockers: list[str]


def is_user_admin() -> bool:
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def get_windows_build_number() -> int:
    if os.name != "nt":
        return 0
    try:
        ver = sys.getwindowsversion()
        return int(ver.build)
    except Exception:
        return 0


def find_clamav_binary() -> str | None:
    """Locate clamscan.exe or clamdscan.exe if installed on the system."""
    for name in ("clamdscan", "clamscan"):
        found = shutil.which(name)
        if found:
            return found

    common_paths = [
        r"C:\Program Files\ClamAV\clamdscan.exe",
        r"C:\Program Files\ClamAV\clamscan.exe",
        r"C:\Program Files (x86)\ClamAV\clamscan.exe",
        r"C:\ClamAV\clamscan.exe",
    ]
    for p in common_paths:
        if os.path.isfile(p):
            return p
    return None


def _module_available(name: str) -> bool:
    try:
        __import__(name)
        return True
    except Exception:
        return False


def check_compatibility() -> CompatibilityReport:
    warnings: list[str] = []
    blockers: list[str] = []

    os_name = platform.system()
    os_version = platform.version()
    arch = platform.machine()
    is_64bit = sys.maxsize > 2**32 and arch.lower() in ("amd64", "x86_64", "arm64", "aarch64")
    build = get_windows_build_number()

    if os_name == "Windows":
        edition = "Windows 11" if build >= WIN11_BUILD_THRESHOLD else "Windows 10"
        if build < MIN_SUPPORTED_WIN10_BUILD:
            blockers.append(
                f"Windows build {build} is below minimum supported build {MIN_SUPPORTED_WIN10_BUILD} (Windows 10 1809)."
            )
        elif build < 19041:
            warnings.append(
                f"Windows 10 build {build} is an older feature release; some modern Defender/ETW features may be limited."
            )
    elif os_name == "Darwin":
        edition = f"macOS {platform.mac_ver()[0] or ''}".strip()
        warnings.append(
            "Running on macOS: Hash, YARA, ClamAV, Static PE, Heuristic, ML, Ransomware, Process, "
            "LaunchAgents/LaunchDaemons persistence, Network, and SIEM modules are active. Windows Defender/ETW are Windows-only."
        )
    elif os_name == "Linux":
        edition = f"Linux ({platform.release()})"
        warnings.append(
            "Running on Linux: Hash, YARA, ClamAV, Static PE, Heuristic, ML, Ransomware, Process, "
            "systemd/autostart persistence, Network, and SIEM modules are active. Windows Defender/ETW are Windows-only."
        )
    else:
        blockers.append(f"Unsupported OS '{os_name}'. AEGIS AV supports Windows 10/11, macOS, and Linux.")
        edition = os_name

    if not is_64bit:
        blockers.append(f"64-bit x64 architecture required (detected: {arch}).")

    py_ver = platform.python_version()
    if sys.version_info < (3, 12):
        blockers.append(f"Python 3.12+ required (detected: {py_ver}).")

    is_admin = is_user_admin()
    if not is_admin:
        warnings.append(
            "Running without Administrator privileges. Some actions (Windows Firewall rules, "
            "system-wide persistence cleanup, service installation, and Defender scan triggers) "
            "require on-demand elevation."
        )

    clamav_path = find_clamav_binary()
    clamav_available = clamav_path is not None
    if not clamav_available:
        warnings.append(
            "ClamAV is not installed. AEGIS operates with its built-in Hash, YARA, Static PE, "
            "Heuristic, Behavioral, ML, and Defender layers; install ClamAV to add ClamAV signatures."
        )

    yara_available = _module_available("yara")
    if not yara_available:
        warnings.append("yara-python is not installed; YARA rule scanning is degraded.")

    pefile_available = _module_available("pefile")
    if not pefile_available:
        warnings.append("pefile is not installed; PE static analysis is degraded.")

    ml_available = _module_available("sklearn") and _module_available("numpy")
    if not ml_available:
        warnings.append("scikit-learn/numpy not installed; ML scoring layer is disabled.")

    defender_cli = os.path.isfile(r"C:\Program Files\Windows Defender\MpCmdRun.exe")
    if not defender_cli:
        warnings.append("Windows Defender MpCmdRun.exe was not found at the standard location.")

    return CompatibilityReport(
        supported=len(blockers) == 0,
        os_name=os_name,
        os_version=os_version,
        build_number=build,
        windows_edition=edition,
        architecture=arch,
        is_64bit=is_64bit,
        is_admin=is_admin,
        python_version=py_ver,
        clamav_available=clamav_available,
        clamav_path=clamav_path,
        yara_available=yara_available,
        pefile_available=pefile_available,
        ml_available=ml_available,
        defender_cli_available=defender_cli,
        warnings=warnings,
        blockers=blockers,
    )
