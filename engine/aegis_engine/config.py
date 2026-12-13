"""Configuration and path management for AEGIS AV."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


def get_default_data_dir() -> Path:
    """Return the AEGIS data directory across Windows, macOS, and Linux.

    Uses AEGIS_DATA_DIR env var when set (useful for isolated tests).
    """
    override = os.environ.get("AEGIS_DATA_DIR")
    if override:
        return Path(override).resolve()

    if os.name == "nt":
        username = os.environ.get("USERNAME", "").upper()
        if username == "SYSTEM" or username.endswith("$"):
            base = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        else:
            base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return (base / "AEGIS_AV").resolve()

    import sys

    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "AEGIS_AV").resolve()

    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return (base / "aegis-av").resolve()


def get_package_root() -> Path:
    """Return the root directory of the engine package (contains rules/ and data/).

    Supports both normal Python execution and PyInstaller frozen executables (sys._MEIPASS).
    """
    import sys

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent.parent


class SchedulerSettings(BaseModel):
    continuous_monitoring: bool = True
    quick_scan_daily_hour: int = Field(default=12, ge=0, le=23)
    deep_scan_weekday: int = Field(default=6, ge=0, le=6)  # 6 = Sunday
    deep_scan_hour: int = Field(default=2, ge=0, le=23)
    startup_inspection_enabled: bool = True
    ti_update_interval_hours: int = Field(default=6, ge=1, le=168)
    removable_drive_scan: bool = True
    missed_scan_recovery: bool = True


class ProtectionSettings(BaseModel):
    realtime_fs_monitoring: bool = True
    ransomware_protection: bool = True
    process_monitoring: bool = True
    persistence_monitoring: bool = True
    network_monitoring: bool = True
    autonomous_quarantine_confirmed: bool = True
    autonomous_terminate_confirmed: bool = True
    ml_scoring_enabled: bool = True
    cpu_throttle_percent: int = Field(default=50, ge=10, le=100)
    notifications_enabled: bool = True
    monitored_directories: list[str] = Field(default_factory=list)
    protected_folders: list[str] = Field(default_factory=list)
    exclusions: list[str] = Field(default_factory=list)


class SiemSettings(BaseModel):
    enabled: bool = False
    syslog_host: str = ""
    syslog_port: int = Field(default=514, ge=1, le=65535)
    syslog_protocol: str = "udp"  # udp | tcp
    webhook_url: str = ""
    webhook_bearer_token: str = ""


class AegisConfig(BaseModel):
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=17842, ge=1024, le=65535)
    log_level: str = "INFO"
    scheduler: SchedulerSettings = Field(default_factory=SchedulerSettings)
    protection: ProtectionSettings = Field(default_factory=ProtectionSettings)
    siem: SiemSettings = Field(default_factory=SiemSettings)

    @classmethod
    def default_monitored_dirs(cls) -> list[str]:
        home = Path.home()
        candidates = [
            home / "Downloads",
            home / "Desktop",
        ]
        if os.name == "nt":
            candidates.extend(
                [
                    Path(os.environ.get("TEMP", str(home / "AppData" / "Local" / "Temp"))),
                    Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
                    / "Microsoft"
                    / "Windows"
                    / "Start Menu"
                    / "Programs"
                    / "Startup",
                ]
            )
        else:
            candidates.append(Path(os.environ.get("TMPDIR", "/tmp")))
        return [str(p) for p in candidates if p.exists()]

    @classmethod
    def default_protected_folders(cls) -> list[str]:
        home = Path.home()
        candidates = [
            home / "Documents",
            home / "Desktop",
            home / "Pictures",
        ]
        return [str(p) for p in candidates if p.exists()]


class RuntimePaths:
    """Manages all filesystem locations used by AEGIS AV."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = (data_dir or get_default_data_dir()).resolve()
        self.db_path = self.data_dir / "aegis.db"
        self.config_path = self.data_dir / "config.json"
        self.token_path = self.data_dir / "ipc.token"
        self.quarantine_dir = self.data_dir / "quarantine"
        self.logs_dir = self.data_dir / "logs"
        self.reports_dir = self.data_dir / "reports"
        self.ti_dir = self.data_dir / "threat_intel"
        self.ml_dir = self.data_dir / "ml_models"
        self.package_root = get_package_root()
        self.builtin_yara_dir = self.package_root / "rules" / "yara"
        self.builtin_sigma_dir = self.package_root / "rules" / "sigma"
        self.builtin_ti_seed = self.package_root / "data" / "threat_intel_seed.json"

    def ensure_directories(self) -> None:
        for d in (
            self.data_dir,
            self.quarantine_dir,
            self.logs_dir,
            self.reports_dir,
            self.ti_dir,
            self.ml_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)


def load_or_create_config(paths: RuntimePaths) -> AegisConfig:
    paths.ensure_directories()
    if paths.config_path.exists():
        try:
            raw: dict[str, Any] = json.loads(paths.config_path.read_text(encoding="utf-8"))
            cfg = AegisConfig.model_validate(raw)
            return cfg
        except Exception:
            pass

    cfg = AegisConfig()
    cfg.protection.monitored_directories = AegisConfig.default_monitored_dirs()
    cfg.protection.protected_folders = AegisConfig.default_protected_folders()
    save_config(paths, cfg)
    return cfg


def save_config(paths: RuntimePaths, cfg: AegisConfig) -> None:
    paths.ensure_directories()
    tmp = paths.config_path.with_suffix(".json.tmp")
    tmp.write_text(cfg.model_dump_json(indent=2), encoding="utf-8")
    tmp.replace(paths.config_path)


def load_or_create_ipc_token(paths: RuntimePaths) -> str:
    """Load or generate a 256-bit local IPC bearer token with restricted permissions."""
    paths.ensure_directories()
    if paths.token_path.exists():
        token = paths.token_path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token

    token = secrets.token_urlsafe(48)
    paths.token_path.write_text(token, encoding="utf-8")
    _restrict_file_to_current_user(paths.token_path)
    return token


def _restrict_file_to_current_user(file_path: Path) -> None:
    """Restrict NTFS ACLs on sensitive files (like ipc.token) to current user & SYSTEM."""
    if os.name != "nt":
        try:
            os.chmod(file_path, 0o600)
        except OSError:
            pass
        return
    try:
        import subprocess

        username = os.environ.get("USERNAME", "")
        if not username:
            return
        subprocess.run(
            [
                "icacls",
                str(file_path),
                "/inheritance:r",
                "/grant:r",
                f"{username}:(R,W)",
                "SYSTEM:(F)",
            ],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except Exception:
        pass
