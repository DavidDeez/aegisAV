"""Build standalone aegis-engine.exe sidecar for Tauri 2 using PyInstaller.

Produces:
  ui/src-tauri/binaries/aegis-engine-x86_64-pc-windows-msvc.exe
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = ROOT / "engine"
BINARIES_DIR = ROOT / "ui" / "src-tauri" / "binaries"
SIDECAR_NAME = "aegis-engine-x86_64-pc-windows-msvc"


def build() -> Path:
    BINARIES_DIR.mkdir(parents=True, exist_ok=True)
    dist_dir = ENGINE_DIR / "dist_sidecar"
    build_dir = ENGINE_DIR / "build_sidecar"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        SIDECAR_NAME,
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(build_dir),
        "--specpath",
        str(build_dir),
        "--add-data",
        f"{ENGINE_DIR / 'rules'};rules",
        "--add-data",
        f"{ENGINE_DIR / 'data'};data",
        "--hidden-import",
        "uvicorn.logging",
        "--hidden-import",
        "uvicorn.loops.auto",
        "--hidden-import",
        "uvicorn.protocols.http.auto",
        "--hidden-import",
        "uvicorn.protocols.websockets.auto",
        "--hidden-import",
        "uvicorn.lifespan.on",
        "--hidden-import",
        "sklearn.ensemble._gb",
        "--hidden-import",
        "sklearn.tree._classes",
        "--hidden-import",
        "yara",
        str(ENGINE_DIR / "aegis_engine" / "entrypoint.py"),
    ]

    print("[AEGIS] Building standalone sidecar:", " ".join(cmd))
    subprocess.run(cmd, cwd=str(ENGINE_DIR), check=True)

    built_exe = dist_dir / f"{SIDECAR_NAME}.exe"
    if not built_exe.is_file():
        raise FileNotFoundError(f"Expected built executable not found: {built_exe}")

    dest_exe = BINARIES_DIR / f"{SIDECAR_NAME}.exe"
    shutil.copy2(built_exe, dest_exe)
    print(f"[AEGIS] Sidecar ready: {dest_exe} ({dest_exe.stat().st_size / (1024 * 1024):.1f} MB)")
    return dest_exe


if __name__ == "__main__":
    build()
