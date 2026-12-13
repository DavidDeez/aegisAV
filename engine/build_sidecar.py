"""Build standalone aegis-engine sidecar for Tauri 2 across Windows, macOS, and Linux.

Automatically selects the exact Rust/Tauri target triple for the host OS/architecture:
  - Windows x64:        aegis-engine-x86_64-pc-windows-msvc.exe
  - macOS Apple Silicon: aegis-engine-aarch64-apple-darwin
  - macOS Intel:        aegis-engine-x86_64-apple-darwin
  - Linux x64:          aegis-engine-x86_64-unknown-linux-gnu
  - Linux arm64:        aegis-engine-aarch64-unknown-linux-gnu
"""

from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = ROOT / "engine"
BINARIES_DIR = ROOT / "ui" / "src-tauri" / "binaries"


def detect_target_triple() -> tuple[str, str]:
    """Return (target_triple, exe_suffix)."""
    override = os.environ.get("TAURI_TARGET_TRIPLE")
    system = platform.system().lower()
    machine = platform.machine().lower()
    ext = ".exe" if system == "windows" else ""
    if override:
        return override, ext

    if system == "windows":
        arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
        return f"{arch}-pc-windows-msvc", ".exe"
    if system == "darwin":
        arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
        return f"{arch}-apple-darwin", ""
    if system == "linux":
        arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
        return f"{arch}-unknown-linux-gnu", ""
    raise RuntimeError(f"Unsupported build platform: {system}/{machine}")


def build() -> Path:
    triple, ext = detect_target_triple()
    sidecar_stem = f"aegis-engine-{triple}"
    BINARIES_DIR.mkdir(parents=True, exist_ok=True)
    dist_dir = ENGINE_DIR / "dist_sidecar"
    build_dir = ENGINE_DIR / "build_sidecar"
    sep = os.pathsep  # ';' on Windows, ':' on macOS/Linux

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        sidecar_stem,
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(build_dir),
        "--specpath",
        str(build_dir),
        "--add-data",
        f"{ENGINE_DIR / 'rules'}{sep}rules",
        "--add-data",
        f"{ENGINE_DIR / 'data'}{sep}data",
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
        "--hidden-import",
        "yaml",
        str(ENGINE_DIR / "aegis_engine" / "entrypoint.py"),
    ]

    print(f"[AEGIS] Building standalone sidecar for {triple}...")
    subprocess.run(cmd, cwd=str(ENGINE_DIR), check=True)

    built_bin = dist_dir / f"{sidecar_stem}{ext}"
    if not built_bin.is_file():
        raise FileNotFoundError(f"Expected built sidecar not found: {built_bin}")

    dest_bin = BINARIES_DIR / f"{sidecar_stem}{ext}"
    shutil.copy2(built_bin, dest_bin)
    if ext == "":
        dest_bin.chmod(dest_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"[AEGIS] Sidecar ready: {dest_bin} ({dest_bin.stat().st_size / (1024 * 1024):.1f} MB)")
    return dest_bin


if __name__ == "__main__":
    build()
