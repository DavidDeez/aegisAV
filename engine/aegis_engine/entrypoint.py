"""Frozen-executable entrypoint for PyInstaller (aegis-engine.exe)."""

from __future__ import annotations

import multiprocessing
import sys

from aegis_engine.cli import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    # Default to 'run' when launched with no arguments (e.g., double-clicked or Tauri sidecar)
    argv = sys.argv[1:] if len(sys.argv) > 1 else ["run"]
    sys.exit(main(argv))
