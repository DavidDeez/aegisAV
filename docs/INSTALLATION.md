# AEGIS AV — Installation Guide (Windows 10 & Windows 11 x64)

## Requirements

- **OS:** Windows 10 (build 17763 / 1809 or newer) or Windows 11, **64-bit (x64)**
- **Python:** Python 3.12 or 3.13 (64-bit)
- **Optional (Desktop UI build):** Node.js 20+, Rust 1.80+, WebView2 Runtime
- **Optional (Additional AV signatures):** ClamAV for Windows (`clamscan.exe` / `clamdscan.exe`)

## Quick Install (Recommended Least-Privilege Mode)

Open PowerShell in the AEGIS AV repository root and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\install_aegis.ps1
```

This script:
1. Verifies Windows 10/11 x64 compatibility.
2. Creates an isolated virtual environment under `%LOCALAPPDATA%\AEGIS_AV_App\engine\.venv`.
3. Installs pinned dependencies from `engine/requirements.txt`.
4. Initializes the local PE ML classifier.
5. Registers a least-privilege logon task (`AEGIS_AV_Sentinel`) so AEGIS starts automatically at boot/logon.

## Installing as a Windows Service (Optional, Elevated)

To run AEGIS as a genuine Windows Service (`AegisAVSentinel`) before user logon, run an **Administrator** PowerShell window:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\install_aegis.ps1 -InstallWindowsService
```

## Running the Desktop Console

1. Start the engine (if not already running as a service):
   ```powershell
   .\engine\.venv\Scripts\python.exe -m aegis_engine.cli run
   ```
2. Launch the Tauri desktop app (or Vite preview):
   ```powershell
   cd ui
   npm run tauri dev
   # or browser preview: npm run dev (paste token from %LOCALAPPDATA%\AEGIS_AV\ipc.token)
   ```

## Uninstalling

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\uninstall_aegis.ps1
```
Pass `-PurgeData` if you also want to delete quarantine items, SQLite records, and audit logs.
