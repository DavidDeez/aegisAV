# AEGIS AV — Troubleshooting Guide

## 1. Windows Defender shows `Stopped` or `0x800106ba`

**Cause:** Another third-party antivirus is active on the Windows machine, or `WinDefend` has been stopped by Group Policy.
**Behavior:** AEGIS AV will honestly report `DEGRADED` status and will **not** attempt to force-modify Windows Security Center or disable any installed antivirus. AEGIS continues providing its own Hash, YARA, Static PE, Heuristic, Behavioral, Ransomware, Process, Persistence, and Network layers.

## 2. Firewall IP blocking returns "Access Denied" or "Elevation Required"

**Cause:** AEGIS runs with least-privilege permissions by default. Adding/removing `netsh advfirewall` rules requires Administrator privileges.
**Fix:** Run the specific operation from an elevated session or install AEGIS as a Windows Service (`install_aegis.ps1 -InstallWindowsService`).

## 3. EICAR test file returns `Permission denied` during testing

**Cause:** An existing third-party antivirus on the host intercepted and locked the EICAR test file before AEGIS could read it.
**Fix:** Use the harmless AEGIS self-test marker (`AEGIS-AV-HARMLESS-TEST-MARKER-V1`) to verify end-to-end Hash + YARA + Quarantine + Restore functionality without conflicting with another AV.

## 4. Dashboard shows "Local Engine Authentication Required"

**Cause:** Either the engine is not running on `127.0.0.1:17842`, or you are viewing the UI in a regular web browser instead of Tauri.
**Fix:** Start the engine (`python -m aegis_engine.cli run`) and either launch via Tauri (`npm run tauri dev`) or paste the token from `%LOCALAPPDATA%\AEGIS_AV\ipc.token`.

## 5. Offline Operation

AEGIS AV is fully offline-capable. All Hash IOCs, YARA rules, static PE analysis, heuristics, behavioral monitors, ML scoring, quarantine, and SQLite audit logging operate with zero internet connectivity.
