# AEGIS AV — Security Architecture & Honest Capability Matrix

## 1. System Overview

**AEGIS AV** (Autonomous Endpoint Guard and Intelligent Security Antivirus) is a locally operated, offline-first Windows 10/11 (x64) endpoint protection system composed of two privilege-separated components:

1. **AEGIS Security Engine & Sentinel Agent (`engine/aegis_engine/`)** — Python 3.12+ background service/daemon managing real-time monitoring, multi-layer scanning, event correlation, quarantine, Windows Defender integration, scheduled scans, and an authenticated local-only FastAPI IPC server (`127.0.0.1:17842`).
2. **AEGIS Desktop Console (`ui/`)** — Tauri 2 + React + TypeScript + Tailwind CSS desktop application that authenticates to the local IPC server using a 256-bit bearer token stored in an NTFS ACL-restricted file (`%LOCALAPPDATA%\AEGIS_AV\ipc.token`).

## 2. Multi-Layer Detection Pipeline

| Layer | Module | Implementation | Autonomous Remediation Authority |
| :--- | :--- | :--- | :--- |
| Layer 1 (Signatures) | `HashScanner` | Local SQLite SHA-256 IOC DB + EICAR signature | Deterministic (`CONFIRMED MALICIOUS`) |
| Layer 1 (YARA) | `YaraScanner` | `yara-python` compiled rules (`engine/rules/yara/`) | Deterministic when rule `severity="confirmed"` |
| Layer 1 (ClamAV) | `ClamAVScanner` | Invokes local `clamdscan` / `clamscan` if installed | Deterministic (`CONFIRMED MALICIOUS`) |
| Layer 2 (Static PE) | `StaticPEScanner` | `pefile` inspection: imports, section entropy, RWX, packers, strings, Authenticode dir | Risk scoring (`SUSPICIOUS` / `HIGH RISK`) |
| Layer 3 (Heuristic) | `HeuristicScanner` | PowerShell obfuscation, LOLBin droppers, double extensions, Startup executables | Risk scoring (`SUSPICIOUS` / `HIGH RISK`) |
| Layer 4 (Behavioral) | `RansomwareDefender`, `ProcessMonitor`, `PersistenceInspector`, `NetworkMonitor` | Sliding-window file entropy/rename/delete detection, parent-child ancestry, Run/Tasks/WMI baseline diff, socket-to-PID mapping | Containment for confirmed indicators; alerts + correlation for suspicious |
| Layer 5 (ML) | `MLPEClassifierScanner` | Local scikit-learn GradientBoosting PE classifier | **Advisory only** — capped at 35 pts; NEVER triggers autonomous deletion |
| OS Layer | `WindowsDefenderBridge` | `Get-MpComputerStatus`, `Get-Service WinDefend`, `MpCmdRun.exe` | Primary OS on-access protection layer |

## 3. Hard Security Invariants

- **Never disables Windows Defender, Windows Firewall, or Windows Update.**
- **Never adds Defender exclusions** to hide AEGIS files or create protection gaps.
- **Never deletes or quarantines protected Windows system files** (`C:\Windows\System32`, `SysWOW64`, `WinSxS`, `Boot`).
- **Never terminates critical Windows OS processes** (`System`, `csrss.exe`, `lsass.exe`, `services.exe`, `wininit.exe`, `explorer.exe`, `MsMpEng.exe`).
- **AI/ML never independently authorizes destructive operations.**
- **Tamper-evident audit log:** Every action in SQLite `audit_log` is SHA-256 hash-chained (`prev_hash -> entry_hash`) and verifiable on demand.

## 4. Honest Implementation Status Matrix

| Capability | Status | Notes |
| :--- | :--- | :--- |
| Windows 10/11 x64 compatibility check | **Implemented** | Enforces x64 and Windows build >= 17763 |
| SQLite WAL DB + Tamper-Evident Audit Chain | **Implemented** | Verified by automated tamper-detection tests |
| Hash + YARA + Static PE + Heuristic + ML Scanners | **Implemented** | Modular `ScannerPlugin` architecture |
| Optional ClamAV Integration | **Implemented (Optional)** | Automatically activates when `clamscan`/`clamdscan` is installed |
| Windows Defender Status & Scan Bridge | **Implemented** | Accurately reports `DEGRADED` if `WinDefend` is stopped |
| Quarantine Vault (Neutered Container + ACLs + Restore) | **Implemented** | `AEGISQ01` XOR-masked non-executable storage + SHA-256 integrity verify |
| Sentinel Agent + Multi-Stage Event Correlator | **Implemented** | Correlates file, process, persistence & network events into incidents |
| Ransomware Sliding-Window Defence + Recovery Playbook | **Implemented** | Never falsely claims automatic file decryption |
| Persistence Baseline (Run/RunOnce, Startup, Tasks, WMI) | **Implemented** | User-mode inspection; does NOT claim kernel DKOM rootkit detection |
| Network Monitor + Reversible Windows Firewall Blocking | **Implemented** | Firewall rule writes require on-demand Administrator elevation |
| Kernel-Mode Minifilter Pre-Execution Blocking | **Not Implemented (By Design)** | Explicitly deferred until a signed kernel driver exists; relies on Defender |
| Browser Extension Deep Inspection | **Partially Implemented** | Filesystem/persistence hooks active; browser-specific manifest parser planned |
