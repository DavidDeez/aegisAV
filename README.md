# AEGIS AV — Autonomous Endpoint Guard and Intelligent Security Antivirus

A locally operated, offline-first Windows 10/11 (x64) antivirus and endpoint protection system built with Python, FastAPI, YARA, pefile, psutil, watchdog, SQLite, scikit-learn, and Tauri 2 + React + TypeScript.

## Key Features

- **AEGIS SENTINEL Autonomous Agent:** Continuous background monitoring with deterministic 5-tier risk classification (`CLEAN`, `INFORMATIONAL`, `SUSPICIOUS`, `HIGH RISK`, `CONFIRMED MALICIOUS`) and multi-stage event correlation.
- **Multi-Layer Detection Engine:**
  - Layer 1: Local SHA-256 threat hash DB, EICAR detection, compiled `yara-python` rules, and optional ClamAV (`clamscan` / `clamdscan`) integration.
  - Layer 2: Static PE analysis (`pefile` imports, section entropy, RWX/packing indicators, embedded strings, Authenticode presence).
  - Layer 3: Script & PowerShell obfuscation, LOLBin droppers, and double-extension heuristics.
  - Layer 4: Behavioral Ransomware Defence (sliding-window rapid modification, entropy spike, mass rename/delete), Process Ancestry Monitor, Persistence Baseline Inspector (Run/RunOnce, Startup, Scheduled Tasks, WMI), and Network Monitor with reversible Windows Firewall blocking.
  - Layer 5: Advisory local PE Machine Learning classifier (`scikit-learn`) — never independently triggers destructive actions.
- **Windows Defender Integration:** Inspects live Defender status (`Get-MpComputerStatus`, `WinDefend` service) and triggers supported `MpCmdRun.exe` scans without disabling Defender or adding exclusions.
- **Secure Quarantine Vault:** Neutered non-executable `AEGISQ01` containers with NTFS ACLs, SHA-256 verification, and explicit confirmation for restoration or permanent deletion.
- **Tamper-Evident Audit Logging:** SHA-256 hash-chained SQLite audit trail + Markdown/JSON security report export.
- **Desktop Console:** 10-view dark-mode Tauri 2 + React + Tailwind CSS + Recharts interface communicating over an authenticated loopback-only (`127.0.0.1:17842`) IPC API.

## Quick Start

### Option A: Standalone Windows `.exe` Installer (Zero Prerequisites)
Download `AEGIS AV_*_x64-setup.exe` from the [GitHub Releases](https://github.com/DavidDeez/aegisAV/releases) page (built automatically by `.github/workflows/release-windows.yml` on `v*` tags or manual workflow dispatch). It bundles both the Tauri desktop console and the standalone `aegis-engine.exe` sidecar — no Python, Node, or Git required on the target laptop.

To build the standalone `.exe` locally on Windows 10/11:
```powershell
cd engine
.\.venv\Scripts\python.exe -m pip install pyinstaller
.\.venv\Scripts\python.exe build_sidecar.py
cd ..\ui
npm ci
npm run tauri build
```

### Option B: Run from Source (Developer Mode)
#### 1. Run the Security Engine
```powershell
cd engine
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m aegis_engine.cli train-ml
.\.venv\Scripts\python.exe -m aegis_engine.cli run
```

### 2. Run the Automated Test Suite
```powershell
cd engine
.\.venv\Scripts\python.exe -m pytest -v
```

### 3. Launch the Desktop Console
```powershell
cd ui
npm install
npm run tauri dev
```

## Documentation
- [Security Architecture & Capability Matrix](docs/ARCHITECTURE.md)
- [Installation Guide](docs/INSTALLATION.md)
- [User Manual](docs/USER_MANUAL.md)
- [Troubleshooting Guide](docs/TROUBLESHOOTING.md)
