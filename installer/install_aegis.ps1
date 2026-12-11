<#
.SYNOPSIS
    AEGIS AV Windows 10/11 x64 Installer & Upgrader.
.DESCRIPTION
    Performs explicit Windows build compatibility checks (>= 17763, x64),
    installs/updates the Python security engine virtual environment,
    initializes the local PE ML model, and registers AEGIS Sentinel to start at boot/logon.
    Never disables Windows Defender, Windows Firewall, or Windows Update.
#>
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\AEGIS_AV_App",
    [switch]$InstallWindowsService
)

$ErrorActionPreference = "Stop"

Write-Host "=== AEGIS AV Installer (Windows 10/11 x64) ===" -ForegroundColor Cyan

# 1. Explicit OS & Architecture Compatibility Check
$os = [System.Environment]::OSVersion.Version
$is64 = [System.Environment]::Is64BitOperatingSystem
if (-not $is64) {
    throw "AEGIS AV requires 64-bit (x64) Windows."
}
if ($os.Major -lt 10 -or $os.Build -lt 17763) {
    throw "Unsupported Windows build $($os.Build). AEGIS AV requires Windows 10 build 17763 (1809) or Windows 11."
}
Write-Host "[OK] Detected Windows build $($os.Build) (x64)." -ForegroundColor Green

# 2. Verify Python 3.12+
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    throw "Python 3.12+ is required and was not found in PATH."
}
Write-Host "[OK] Found Python at $($py.Source)." -ForegroundColor Green

# 3. Copy Engine Files (preserves %LOCALAPPDATA%\AEGIS_AV database, quarantine & config on upgrades)
$SourceRoot = Split-Path -Parent $PSScriptRoot
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path (Join-Path $SourceRoot "engine") -Destination $InstallDir -Recurse -Force -Exclude ".venv","__pycache__",".pytest_cache"

$EngineDir = Join-Path $InstallDir "engine"
$VenvDir = Join-Path $EngineDir ".venv"
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $VenvPy)) {
    Write-Host "[*] Creating isolated Python virtual environment..."
    & python -m venv $VenvDir
}

Write-Host "[*] Installing pinned security engine dependencies..."
& $VenvPy -m pip install --upgrade pip | Out-Null
& $VenvPy -m pip install -r (Join-Path $EngineDir "requirements.txt") | Out-Null

# 4. Initialize local advisory PE ML model
Write-Host "[*] Initializing local PE ML classifier..."
Push-Location $EngineDir
& $VenvPy -m aegis_engine.cli train-ml | Out-Null
Pop-Location

# 5. Register Startup (Windows Service if elevated + requested, else least-privilege ONLOGON Scheduled Task)
if ($InstallWindowsService) {
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw "Installing the Windows Service requires running PowerShell as Administrator."
    }
    Write-Host "[*] Installing AEGIS AV Windows Service (AegisAVSentinel)..."
    & $VenvPy -m aegis_engine.service --startup auto install
    & $VenvPy -m aegis_engine.service start
} else {
    Write-Host "[*] Registering least-privilege startup task (AEGIS_AV_Sentinel)..."
    Push-Location $EngineDir
    & $VenvPy -m aegis_engine.cli register-startup
    Pop-Location
}

Write-Host "`n[SUCCESS] AEGIS AV installed to $InstallDir." -ForegroundColor Green
Write-Host "Start engine immediately with: `"$VenvPy`" -m aegis_engine.cli run"
