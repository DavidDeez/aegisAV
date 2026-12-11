<#
.SYNOPSIS
    AEGIS AV Clean Uninstaller.
.DESCRIPTION
    Stops AEGIS Sentinel, unregisters the logon Scheduled Task or Windows Service,
    and optionally removes application files. Preserves quarantine & audit logs unless -PurgeData is passed.
#>
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\AEGIS_AV_App",
    [switch]$PurgeData
)

$ErrorActionPreference = "Continue"

Write-Host "=== AEGIS AV Uninstaller ===" -ForegroundColor Yellow

# 1. Remove Scheduled Task if present
schtasks /Delete /TN "AEGIS_AV_Sentinel" /F 2>$null | Out-Null

# 2. Stop & Remove Windows Service if present
$svc = Get-Service -Name "AegisAVSentinel" -ErrorAction SilentlyContinue
if ($svc) {
    Stop-Service -Name "AegisAVSentinel" -Force -ErrorAction SilentlyContinue
    sc.exe delete "AegisAVSentinel" | Out-Null
}

# 3. Remove installed application directory
if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
    Write-Host "[OK] Removed application directory: $InstallDir" -ForegroundColor Green
}

# 4. Data directory (quarantine, SQLite DB, audit logs)
$DataDir = "$env:LOCALAPPDATA\AEGIS_AV"
if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Path $DataDir -Recurse -Force
    Write-Host "[OK] Purged data directory: $DataDir" -ForegroundColor Green
} elseif (Test-Path $DataDir) {
    Write-Host "[INFO] Preserved quarantine, audit logs, and config at $DataDir (use -PurgeData to remove)." -ForegroundColor Cyan
}

Write-Host "AEGIS AV uninstallation complete." -ForegroundColor Green
