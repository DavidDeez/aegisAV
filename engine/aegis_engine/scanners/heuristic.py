"""Layer 3: Heuristic analysis for scripts, PowerShell obfuscation, and risky execution locations."""

from __future__ import annotations

import re
from pathlib import Path

from aegis_engine.models import EvidenceItem
from aegis_engine.scanners.base import LayerResult, ScanContext, ScannerPlugin

SCRIPT_EXTENSIONS = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta"}
EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".com", ".pif", ".cpl"}

DOUBLE_EXT_PATTERN = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|zip)\.(exe|scr|bat|cmd|vbs|js|ps1|hta)$",
    re.IGNORECASE,
)

SCRIPT_RULES: list[tuple[str, re.Pattern[str], str, int, float]] = [
    (
        "heur_ps_encoded_hidden",
        re.compile(r"powershell.*(-w(indowstyle)?\s+hidden|-nop).*( -e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,})", re.IGNORECASE | re.DOTALL),
        "Obfuscated hidden PowerShell encoded command execution",
        55,
        0.82,
    ),
    (
        "heur_ps_iex_webclient",
        re.compile(r"(Invoke-Expression|IEX)\s*\(.*(DownloadString|DownloadData|WebClient|Invoke-WebRequest)", re.IGNORECASE | re.DOTALL),
        "PowerShell in-memory download and execution cradle",
        60,
        0.85,
    ),
    (
        "heur_ps_defender_tamper",
        re.compile(r"(Set-MpPreference|Add-MpPreference).*(-DisableRealtimeMonitoring|-ExclusionPath)", re.IGNORECASE),
        "Script attempts to weaken Windows Defender protections",
        70,
        0.9,
    ),
    (
        "heur_persistence_reg_run",
        re.compile(r"(reg\s+add|New-ItemProperty|Set-ItemProperty).*\\CurrentVersion\\Run", re.IGNORECASE),
        "Script creates Windows Registry Run persistence entry",
        40,
        0.7,
    ),
    (
        "heur_schtasks_create",
        re.compile(r"schtasks(\.exe)?\s+/create\s+", re.IGNORECASE),
        "Script registers a Windows Scheduled Task",
        30,
        0.6,
    ),
    (
        "heur_base64_blob_script",
        re.compile(r"[A-Za-z0-9+/]{300,}={0,2}"),
        "Script contains large Base64-encoded payload block",
        25,
        0.55,
    ),
]


class HeuristicScanner(ScannerPlugin):
    name = "heuristic"
    layer = "heuristic"

    def scan(self, ctx: ScanContext) -> LayerResult:
        result = LayerResult(source=self.name)
        filename = ctx.file_path.name
        path_lower = str(ctx.file_path).lower()

        # 1. Masquerading double extension (e.g. invoice.pdf.exe)
        if DOUBLE_EXT_PATTERN.search(filename):
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="heur_double_extension_masquerade",
                    description=f"Filename '{filename}' uses a masquerading double extension",
                    severity_points=50,
                    confidence=0.85,
                    details={"filename": filename},
                )
            )

        # 2. Executable placed directly in Startup folder
        if ctx.extension in (EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS):
            if r"\start menu\programs\startup" in path_lower:
                result.evidence.append(
                    EvidenceItem(
                        source=self.name,
                        rule_id="heur_startup_folder_executable",
                        description="Executable or script located directly in Windows Startup folder",
                        severity_points=25,
                        confidence=0.6,
                        details={"location": str(ctx.file_path.parent)},
                    )
                )

        # 3. Script content heuristics
        if ctx.is_script and 0 < ctx.file_size <= 2 * 1024 * 1024:
            try:
                text = ctx.file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return result

            for rule_id, pattern, desc, pts, conf in SCRIPT_RULES:
                if pattern.search(text):
                    result.evidence.append(
                        EvidenceItem(
                            source=self.name,
                            rule_id=rule_id,
                            description=desc,
                            severity_points=pts,
                            confidence=conf,
                            details={"extension": ctx.extension},
                        )
                    )
                    if result.threat_name is None and pts >= 55:
                        result.threat_name = f"Heuristic.Script.{rule_id}"

        return result
