"""Layer 1: Optional ClamAV on-demand scanner integration (clamdscan / clamscan)."""

from __future__ import annotations

import subprocess

from aegis_engine.compat import find_clamav_binary
from aegis_engine.models import EvidenceItem
from aegis_engine.scanners.base import LayerResult, ScanContext, ScannerPlugin


class ClamAVScanner(ScannerPlugin):
    name = "clamav"
    layer = "signature"

    def __init__(self, binary_path: str | None = None) -> None:
        self.binary_path = binary_path or find_clamav_binary()

    @property
    def available(self) -> bool:
        return self.binary_path is not None

    def scan(self, ctx: ScanContext) -> LayerResult:
        result = LayerResult(source=self.name)
        if not self.available or not self.binary_path:
            return result

        try:
            proc = subprocess.run(
                [self.binary_path, "--no-summary", str(ctx.file_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            # ClamAV exit code 1 = virus found, 0 = clean, 2 = error
            if proc.returncode == 1:
                line = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
                sig_name = "ClamAV.Malware"
                if ":" in line:
                    rhs = line.rsplit(":", 1)[1].strip()
                    sig_name = rhs.replace(" FOUND", "").strip() or sig_name
                result.threat_name = sig_name
                result.deterministic_confirmed = True
                result.evidence.append(
                    EvidenceItem(
                        source=self.name,
                        rule_id=sig_name,
                        description=f"ClamAV detected signature '{sig_name}'",
                        severity_points=100,
                        confidence=0.98,
                        details={"raw_output": line},
                    )
                )
        except Exception:
            pass
        return result
