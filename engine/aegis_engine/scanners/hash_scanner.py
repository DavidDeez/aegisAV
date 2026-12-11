"""Layer 1: SHA-256 threat hash database and standard EICAR signature scanner."""

from __future__ import annotations

from aegis_engine.database import AegisDatabase
from aegis_engine.models import EvidenceItem
from aegis_engine.scanners.base import LayerResult, ScanContext, ScannerPlugin

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class HashScanner(ScannerPlugin):
    name = "hash_db"
    layer = "signature"

    def __init__(self, db: AegisDatabase) -> None:
        self.db = db

    def scan(self, ctx: ScanContext) -> LayerResult:
        result = LayerResult(source=self.name)

        # 1. Exact SHA-256 lookup against local threat intelligence database
        if ctx.sha256:
            ioc = self.db.lookup_ioc("sha256", ctx.sha256)
            if ioc:
                threat_name = ioc["threat_name"]
                result.threat_name = threat_name
                result.deterministic_confirmed = True
                result.evidence.append(
                    EvidenceItem(
                        source=self.name,
                        rule_id=f"sha256:{ctx.sha256[:16]}",
                        description=f"Matched known threat SHA-256 hash ({threat_name}) from {ioc['source']}",
                        severity_points=100,
                        confidence=1.0,
                        details={"sha256": ctx.sha256, "ioc_source": ioc["source"]},
                    )
                )
                return result

        # 2. Direct EICAR byte signature check (handles trailing whitespace/newlines)
        if ctx.file_size <= 1024 and EICAR_SIGNATURE in ctx.head_bytes:
            result.threat_name = "EICAR-Test-File"
            result.deterministic_confirmed = True
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="eicar_standard_signature",
                    description="Matched standard EICAR anti-malware test string",
                    severity_points=100,
                    confidence=1.0,
                    details={"standard": "EICAR"},
                )
            )
        return result
