"""Local Threat Intelligence Manager with offline support and integrity-verified package imports."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from aegis_engine.config import RuntimePaths
from aegis_engine.database import AegisDatabase
from aegis_engine.models import utc_now_iso


class ThreatIntelManager:
    """Manages local hash, domain, IP, and YARA threat intelligence.

    Never executes downloaded or imported threat intelligence packages as code.
    """

    def __init__(self, paths: RuntimePaths, db: AegisDatabase) -> None:
        self.paths = paths
        self.db = db
        self.suspicious_ransom_extensions: set[str] = set()
        self.last_updated_at: str | None = None
        self.version: str = "0.0.0"
        self.load_seed_database()

    def load_seed_database(self) -> dict[str, Any]:
        """Load built-in offline seed threat intelligence into SQLite."""
        seed_path = self.paths.builtin_ti_seed
        if not seed_path.exists():
            return {"loaded": False, "reason": "seed_file_missing"}

        data = json.loads(seed_path.read_text(encoding="utf-8"))
        return self._ingest_payload(data, source_label="builtin_seed")

    def import_verified_package(
        self,
        package_path: str | Path,
        expected_sha256: str,
    ) -> dict[str, Any]:
        """Import a local JSON threat intelligence bundle after verifying its SHA-256 digest."""
        p = Path(package_path).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Threat intelligence package not found: {p}")

        raw = p.read_bytes()
        actual_hash = hashlib.sha256(raw).hexdigest().lower()
        if actual_hash != expected_sha256.strip().lower():
            self.db.append_audit(
                "threat_intel",
                "import_package",
                "rejected_hash_mismatch",
                target=str(p),
                details={"expected": expected_sha256, "actual": actual_hash},
            )
            raise ValueError(
                f"Package integrity verification failed: expected {expected_sha256}, got {actual_hash}"
            )

        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid threat intelligence package structure.")

        result = self._ingest_payload(data, source_label=f"verified_pkg:{p.name}")
        self.db.append_audit(
            "threat_intel",
            "import_package",
            "success",
            target=str(p),
            details={"sha256": actual_hash, **result},
        )
        return result

    def _ingest_payload(self, data: dict[str, Any], source_label: str) -> dict[str, Any]:
        hashes_added = 0
        domains_added = 0
        ips_added = 0

        for item in data.get("hashes", []):
            val = str(item.get("sha256", "")).strip().lower()
            if len(val) == 64:
                self.db.upsert_ioc(
                    "sha256",
                    val,
                    str(item.get("threat_name", "Unknown.Malware")),
                    str(item.get("severity", "CONFIRMED MALICIOUS")),
                    str(item.get("source", source_label)),
                )
                hashes_added += 1

        for item in data.get("domains", []):
            val = str(item.get("domain", "")).strip().lower()
            if val:
                self.db.upsert_ioc(
                    "domain",
                    val,
                    str(item.get("threat_name", "Malicious.Domain")),
                    str(item.get("severity", "HIGH RISK")),
                    str(item.get("source", source_label)),
                )
                domains_added += 1

        for item in data.get("ips", []):
            val = str(item.get("ip", "")).strip()
            if val:
                self.db.upsert_ioc(
                    "ip",
                    val,
                    str(item.get("threat_name", "Malicious.IP")),
                    str(item.get("severity", "HIGH RISK")),
                    str(item.get("source", source_label)),
                )
                ips_added += 1

        for ext in data.get("suspicious_ransom_extensions", []):
            if isinstance(ext, str) and ext.startswith("."):
                self.suspicious_ransom_extensions.add(ext.lower())

        self.version = str(data.get("version", self.version))
        self.last_updated_at = utc_now_iso()
        return {
            "loaded": True,
            "version": self.version,
            "hashes_added": hashes_added,
            "domains_added": domains_added,
            "ips_added": ips_added,
            "ransom_extensions": len(self.suspicious_ransom_extensions),
        }

    def get_summary(self, yara_files: list[str] | None = None, clamav_available: bool = False) -> dict[str, Any]:
        return {
            "version": self.version,
            "last_updated_at": self.last_updated_at,
            "offline_ready": True,
            "ioc_counts": self.db.count_iocs(),
            "ransom_extension_count": len(self.suspicious_ransom_extensions),
            "yara_rule_files": yara_files or [],
            "clamav_available": clamav_available,
        }
