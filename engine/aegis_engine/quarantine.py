"""Secure Quarantine Manager for AEGIS AV.

Features:
- Neuters quarantined files in a non-executable container format (AEGISQ01 header + XOR mask)
  so ordinary Windows applications cannot execute them.
- Refuses to quarantine critical Windows OS files.
- Restricts NTFS ACLs on the quarantine vault.
- Preserves original filename, path, SHA-256, detection reason, and timestamps in SQLite.
- Requires explicit confirmation for restoration or permanent deletion.
- Verifies SHA-256 integrity on restoration.
"""

from __future__ import annotations

import os
import subprocess
import uuid
from pathlib import Path

from aegis_engine.crypto_utils import is_protected_system_path, sha256_bytes, sha256_file
from aegis_engine.database import AegisDatabase
from aegis_engine.models import QuarantineRecord, utc_now_iso

VAULT_MAGIC = b"AEGISQ01"
XOR_KEY = bytes([0xA7, 0x3C, 0x5E, 0x91, 0x2B, 0xD4, 0x6F, 0x18])


def _xor_transform(data: bytes) -> bytes:
    key_len = len(XOR_KEY)
    return bytes(b ^ XOR_KEY[i % key_len] for i, b in enumerate(data))


class QuarantineManager:
    """Manages safe isolation, restoration, and permanent deletion of confirmed threats."""

    def __init__(self, vault_dir: Path, db: AegisDatabase) -> None:
        self.vault_dir = vault_dir.resolve()
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.db = db
        self._harden_vault_acls()

    def _harden_vault_acls(self) -> None:
        if os.name != "nt":
            return
        try:
            username = os.environ.get("USERNAME", "")
            if not username:
                return
            subprocess.run(
                [
                    "icacls",
                    str(self.vault_dir),
                    "/inheritance:r",
                    "/grant:r",
                    f"{username}:(OI)(CI)(R,W,D)",
                    "SYSTEM:(OI)(CI)(F)",
                ],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except Exception:
            pass

    def quarantine_file(
        self,
        file_path: str | Path,
        threat_name: str,
        detection_source: str,
        detection_reason: str,
        risk_score: int,
        actor: str = "sentinel",
    ) -> QuarantineRecord:
        p = Path(file_path).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Cannot quarantine missing file: {p}")

        if is_protected_system_path(p):
            self.db.append_audit(
                actor,
                "quarantine_blocked_system_file",
                "denied",
                target=str(p),
                details={"reason": "protected_windows_system_path"},
            )
            raise PermissionError(f"Refusing to quarantine protected Windows system file: {p}")

        digest = sha256_file(p)
        raw_bytes = p.read_bytes()
        file_size = len(raw_bytes)

        qid = str(uuid.uuid4())
        vault_path = self.vault_dir / f"{qid}.aegisq"
        tmp_vault = self.vault_dir / f"{qid}.aegisq.tmp"

        # Write neutered container atomically before removing original
        encoded = VAULT_MAGIC + _xor_transform(raw_bytes)
        tmp_vault.write_bytes(encoded)
        tmp_vault.replace(vault_path)

        # Verify vault file exists before removing source
        if not vault_path.exists():
            raise IOError("Failed to persist quarantined container.")

        # Retry briefly on Windows if another scanner/indexer momentarily holds a read handle
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                p.unlink()
                last_err = None
                break
            except OSError as exc:
                last_err = exc
                if attempt < 4:
                    import time
                    time.sleep(0.15)
        if last_err is not None:
            # Roll back vault file if we could not remove the original
            vault_path.unlink(missing_ok=True)
            raise IOError(f"Failed to remove original file during quarantine: {last_err}") from last_err

        record = QuarantineRecord(
            quarantine_id=qid,
            original_path=str(p),
            original_filename=p.name,
            vault_path=str(vault_path),
            sha256=digest,
            file_size=file_size,
            threat_name=threat_name,
            detection_source=detection_source,
            detection_reason=detection_reason,
            risk_score=risk_score,
            quarantined_at=utc_now_iso(),
            status="quarantined",
        )
        self.db.insert_quarantine(record)
        self.db.append_audit(
            actor,
            "quarantine_file",
            "success",
            target=str(p),
            details={"quarantine_id": qid, "sha256": digest, "threat_name": threat_name},
        )
        return record

    def restore_file(
        self,
        quarantine_id: str,
        confirm: bool = False,
        restore_to: str | Path | None = None,
        actor: str = "user",
    ) -> Path:
        if not confirm:
            raise ValueError("Explicit user confirmation (confirm=True) is required to restore a quarantined file.")

        record = self.db.get_quarantine(quarantine_id)
        if not record:
            raise KeyError(f"Quarantine record not found: {quarantine_id}")
        if record.status != "quarantined":
            raise ValueError(f"Quarantine item {quarantine_id} is not active (status={record.status}).")

        vault_path = Path(record.vault_path)
        if not vault_path.is_file():
            raise FileNotFoundError(f"Quarantine vault payload missing: {vault_path}")

        container = vault_path.read_bytes()
        if not container.startswith(VAULT_MAGIC):
            raise ValueError("Quarantine vault container integrity header invalid.")

        restored_bytes = _xor_transform(container[len(VAULT_MAGIC) :])
        actual_sha256 = sha256_bytes(restored_bytes)
        if actual_sha256 != record.sha256:
            raise ValueError(
                f"Quarantine integrity check failed: expected {record.sha256}, got {actual_sha256}."
            )

        dest = Path(restore_to).resolve() if restore_to else Path(record.original_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(restored_bytes)
        vault_path.unlink(missing_ok=True)

        self.db.update_quarantine_status(quarantine_id, "restored", restored_at=utc_now_iso())
        self.db.append_audit(
            actor,
            "restore_quarantined_file",
            "success",
            target=str(dest),
            details={"quarantine_id": quarantine_id, "sha256": actual_sha256},
        )
        return dest

    def delete_permanently(
        self,
        quarantine_id: str,
        confirm: bool = False,
        actor: str = "user",
    ) -> bool:
        if not confirm:
            raise ValueError("Explicit user confirmation (confirm=True) is required for permanent deletion.")

        record = self.db.get_quarantine(quarantine_id)
        if not record:
            raise KeyError(f"Quarantine record not found: {quarantine_id}")

        vault_path = Path(record.vault_path)
        if vault_path.exists():
            vault_path.unlink(missing_ok=True)

        self.db.update_quarantine_status(quarantine_id, "deleted", deleted_at=utc_now_iso())
        self.db.append_audit(
            actor,
            "delete_quarantined_file",
            "success",
            target=record.original_path,
            details={"quarantine_id": quarantine_id, "sha256": record.sha256},
        )
        return True
