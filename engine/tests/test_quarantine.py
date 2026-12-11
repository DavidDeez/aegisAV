"""Tests for secure quarantine, restoration, deletion, and system-file guardrails."""

from pathlib import Path
import pytest

from aegis_engine.crypto_utils import sha256_bytes
from aegis_engine.database import AegisDatabase
from aegis_engine.quarantine import VAULT_MAGIC, QuarantineManager


def test_quarantine_and_restore_roundtrip(tmp_path: Path):
    db = AegisDatabase(tmp_path / "aegis.db")
    qm = QuarantineManager(tmp_path / "vault", db)
    try:
        sample = tmp_path / "suspect.bin"
        original_content = b"HARMLESS_QUARANTINE_TEST_PAYLOAD_1234567890"
        sample.write_bytes(original_content)
        expected_hash = sha256_bytes(original_content)

        rec = qm.quarantine_file(
            sample,
            threat_name="Test.Quarantine.Sample",
            detection_source="hash_db",
            detection_reason="Unit test quarantine",
            risk_score=95,
        )
        assert not sample.exists()
        vault_file = Path(rec.vault_path)
        assert vault_file.exists()
        vault_bytes = vault_file.read_bytes()
        assert vault_bytes.startswith(VAULT_MAGIC)
        assert original_content not in vault_bytes  # payload is neutered/obfuscated
        assert rec.sha256 == expected_hash

        # Restoration without explicit confirmation must fail
        with pytest.raises(ValueError):
            qm.restore_file(rec.quarantine_id, confirm=False)

        # Restore with explicit confirmation restores exact bytes
        restored_path = qm.restore_file(rec.quarantine_id, confirm=True)
        assert restored_path == sample.resolve()
        assert restored_path.read_bytes() == original_content
        assert not vault_file.exists()

        updated = db.get_quarantine(rec.quarantine_id)
        assert updated is not None and updated.status == "restored"
    finally:
        db.close()


def test_quarantine_permanent_delete(tmp_path: Path):
    db = AegisDatabase(tmp_path / "aegis.db")
    qm = QuarantineManager(tmp_path / "vault", db)
    try:
        sample = tmp_path / "delete_me.bin"
        sample.write_bytes(b"DELETE_TEST")
        rec = qm.quarantine_file(sample, "Test.Delete", "yara", "Test", 90)
        assert Path(rec.vault_path).exists()

        with pytest.raises(ValueError):
            qm.delete_permanently(rec.quarantine_id, confirm=False)

        assert qm.delete_permanently(rec.quarantine_id, confirm=True) is True
        assert not Path(rec.vault_path).exists()
        assert db.get_quarantine(rec.quarantine_id).status == "deleted"
    finally:
        db.close()


def test_quarantine_refuses_protected_windows_system_file(tmp_path: Path):
    db = AegisDatabase(tmp_path / "aegis.db")
    qm = QuarantineManager(tmp_path / "vault", db)
    try:
        notepad = Path(r"C:\Windows\System32\notepad.exe")
        if notepad.exists():
            with pytest.raises(PermissionError):
                qm.quarantine_file(notepad, "FalsePositive", "test", "Should be blocked", 90)
    finally:
        db.close()
