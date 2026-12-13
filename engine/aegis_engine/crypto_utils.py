"""Cryptographic utilities, entropy calculation, and safe path validation."""

from __future__ import annotations

import hashlib
import math
import os
from collections import Counter
from pathlib import Path

# Directories that AEGIS must NEVER automatically delete or quarantine files from
PROTECTED_SYSTEM_ROOTS = (
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\windows\winsxs",
    r"c:\windows\boot",
    r"c:\windows\explorer.exe",
    "/system",
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/boot",
    "/lib",
    "/lib64",
)


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 hex digest of a file using streaming reads."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0 bits per byte)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def file_entropy(path: str | Path, max_bytes: int = 256 * 1024) -> float:
    """Compute Shannon entropy over up to max_bytes of a file."""
    with open(path, "rb") as f:
        data = f.read(max_bytes)
    return shannon_entropy(data)


def is_protected_system_path(path: str | Path) -> bool:
    """Return True if path resides inside critical Windows OS directories."""
    try:
        resolved = str(Path(path).resolve()).lower()
    except Exception:
        resolved = str(path).lower()
    for root in PROTECTED_SYSTEM_ROOTS:
        if resolved == root or resolved.startswith(root + os.sep):
            return True
    return False


def safe_resolve_within(base_dir: Path, untrusted_subpath: str) -> Path:
    """Resolve a path strictly inside base_dir, rejecting path traversal."""
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / untrusted_subpath).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError(f"Path traversal blocked: {untrusted_subpath!r}") from exc
    return candidate


def validate_scan_path(raw_path: str) -> Path:
    """Validate and resolve a user-supplied scan path."""
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid path: empty or contains null byte.")
    p = Path(raw_path).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"Path does not exist: {p}")
    return p
