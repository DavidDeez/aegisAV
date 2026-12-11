"""Abstract scanner plugin interface for AEGIS AV."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegis_engine.models import EvidenceItem


@dataclass
class ScanContext:
    """Shared context computed once per file and passed across scanner layers."""

    file_path: Path
    file_size: int = 0
    sha256: str | None = None
    extension: str = ""
    head_bytes: bytes = b""
    is_pe: bool = False
    is_script: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class LayerResult:
    """Output of a single scanner plugin."""

    source: str
    evidence: list[EvidenceItem] = field(default_factory=list)
    threat_name: str | None = None
    deterministic_confirmed: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


class ScannerPlugin(ABC):
    """Base interface so additional scanning engines can be plugged in cleanly."""

    name: str = "base"
    layer: str = "unknown"

    @property
    def available(self) -> bool:
        return True

    @abstractmethod
    def scan(self, ctx: ScanContext) -> LayerResult:
        """Analyze the file in ScanContext and return any EvidenceItems."""
        raise NotImplementedError
