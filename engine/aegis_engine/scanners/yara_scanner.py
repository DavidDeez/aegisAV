"""Layer 1: YARA signature scanner using yara-python."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from aegis_engine.models import EvidenceItem
from aegis_engine.scanners.base import LayerResult, ScanContext, ScannerPlugin

logger = logging.getLogger(__name__)

try:
    import yara  # type: ignore
except ImportError:
    yara = None


class YaraScanner(ScannerPlugin):
    name = "yara"
    layer = "signature"

    def __init__(self, rule_dirs: list[Path]) -> None:
        self.rule_dirs = rule_dirs
        self._compiled: Any = None
        self.loaded_rule_files: list[str] = []
        self.compile_error: str | None = None
        self.reload_rules()

    @property
    def available(self) -> bool:
        return yara is not None and self._compiled is not None

    def reload_rules(self) -> int:
        self._compiled = None
        self.loaded_rule_files = []
        self.compile_error = None

        if yara is None:
            self.compile_error = "yara-python is not installed"
            return 0

        filepaths: dict[str, str] = {}
        for d in self.rule_dirs:
            if not d.exists():
                continue
            for p in sorted(d.glob("*.yar")) + sorted(d.glob("*.yara")):
                ns = f"{d.name}_{p.stem}"
                filepaths[ns] = str(p)
                self.loaded_rule_files.append(str(p))

        if not filepaths:
            return 0

        try:
            self._compiled = yara.compile(filepaths=filepaths)
            return len(filepaths)
        except Exception as exc:
            self.compile_error = str(exc)
            logger.error("Failed to compile YARA rules: %s", exc)
            return 0

    def scan(self, ctx: ScanContext) -> LayerResult:
        result = LayerResult(source=self.name)
        if not self.available or ctx.file_size == 0 or ctx.file_size > 50 * 1024 * 1024:
            return result
        if ctx.extension in (".yar", ".yara"):
            return result

        try:
            if ctx.file_size <= len(ctx.head_bytes) and ctx.head_bytes:
                matches = self._compiled.match(data=ctx.head_bytes, timeout=5)
            else:
                matches = self._compiled.match(filepath=str(ctx.file_path), timeout=5)
        except Exception as exc:
            logger.debug("YARA scan error on %s: %s", ctx.file_path, exc)
            return result

        for m in matches:
            meta = getattr(m, "meta", {}) or {}
            score = int(meta.get("score", 70))
            conf = float(meta.get("confidence", 0.85))
            severity = str(meta.get("severity", "suspicious")).lower()
            threat_name = str(meta.get("threat_name", f"YARA.{m.rule}"))
            desc = str(meta.get("description", f"Matched YARA rule {m.rule}"))

            if severity == "confirmed":
                result.deterministic_confirmed = True
            if result.threat_name is None:
                result.threat_name = threat_name

            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id=m.rule,
                    description=desc,
                    severity_points=min(max(score, 0), 100),
                    confidence=min(max(conf, 0.0), 1.0),
                    details={"namespace": m.namespace, "tags": list(m.tags)},
                )
            )
        return result
