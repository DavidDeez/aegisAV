"""Layer 2: Static PE executable inspection using pefile.

Extracts imports, section entropy, packing indicators, malformed structures,
suspicious strings, and digital signature presence. Unsigned binaries are
NEVER treated as automatically malicious.
"""

from __future__ import annotations

import re
from typing import Any

from aegis_engine.crypto_utils import shannon_entropy
from aegis_engine.models import EvidenceItem
from aegis_engine.scanners.base import LayerResult, ScanContext, ScannerPlugin

try:
    import pefile  # type: ignore
except ImportError:
    pefile = None

# High-signal API clusters (e.g. process hollowing / remote injection)
INJECTION_APIS = {
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "QueueUserAPC",
    "SetThreadContext",
    "ResumeThread",
}

CREDENTIAL_APIS = {
    "CredEnumerateW",
    "CredEnumerateA",
    "MiniDumpWriteDump",
    "LsaRetrievePrivateData",
}

PACKER_SECTION_NAMES = {".upx", "upx0", "upx1", ".aspack", ".adata", ".nsp0", ".mpress1", ".vmp0", ".themida"}

SUSPICIOUS_STRING_PATTERNS = [
    (re.compile(rb"vssadmin(\.exe)?\s+delete\s+shadows", re.IGNORECASE), "shadow_copy_delete", 40),
    (re.compile(rb"bcdedit\s+/set\s+\{default\}\s+recoveryenabled\s+no", re.IGNORECASE), "bcdedit_recovery_disable", 35),
    (re.compile(rb"powershell(\.exe)?.*(-enc|-encodedcommand).*bypass", re.IGNORECASE), "embedded_ps_bypass", 30),
]


class StaticPEScanner(ScannerPlugin):
    name = "static_pe"
    layer = "static_analysis"

    @property
    def available(self) -> bool:
        return pefile is not None

    def scan(self, ctx: ScanContext) -> LayerResult:
        result = LayerResult(source=self.name)
        if not self.available or not ctx.is_pe or ctx.file_size > 100 * 1024 * 1024:
            return result

        try:
            pe = pefile.PE(str(ctx.file_path), fast_load=False)
        except Exception as exc:
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="pe_malformed_header",
                    description=f"Malformed PE executable structure: {type(exc).__name__}",
                    severity_points=25,
                    confidence=0.6,
                    details={"error": str(exc)},
                )
            )
            return result

        try:
            meta = self._inspect_pe(pe, ctx, result)
            result.metadata = meta
            ctx.extra["pe_features"] = meta
        finally:
            pe.close()

        return result

    def _inspect_pe(self, pe: Any, ctx: ScanContext, result: LayerResult) -> dict[str, Any]:
        sections_info: list[dict[str, Any]] = []
        high_entropy_exec_sections = 0
        packer_sections: list[str] = []
        max_section_entropy = 0.0
        rwx_sections = 0

        for sec in pe.sections:
            name = sec.Name.rstrip(b"\x00").decode("latin-1", errors="ignore").strip()
            data = sec.get_data()
            ent = shannon_entropy(data)
            max_section_entropy = max(max_section_entropy, ent)
            chars = sec.Characteristics
            is_exec = bool(chars & 0x20000000)
            is_write = bool(chars & 0x80000000)
            is_read = bool(chars & 0x40000000)

            if is_exec and is_write and is_read:
                rwx_sections += 1
            if is_exec and ent >= 7.35 and len(data) >= 4096:
                high_entropy_exec_sections += 1
            if name.lower() in PACKER_SECTION_NAMES:
                packer_sections.append(name)

            sections_info.append(
                {
                    "name": name,
                    "entropy": ent,
                    "virtual_size": sec.Misc_VirtualSize,
                    "raw_size": sec.SizeOfRawData,
                    "rwx": is_exec and is_write and is_read,
                }
            )

        imported_funcs: set[str] = set()
        imported_dlls: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("latin-1", errors="ignore").lower()
                imported_dlls.append(dll)
                for imp in entry.imports:
                    if imp.name:
                        imported_funcs.add(imp.name.decode("latin-1", errors="ignore"))

        # Check Authenticode security directory presence (informational only; unsigned != malicious)
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        has_signature = sec_dir.VirtualAddress != 0 and sec_dir.Size > 0

        inj_hits = sorted(imported_funcs & INJECTION_APIS)
        cred_hits = sorted(imported_funcs & CREDENTIAL_APIS)

        if len(inj_hits) >= 3:
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="pe_process_injection_api_cluster",
                    description=f"PE imports multiple process-injection APIs: {', '.join(inj_hits)}",
                    severity_points=45,
                    confidence=0.8,
                    details={"apis": inj_hits},
                )
            )

        if cred_hits:
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="pe_credential_access_apis",
                    description=f"PE imports sensitive credential/memory-dump APIs: {', '.join(cred_hits)}",
                    severity_points=30,
                    confidence=0.65,
                    details={"apis": cred_hits},
                )
            )

        if rwx_sections > 0 and high_entropy_exec_sections > 0:
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="pe_packed_rwx_section",
                    description="Executable contains high-entropy RWX (read-write-execute) section indicative of packing/self-modifying code",
                    severity_points=35,
                    confidence=0.72,
                    details={"rwx_sections": rwx_sections, "max_entropy": max_section_entropy},
                )
            )
        elif packer_sections and high_entropy_exec_sections > 0:
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="pe_known_packer_high_entropy",
                    description=f"Executable shows packer section(s) {packer_sections} with high entropy ({max_section_entropy:.2f})",
                    severity_points=25,
                    confidence=0.6,
                    details={"packer_sections": packer_sections, "max_entropy": max_section_entropy},
                )
            )

        # Scan up to 1MB for suspicious embedded command strings
        try:
            with open(ctx.file_path, "rb") as f:
                sample = f.read(1024 * 1024)
            for pattern, rule_id, pts in SUSPICIOUS_STRING_PATTERNS:
                if pattern.search(sample):
                    result.evidence.append(
                        EvidenceItem(
                            source=self.name,
                            rule_id=f"pe_string_{rule_id}",
                            description=f"Suspicious embedded command pattern detected ({rule_id})",
                            severity_points=pts,
                            confidence=0.75,
                            details={"pattern": rule_id},
                        )
                    )
        except OSError:
            pass

        return {
            "num_sections": len(sections_info),
            "max_section_entropy": max_section_entropy,
            "high_entropy_exec_sections": high_entropy_exec_sections,
            "rwx_sections": rwx_sections,
            "num_imports": len(imported_funcs),
            "num_dlls": len(imported_dlls),
            "injection_api_count": len(inj_hits),
            "credential_api_count": len(cred_hits),
            "has_authenticode_dir": has_signature,
            "packer_section_count": len(packer_sections),
            "file_size": ctx.file_size,
            "sections": sections_info[:12],
        }
