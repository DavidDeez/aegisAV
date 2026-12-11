"""Security report generation (JSON & Markdown) with audit-chain integrity verification."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegis_engine.models import utc_now_iso
from aegis_engine.sentinel.agent import AegisSentinel


class SecurityReportGenerator:
    """Generates accurate, evidence-backed security reports from live SQLite records."""

    def __init__(self, sentinel: AegisSentinel) -> None:
        self.sentinel = sentinel

    def build_report_data(self) -> dict[str, Any]:
        db = self.sentinel.db
        db_ok, db_msg = db.check_integrity()
        audit_ok, audit_count, audit_err = db.verify_audit_chain()
        overview = self.sentinel.get_overview_status()

        return {
            "generated_at": utc_now_iso(),
            "product": "AEGIS AV",
            "overview": overview,
            "integrity": {
                "database_ok": db_ok,
                "database_message": db_msg,
                "audit_chain_valid": audit_ok,
                "audit_entries_verified": audit_count,
                "audit_error": audit_err,
            },
            "recent_scans": [s.model_dump() for s in db.list_scans(limit=20)],
            "recent_detections": db.list_detections(limit=50),
            "quarantine_items": [q.model_dump() for q in db.list_quarantine(include_closed=True)],
            "incidents": [i.model_dump() for i in db.list_incidents(limit=30)],
            "recent_audit_logs": db.get_audit_logs(limit=50),
        }

    def export_markdown(self, output_path: Path | None = None) -> tuple[str, Path | None]:
        data = self.build_report_data()
        ov = data["overview"]
        integ = data["integrity"]
        lines = [
            "# AEGIS AV — Security Posture & Incident Report",
            f"**Generated:** {data['generated_at']}",
            f"**Protection State:** `{ov['protection_state']}` — {ov['status_headline']}",
            "",
            "## System & Integrity Status",
            f"- **SQLite Integrity:** {'OK' if integ['database_ok'] else 'ERROR'} (`{integ['database_message']}`)",
            f"- **Tamper-Evident Audit Chain:** {'VERIFIED' if integ['audit_chain_valid'] else 'BROKEN'} ({integ['audit_entries_verified']} entries)",
            f"- **Windows Defender Service:** `{ov['defender']['service_status']}` (Available: `{ov['defender']['available']}`)",
            f"- **Active Detections Recorded:** {ov['total_detections']}",
            f"- **Active Quarantined Items:** {ov['quarantined_count']}",
            "",
            "## Warnings",
        ]
        if ov["warnings"]:
            for w in ov["warnings"]:
                lines.append(f"- {w}")
        else:
            lines.append("- None")

        lines.append("")
        lines.append("## Recent Scans")
        if data["recent_scans"]:
            for s in data["recent_scans"][:10]:
                lines.append(
                    f"- `{s['mode'].upper()}` ({s['status']}): {s['files_scanned']} files scanned, "
                    f"{s['threats_found']} threats found — started {s['started_at']}"
                )
        else:
            lines.append("- No scans recorded yet.")

        lines.append("")
        lines.append("## Incidents")
        if data["incidents"]:
            for inc in data["incidents"][:15]:
                lines.append(
                    f"- **[{inc['category']}]** {inc['title']} (Risk: {inc['risk_score']}, Status: `{inc['status']}`)"
                )
                lines.append(f"  - Summary: {inc['summary']}")
                if inc["actions_taken"]:
                    lines.append(f"  - Actions: {'; '.join(inc['actions_taken'])}")
        else:
            lines.append("- No security incidents recorded.")

        md = "\n".join(lines) + "\n"
        saved_path: Path | None = None
        if output_path:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(md, encoding="utf-8")
            saved_path = output_path
        return md, saved_path

    def export_json(self, output_path: Path) -> Path:
        data = self.build_report_data()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return output_path
