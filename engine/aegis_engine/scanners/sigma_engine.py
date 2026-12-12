"""Sigma Detection Engine (SigmaHQ YAML rule evaluator) for Windows Event Logs & ETW.

Supports standard Sigma modifiers:
- |contains, |startswith, |endswith, |re, |all
- Multi-document YAML rule files
- Boolean conditions: `and`, `or`, `not`, `1 of selection*`, `all of selection*`
"""

from __future__ import annotations

import logging
import re
import uuid
from pathlib import Path
from typing import Any

from aegis_engine.models import RiskCategory, SecurityEventRecord

logger = logging.getLogger(__name__)

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

LEVEL_MAP = {
    "informational": RiskCategory.INFORMATIONAL,
    "low": RiskCategory.INFORMATIONAL,
    "medium": RiskCategory.SUSPICIOUS,
    "high": RiskCategory.HIGH_RISK,
    "critical": RiskCategory.CONFIRMED_MALICIOUS,
}


def _match_field_value(event_val: Any, pattern: Any, modifiers: list[str]) -> bool:
    if event_val is None:
        return False
    if isinstance(pattern, (int, float)) and not modifiers:
        return str(event_val).strip() == str(pattern)

    ev_str = str(event_val)
    pat_str = str(pattern)
    ev_l = ev_str.lower()
    pat_l = pat_str.lower()

    if "re" in modifiers:
        try:
            return re.search(pat_str, ev_str, re.IGNORECASE) is not None
        except re.error:
            return False
    if "contains" in modifiers:
        return pat_l in ev_l
    if "startswith" in modifiers:
        return ev_l.startswith(pat_l)
    if "endswith" in modifiers:
        return ev_l.endswith(pat_l)
    return ev_l == pat_l


def _match_selection(event: dict[str, Any], selection: Any) -> bool:
    if isinstance(selection, list):
        return any(_match_selection(event, item) for item in selection)
    if not isinstance(selection, dict):
        return False

    for raw_key, expected in selection.items():
        parts = str(raw_key).split("|")
        field = parts[0]
        modifiers = [m.lower() for m in parts[1:]]
        require_all = "all" in modifiers

        # Case-insensitive field lookup in event dict
        ev_val = event.get(field)
        if ev_val is None:
            for k, v in event.items():
                if k.lower() == field.lower():
                    ev_val = v
                    break

        if isinstance(expected, list):
            if require_all:
                if not all(_match_field_value(ev_val, item, modifiers) for item in expected):
                    return False
            else:
                if not any(_match_field_value(ev_val, item, modifiers) for item in expected):
                    return False
        else:
            if not _match_field_value(ev_val, expected, modifiers):
                return False
    return True


def _eval_condition(condition: str, results: dict[str, bool]) -> bool:
    cond = condition.strip()
    if cond in results:
        return results[cond]

    # Handle simple `1 of selection*` / `all of selection*`
    m_of = re.fullmatch(r"(1|all)\s+of\s+([A-Za-z0-9_]+)\*", cond)
    if m_of:
        quant, prefix = m_of.group(1), m_of.group(2)
        matched_vals = [v for k, v in results.items() if k.startswith(prefix)]
        if not matched_vals:
            return False
        return all(matched_vals) if quant == "all" else any(matched_vals)

    # Safe token-level boolean evaluator (no eval of arbitrary Python)
    tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_]+", cond)
    expr_parts: list[str] = []
    for tok in tokens:
        if tok in ("(", ")", "and", "or", "not"):
            expr_parts.append(tok)
        elif tok in results:
            expr_parts.append("True" if results[tok] else "False")
        else:
            expr_parts.append("False")
    try:
        return bool(eval(" ".join(expr_parts), {"__builtins__": {}}, {}))  # noqa: S307
    except Exception:
        return False


class SigmaEngine:
    """Loads Sigma YAML rules and evaluates structured Windows Event / ETW dictionaries."""

    def __init__(self, rule_dirs: list[Path]) -> None:
        self.rule_dirs = rule_dirs
        self.rules: list[dict[str, Any]] = []
        self.loaded_files: list[str] = []
        self.reload()

    @property
    def available(self) -> bool:
        return yaml is not None and len(self.rules) > 0

    def reload(self) -> int:
        self.rules = []
        self.loaded_files = []
        if yaml is None:
            return 0

        for d in self.rule_dirs:
            if not d.exists():
                continue
            for p in sorted(d.glob("*.yml")) + sorted(d.glob("*.yaml")):
                try:
                    docs = list(yaml.safe_load_all(p.read_text(encoding="utf-8", errors="ignore")))
                    loaded_any = False
                    for doc in docs:
                        if isinstance(doc, dict) and doc.get("title") and isinstance(doc.get("detection"), dict):
                            doc["_source_file"] = str(p)
                            self.rules.append(doc)
                            loaded_any = True
                    if loaded_any:
                        self.loaded_files.append(str(p))
                except Exception as exc:
                    logger.warning("Failed to parse Sigma rule %s: %s", p, exc)
        return len(self.rules)

    def evaluate_event(self, event: dict[str, Any]) -> list[SecurityEventRecord]:
        """Evaluate one normalized Windows Event / ETW dict against all loaded Sigma rules."""
        hits: list[SecurityEventRecord] = []
        ev_service = str(event.get("service", "")).lower()

        for rule in self.rules:
            logsource = rule.get("logsource") or {}
            rule_service = str(logsource.get("service", "")).lower()
            if rule_service and ev_service and rule_service != ev_service:
                continue

            detection = rule.get("detection") or {}
            condition = str(detection.get("condition", "")).strip()
            if not condition:
                continue

            sel_results: dict[str, bool] = {}
            for k, v in detection.items():
                if k == "condition":
                    continue
                sel_results[k] = _match_selection(event, v)

            if _eval_condition(condition, sel_results):
                level = str(rule.get("level", "medium")).lower()
                sev = LEVEL_MAP.get(level, RiskCategory.SUSPICIOUS)
                tags = rule.get("tags") or []
                hits.append(
                    SecurityEventRecord(
                        event_id=str(uuid.uuid4()),
                        module="sigma_etw",
                        event_type="sigma_rule_match",
                        severity=sev,
                        title=f"Sigma Match: {rule['title']}",
                        description=str(rule.get("description", rule["title"])),
                        target_path=event.get("ImagePath") or event.get("Channel"),
                        pid=event.get("ProcessId"),
                        process_name=event.get("ProcessName"),
                        metadata={
                            "sigma_id": rule.get("id"),
                            "sigma_level": level,
                            "mitre_tags": tags,
                            "event_id": event.get("EventID"),
                            "channel": event.get("Channel"),
                            "snippet": str(event.get("Message") or event.get("ScriptBlockText") or "")[:400],
                        },
                    )
                )
        return hits
