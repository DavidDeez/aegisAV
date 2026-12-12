"""Open-source GitHub & community threat intelligence feed synchronizer.

Integrates real, battle-tested, free open-source security repositories:
1. Neo23x0/signature-base (YARA rules — validated via yara.compile before activation)
2. LOLBAS-Project/LOLBAS (Windows Living-Off-The-Land Binaries & Scripts JSON catalog)
3. abuse.ch Feodo Tracker (Botnet C2 IP blocklist)
4. stamparm/ipsum (High-confidence malicious IP threat list, level 5+)

Security guarantees:
- Never executes downloaded content as code.
- Validates every YARA file in isolation before saving into active rules directory.
- Validates every IP address with ipaddress.ip_address().
- Preserves last known good offline cache if a network fetch fails.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import urllib.request
from pathlib import Path
from typing import Any

from aegis_engine.config import RuntimePaths
from aegis_engine.database import AegisDatabase
from aegis_engine.models import utc_now_iso

logger = logging.getLogger(__name__)

USER_AGENT = "AEGIS-AV/1.0 (Local Open-Source Endpoint Protection)"

# Curated, verified, high-signal YARA files from Neo23x0/signature-base
NEO23X0_YARA_FEEDS: list[tuple[str, str]] = [
    (
        "neo23x0_gen_mimikatz.yar",
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_mimikatz.yar",
    ),
    (
        "neo23x0_gen_powershell_susp.yar",
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_powershell_susp.yar",
    ),
    (
        "neo23x0_gen_webshells.yar",
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells.yar",
    ),
]

LOLBAS_JSON_URL = "https://lolbas-project.github.io/api/lolbas.json"
FEODO_IP_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
IPSUM_L5_URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt"


def _fetch_text(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(15 * 1024 * 1024)  # 15 MB safety cap
    return raw.decode("utf-8", errors="replace")


def _validate_yara_source(source: str) -> tuple[bool, str | None]:
    try:
        import yara  # type: ignore

        yara.compile(source=source)
        return True, None
    except Exception as exc:
        return False, str(exc)


class OpenSourceFeedSyncer:
    """Downloads, validates, and ingests real community threat intelligence feeds."""

    def __init__(self, paths: RuntimePaths, db: AegisDatabase) -> None:
        self.paths = paths
        self.db = db
        self.yara_cache_dir = paths.ti_dir / "yara_community"
        self.lolbas_cache_path = paths.ti_dir / "lolbas_catalog.json"
        self.yara_cache_dir.mkdir(parents=True, exist_ok=True)

    def sync_all(self) -> dict[str, Any]:
        results: dict[str, Any] = {
            "synced_at": utc_now_iso(),
            "feeds": {},
        }
        results["feeds"]["neo23x0_yara"] = self.sync_neo23x0_yara()
        results["feeds"]["lolbas"] = self.sync_lolbas()
        results["feeds"]["feodo_tracker"] = self.sync_feodo_ips()
        results["feeds"]["stamparm_ipsum"] = self.sync_ipsum_ips(max_ips=2500)

        self.db.append_audit(
            "threat_intel",
            "sync_open_source_feeds",
            "completed",
            details={
                k: {"ok": v.get("ok"), "ingested": v.get("ingested", 0)}
                for k, v in results["feeds"].items()
            },
        )
        return results

    def sync_neo23x0_yara(self) -> dict[str, Any]:
        loaded: list[str] = []
        skipped: list[dict[str, str]] = []
        for filename, url in NEO23X0_YARA_FEEDS:
            try:
                src = _fetch_text(url, timeout=20)
                ok, err = _validate_yara_source(src)
                if not ok:
                    skipped.append({"file": filename, "reason": f"compile_rejected: {err}"})
                    continue
                target = self.yara_cache_dir / filename
                tmp = target.with_suffix(".yar.tmp")
                tmp.write_text(src, encoding="utf-8")
                tmp.replace(target)
                loaded.append(filename)
            except Exception as exc:
                skipped.append({"file": filename, "reason": str(exc)})

        return {
            "source": "github.com/Neo23x0/signature-base",
            "ok": len(loaded) > 0,
            "ingested": len(loaded),
            "files": loaded,
            "skipped": skipped,
        }

    def sync_lolbas(self) -> dict[str, Any]:
        try:
            raw = _fetch_text(LOLBAS_JSON_URL, timeout=20)
            entries = json.loads(raw)
            if not isinstance(entries, list):
                raise ValueError("Unexpected LOLBAS JSON structure")

            catalog: dict[str, dict[str, Any]] = {}
            for item in entries:
                name = str(item.get("Name", "")).strip().lower()
                if not name:
                    continue
                commands = item.get("Commands") or []
                categories = sorted({str(c.get("Category", "")) for c in commands if c.get("Category")})
                mitre = sorted({str(c.get("MitreID", "")) for c in commands if c.get("MitreID")})
                catalog[name] = {
                    "name": item.get("Name"),
                    "description": str(item.get("Description", ""))[:240],
                    "categories": categories,
                    "mitre_ids": mitre,
                }

            tmp = self.lolbas_cache_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
            tmp.replace(self.lolbas_cache_path)
            return {
                "source": "github.com/LOLBAS-Project/LOLBAS",
                "ok": True,
                "ingested": len(catalog),
            }
        except Exception as exc:
            return {
                "source": "github.com/LOLBAS-Project/LOLBAS",
                "ok": False,
                "ingested": 0,
                "error": str(exc),
            }

    def sync_feodo_ips(self) -> dict[str, Any]:
        try:
            text = _fetch_text(FEODO_IP_URL, timeout=20)
            batch: list[tuple[str, str, str, str, str]] = []
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    ipaddress.ip_address(line)
                except ValueError:
                    continue
                batch.append(("ip", line, "FeodoTracker.Botnet.C2", "HIGH RISK", "abuse.ch/feodotracker"))
            count = self.db.upsert_iocs_bulk(batch)
            return {
                "source": "feodotracker.abuse.ch",
                "ok": True,
                "ingested": count,
            }
        except Exception as exc:
            return {
                "source": "feodotracker.abuse.ch",
                "ok": False,
                "ingested": 0,
                "error": str(exc),
            }

    def sync_ipsum_ips(self, max_ips: int = 2500) -> dict[str, Any]:
        try:
            text = _fetch_text(IPSUM_L5_URL, timeout=20)
            batch: list[tuple[str, str, str, str, str]] = []
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                ip = line.split()[0]
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    continue
                batch.append(("ip", ip, "IPsum.Malicious.Host.L5", "HIGH RISK", "github.com/stamparm/ipsum"))
                if len(batch) >= max_ips:
                    break
            count = self.db.upsert_iocs_bulk(batch)
            return {
                "source": "github.com/stamparm/ipsum",
                "ok": True,
                "ingested": count,
            }
        except Exception as exc:
            return {
                "source": "github.com/stamparm/ipsum",
                "ok": False,
                "ingested": 0,
                "error": str(exc),
            }

    def load_lolbas_catalog(self) -> dict[str, dict[str, Any]]:
        if not self.lolbas_cache_path.exists():
            return {}
        try:
            data = json.loads(self.lolbas_cache_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
