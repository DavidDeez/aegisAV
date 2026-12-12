"""CLI entrypoint for AEGIS AV security engine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aegis_engine.compat import check_compatibility
from aegis_engine.config import RuntimePaths, load_or_create_config
from aegis_engine.database import AegisDatabase
from aegis_engine.sentinel.agent import AegisSentinel
from aegis_engine.service import register_logon_task, run_engine_server, unregister_logon_task


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis-engine", description="AEGIS AV Security Engine CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run the AEGIS Sentinel background engine & local IPC API")
    run_p.add_argument("--host", default=None)
    run_p.add_argument("--port", type=int, default=None)

    sub.add_parser("compat", help="Check Windows 10/11 compatibility and installed engines")
    sub.add_parser("status", help="Print live protection and Windows Defender status")

    scan_p = sub.add_parser("scan", help="Scan a specific file synchronously")
    scan_p.add_argument("path", help="Path to file to scan")

    sub.add_parser("train-ml", help="Train and evaluate the local PE ML classifier")
    sub.add_parser("sync-feeds", help="Sync real open-source GitHub feeds (Neo23x0 YARA, LOLBAS, Feodo, IPsum)")
    sub.add_parser("register-startup", help="Register AEGIS Sentinel logon task")
    sub.add_parser("unregister-startup", help="Remove AEGIS Sentinel logon task")

    args = parser.parse_args(argv)

    if args.command == "run":
        run_engine_server(host=args.host, port=args.port)
        return 0

    if args.command == "compat":
        print(check_compatibility().model_dump_json(indent=2))
        return 0

    if args.command == "status":
        paths = RuntimePaths()
        cfg = load_or_create_config(paths)
        db = AegisDatabase(paths.db_path)
        try:
            sentinel = AegisSentinel(paths, cfg, db)
            print(json.dumps(sentinel.get_overview_status(), indent=2))
        finally:
            db.close()
        return 0

    if args.command == "scan":
        paths = RuntimePaths()
        cfg = load_or_create_config(paths)
        db = AegisDatabase(paths.db_path)
        try:
            sentinel = AegisSentinel(paths, cfg, db)
            verdict = sentinel.scanner.scan_file(Path(args.path))
            print(verdict.model_dump_json(indent=2))
        finally:
            db.close()
        return 0

    if args.command == "train-ml":
        from ml.train_demo_model import train_and_evaluate

        paths = RuntimePaths()
        metrics = train_and_evaluate(paths.ml_dir)
        print(json.dumps(metrics, indent=2))
        return 0

    if args.command == "sync-feeds":
        paths = RuntimePaths()
        cfg = load_or_create_config(paths)
        db = AegisDatabase(paths.db_path)
        try:
            sentinel = AegisSentinel(paths, cfg, db)
            print(json.dumps(sentinel.sync_open_source_feeds(), indent=2))
        finally:
            db.close()
        return 0

    if args.command == "register-startup":
        print(json.dumps(register_logon_task(), indent=2))
        return 0

    if args.command == "unregister-startup":
        print(json.dumps(unregister_logon_task(), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
