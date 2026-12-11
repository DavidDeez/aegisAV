# AEGIS AV — User Manual

## Dashboard Views

1. **Overview:** Displays honest real-time protection state (`PROTECTED`, `DEGRADED`, or `AT_RISK`), Windows Defender status, Sentinel status, active security modules, live CPU/memory telemetry, and recent security events.
2. **Protection:** Inspects Windows Defender service/signatures, triggers Defender Quick Scans, and displays the Windows Persistence baseline (Registry Run/RunOnce, Startup folders, Scheduled Tasks, WMI subscriptions).
3. **Scan Center:** Launch Quick, Full, Custom, or Removable Drive scans, inspect individual files, pause/resume/cancel active scans, and review scan history.
4. **Threat Intelligence:** View local offline IOC counts, reload YARA rules, check ClamAV availability, and inspect local ML PE classifier evaluation metrics.
5. **Process Monitor:** View active Windows processes ranked by risk, inspect command lines, and safely terminate confirmed malicious processes (critical OS processes are protected).
6. **Network Monitor:** View active sockets mapped to owning PIDs/processes and apply or remove reversible Windows Firewall IP block rules.
7. **Ransomware Defence:** Review protected folders, view behavioral ransomware alerts, and follow the verified incident recovery playbook.
8. **Quarantine:** Inspect quarantined files (metadata, SHA-256, detection source) and restore or permanently delete items after explicit confirmation.
9. **Security Reports:** Verify SQLite integrity and the SHA-256 tamper-evident audit chain, review correlated incidents, and export Markdown + JSON reports.
10. **Settings:** Configure autonomous response guardrails, CPU throttle ceiling, and module toggles.

## CLI Commands

```powershell
python -m aegis_engine.cli compat            # Verify Windows compatibility
python -m aegis_engine.cli status            # Print JSON protection status
python -m aegis_engine.cli scan <file_path>  # Scan a single file
python -m aegis_engine.cli train-ml          # Re-train & evaluate local PE ML model
python -m aegis_engine.cli run               # Start Sentinel engine & local IPC server
```
