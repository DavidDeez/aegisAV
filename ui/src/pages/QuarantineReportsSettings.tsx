import React, { useEffect, useState } from "react";
import { RotateCcw, Trash2, Download, CheckCircle2, Save } from "lucide-react";
import { aegisApi } from "../api/client";
import { Panel, SeverityBadge } from "../components/Badges";

export function QuarantinePage() {
  const [items, setItems] = useState<any[]>([]);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const res = await aegisApi.quarantine();
    setItems(res.items || []);
  };

  useEffect(() => {
    load();
  }, []);

  const restore = async (id: string, name: string) => {
    if (!window.confirm(`Restore '${name}' from quarantine back to its original path? Only restore if verified safe.`)) return;
    try {
      const res = await aegisApi.restoreQuarantine(id);
      setMsg(`Restored to ${res.path}`);
      load();
    } catch (e: any) {
      setMsg(e.message);
    }
  };

  const remove = async (id: string, name: string) => {
    if (!window.confirm(`Permanently delete '${name}' from quarantine? This cannot be undone.`)) return;
    try {
      await aegisApi.deleteQuarantine(id);
      setMsg(`Permanently deleted ${name}`);
      load();
    } catch (e: any) {
      setMsg(e.message);
    }
  };

  return (
    <div className="space-y-4">
      {msg && <div className="p-3 rounded-lg bg-zinc-900 border border-zinc-700 text-xs text-emerald-300">{msg}</div>}
      <Panel title="Secure Quarantine Vault" subtitle="Isolated files are stored in non-executable neutered containers with SHA-256 verification">
        {items.length === 0 ? (
          <p className="text-xs text-zinc-500">Quarantine vault is empty.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-[#0d1117] text-zinc-400 uppercase">
                <tr>
                  <th className="p-2.5">Threat</th>
                  <th className="p-2.5">Original Path</th>
                  <th className="p-2.5">Source</th>
                  <th className="p-2.5">Status</th>
                  <th className="p-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {items.map((q) => (
                  <tr key={q.quarantine_id}>
                    <td className="p-2.5 font-semibold text-red-300">{q.threat_name}</td>
                    <td className="p-2.5 font-mono text-zinc-300 truncate max-w-xs">{q.original_path}</td>
                    <td className="p-2.5 text-zinc-400">{q.detection_source}</td>
                    <td className="p-2.5 uppercase text-zinc-300">{q.status}</td>
                    <td className="p-2.5 text-right space-x-2">
                      {q.status === "quarantined" && (
                        <>
                          <button onClick={() => restore(q.quarantine_id, q.original_filename)} className="px-2.5 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-200 inline-flex items-center gap-1">
                            <RotateCcw className="w-3 h-3" /> Restore
                          </button>
                          <button onClick={() => remove(q.quarantine_id, q.original_filename)} className="px-2.5 py-1 rounded bg-red-950/60 hover:bg-red-800 text-red-300 inline-flex items-center gap-1">
                            <Trash2 className="w-3 h-3" /> Delete
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

export function ReportsPage() {
  const [report, setReport] = useState<any>(null);
  const [exported, setExported] = useState<string | null>(null);

  useEffect(() => {
    aegisApi.reports().then(setReport);
  }, []);

  const doExport = async () => {
    const res = await aegisApi.exportReport();
    setExported(`Exported report to ${res.markdown_path}`);
  };

  return (
    <div className="space-y-6">
      {exported && <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-300">{exported}</div>}
      <Panel
        title="Security Integrity & Audit Verification"
        subtitle="SQLite integrity check + SHA-256 tamper-evident audit chain"
        action={
          <button onClick={doExport} className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white flex items-center gap-1.5">
            <Download className="w-3.5 h-3.5" /> Export Report (MD + JSON)
          </button>
        }
      >
        {report?.integrity && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-3.5 rounded-lg bg-[#0d1117] border border-zinc-800 flex items-center gap-3">
              <CheckCircle2 className={`w-5 h-5 ${report.integrity.database_ok ? "text-emerald-400" : "text-red-400"}`} />
              <div>
                <div className="font-semibold text-zinc-100">SQLite Integrity</div>
                <div className="text-zinc-400">{report.integrity.database_message}</div>
              </div>
            </div>
            <div className="p-3.5 rounded-lg bg-[#0d1117] border border-zinc-800 flex items-center gap-3">
              <CheckCircle2 className={`w-5 h-5 ${report.integrity.audit_chain_valid ? "text-emerald-400" : "text-red-400"}`} />
              <div>
                <div className="font-semibold text-zinc-100">Tamper-Evident Audit Chain</div>
                <div className="text-zinc-400">
                  {report.integrity.audit_chain_valid ? "VERIFIED" : "BROKEN"} ({report.integrity.audit_entries_verified} entries)
                </div>
              </div>
            </div>
          </div>
        )}
      </Panel>

      <Panel title="Correlated Security Incidents" subtitle="Multi-stage events grouped by Sentinel correlator">
        {!report?.incidents?.length ? (
          <p className="text-xs text-zinc-500">No security incidents recorded.</p>
        ) : (
          <div className="space-y-2.5">
            {report.incidents.map((inc: any) => (
              <div key={inc.incident_id} className="p-3.5 rounded-lg bg-[#0d1117] border border-zinc-800 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <SeverityBadge level={inc.category} />
                    <span className="font-semibold text-zinc-100">{inc.title}</span>
                  </div>
                  <span className="text-zinc-400 uppercase">{inc.status}</span>
                </div>
                <p className="text-zinc-400">{inc.summary}</p>
                {inc.actions_taken?.length > 0 && (
                  <p className="text-emerald-400">Actions: {inc.actions_taken.join("; ")}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="Tamper-Evident Audit Log" subtitle="Latest autonomous and user actions">
        <div className="max-h-64 overflow-y-auto font-mono text-[11px] space-y-1">
          {(report?.recent_audit_logs || []).map((a: any) => (
            <div key={a.seq} className="px-2.5 py-1.5 rounded bg-[#0d1117] border border-zinc-800/60 flex justify-between gap-4">
              <span className="text-zinc-300">#{a.seq} [{a.actor}] {a.action} → <strong className="text-emerald-400">{a.outcome}</strong> {a.target ? `(${a.target})` : ""}</span>
              <span className="text-zinc-500 shrink-0">{a.entry_hash.slice(0, 12)}</span>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}

export function SettingsPage() {
  const [cfg, setCfg] = useState<any>(null);
  const [saved, setSaved] = useState<string | null>(null);

  useEffect(() => {
    aegisApi.getSettings().then(setCfg);
  }, []);

  if (!cfg) return <div className="text-xs text-zinc-500">Loading configuration...</div>;

  const toggle = (key: string) => {
    setCfg({
      ...cfg,
      protection: { ...cfg.protection, [key]: !cfg.protection[key] },
    });
  };

  const save = async () => {
    const updated = await aegisApi.saveSettings(cfg);
    setCfg(updated);
    setSaved("Settings saved to config.json and applied live.");
  };

  return (
    <div className="space-y-6">
      {saved && <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-300">{saved}</div>}
      <Panel
        title="Autonomous Sentinel Policy & Engine Settings"
        subtitle="Deterministic guardrails — AI never authorizes destructive actions"
        action={
          <button onClick={save} className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white flex items-center gap-1.5">
            <Save className="w-3.5 h-3.5" /> Save Changes
          </button>
        }
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          {[
            ["realtime_fs_monitoring", "Real-Time Filesystem Monitoring"],
            ["ransomware_protection", "Ransomware Behavioral Defence"],
            ["process_monitoring", "Process Ancestry Monitoring"],
            ["persistence_monitoring", "Persistence Baseline Monitoring"],
            ["network_monitoring", "Network Connection Monitoring"],
            ["autonomous_quarantine_confirmed", "Auto-Quarantine Confirmed Threats"],
            ["autonomous_terminate_confirmed", "Auto-Terminate Confirmed Malicious Processes"],
            ["ml_scoring_enabled", "Advisory Local PE ML Scoring"],
            ["notifications_enabled", "Windows Desktop Notifications"],
          ].map(([k, label]) => (
            <label key={k} className="flex items-center justify-between p-3 rounded-lg bg-[#0d1117] border border-zinc-800 cursor-pointer">
              <span className="text-zinc-200">{label}</span>
              <input
                type="checkbox"
                checked={!!cfg.protection[k]}
                onChange={() => toggle(k)}
                className="accent-emerald-500 w-4 h-4"
              />
            </label>
          ))}
        </div>

        <div className="mt-5 p-3.5 rounded-lg bg-[#0d1117] border border-zinc-800 text-xs">
          <div className="flex justify-between">
            <span className="text-zinc-200 font-medium">Scanner CPU Throttle Ceiling</span>
            <span className="text-emerald-400 font-bold">{cfg.protection.cpu_throttle_percent}%</span>
          </div>
          <input
            type="range"
            min={10}
            max={100}
            value={cfg.protection.cpu_throttle_percent}
            onChange={(e) =>
              setCfg({
                ...cfg,
                protection: { ...cfg.protection, cpu_throttle_percent: Number(e.target.value) },
              })
            }
            className="w-full mt-2 accent-emerald-500"
          />
        </div>
      </Panel>

      <Panel
        title="Enterprise SIEM Forwarding (Syslog / CEF / Webhook)"
        subtitle="Stream correlated security events to Splunk, Elastic, Wazuh, or Microsoft Sentinel"
        action={
          <button
            onClick={async () => {
              const res = await aegisApi.testSiem();
              setSaved(res.sent ? "Test CEF/JSON event delivered to SIEM." : `SIEM test not delivered: ${res.reason || JSON.stringify(res)}`);
            }}
            className="px-3 py-1.5 rounded bg-[#1a222d] hover:bg-[#242f3d] border border-[#2a3444] text-xs text-zinc-200"
          >
            Send Test Event
          </button>
        }
      >
        <div className="space-y-3 text-xs">
          <label className="flex items-center justify-between p-3 rounded bg-[#0a0d12] border border-[#1e2530] cursor-pointer">
            <span className="text-zinc-200">Enable SIEM Event Forwarding</span>
            <input
              type="checkbox"
              checked={!!cfg.siem?.enabled}
              onChange={() => setCfg({ ...cfg, siem: { ...cfg.siem, enabled: !cfg.siem?.enabled } })}
              className="accent-emerald-500 w-4 h-4"
            />
          </label>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              value={cfg.siem?.syslog_host || ""}
              onChange={(e) => setCfg({ ...cfg, siem: { ...cfg.siem, syslog_host: e.target.value } })}
              placeholder="Syslog Host (e.g. 10.0.0.50)"
              className="px-3 py-2 rounded bg-[#0a0d12] border border-[#2a3444] font-mono text-zinc-100"
            />
            <input
              type="number"
              value={cfg.siem?.syslog_port || 514}
              onChange={(e) => setCfg({ ...cfg, siem: { ...cfg.siem, syslog_port: Number(e.target.value) } })}
              placeholder="Port (514)"
              className="px-3 py-2 rounded bg-[#0a0d12] border border-[#2a3444] font-mono text-zinc-100"
            />
            <select
              value={cfg.siem?.syslog_protocol || "udp"}
              onChange={(e) => setCfg({ ...cfg, siem: { ...cfg.siem, syslog_protocol: e.target.value } })}
              className="px-3 py-2 rounded bg-[#0a0d12] border border-[#2a3444] font-mono text-zinc-100"
            >
              <option value="udp">Syslog UDP (RFC 5424 + CEF)</option>
              <option value="tcp">Syslog TCP (RFC 5424 + CEF)</option>
            </select>
          </div>
          <input
            value={cfg.siem?.webhook_url || ""}
            onChange={(e) => setCfg({ ...cfg, siem: { ...cfg.siem, webhook_url: e.target.value } })}
            placeholder="JSON Webhook / Splunk HEC URL (https://...)"
            className="w-full px-3 py-2 rounded bg-[#0a0d12] border border-[#2a3444] font-mono text-zinc-100"
          />
        </div>
      </Panel>
    </div>
  );
}
