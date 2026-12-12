import React, { useEffect, useState } from "react";
import { ShieldCheck, ShieldAlert, AlertTriangle, RefreshCw, Play } from "lucide-react";
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip } from "recharts";
import { aegisApi } from "../api/client";
import { Panel, SeverityBadge, StatCard } from "../components/Badges";

export function OverviewPage({ overview, events, telemetry }: { overview: any; events: any[]; telemetry: any[] }) {
  if (!overview) {
    return <div className="text-sm text-zinc-400">Loading AEGIS Sentinel status...</div>;
  }

  const state = overview.protection_state as string;
  const bannerStyle =
    state === "PROTECTED"
      ? "bg-[#0f1319] border-l-4 border-l-emerald-500 border-[#1e2530]"
      : state === "AT_RISK"
      ? "bg-[#0f1319] border-l-4 border-l-red-500 border-[#1e2530]"
      : "bg-[#0f1319] border-l-4 border-l-amber-500 border-[#1e2530]";

  const Icon = state === "PROTECTED" ? ShieldCheck : state === "AT_RISK" ? ShieldAlert : AlertTriangle;
  const iconColor = state === "PROTECTED" ? "text-emerald-400" : state === "AT_RISK" ? "text-red-400" : "text-amber-400";

  return (
    <div className="space-y-5">
      <div className={`rounded-md border ${bannerStyle} p-5 flex items-start justify-between gap-4`}>
        <div className="flex items-start gap-4">
          <div className="p-3 rounded-xl bg-black/40 border border-white/10">
            <Icon className={`w-8 h-8 ${iconColor}`} />
          </div>
          <div>
            <div className="flex items-center gap-3">
              <h2 className="text-xl font-bold text-white">Endpoint Protection Status</h2>
              <SeverityBadge level={state} />
            </div>
            <p className="text-sm text-zinc-300 mt-1">{overview.status_headline}</p>
            {overview.warnings?.length > 0 && (
              <ul className="mt-3 space-y-1 text-xs text-amber-300/90">
                {overview.warnings.map((w: string, i: number) => (
                  <li key={i}>• {w}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
        <div className="text-right text-xs text-zinc-400 shrink-0">
          <div>Sentinel: <span className={overview.sentinel_running ? "text-emerald-400 font-semibold" : "text-red-400"}>{overview.sentinel_running ? "ACTIVE" : "STOPPED"}</span></div>
          <div className="mt-1">Windows {overview.compatibility?.windows_edition} (Build {overview.compatibility?.build_number})</div>
          <div className="mt-1">Engine RAM: {overview.system_health?.aegis_memory_mb} MB</div>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Detected Threats"
          value={overview.total_detections}
          tone={overview.total_detections > 0 ? "amber" : "emerald"}
          sub="Recorded in local SQLite"
        />
        <StatCard
          label="Quarantined Items"
          value={overview.quarantined_count}
          tone={overview.quarantined_count > 0 ? "red" : "neutral"}
          sub="Isolated in neutered vault"
        />
        <StatCard
          label="Last Scan"
          value={overview.last_scan ? overview.last_scan.mode.toUpperCase() : "None"}
          sub={overview.last_scan ? `${overview.last_scan.files_scanned} files (${overview.last_scan.status})` : "No scan completed yet"}
        />
        <StatCard
          label="Next Scheduled Scan"
          value={overview.next_scheduled_scan ? new Date(overview.next_scheduled_scan).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "Pending"}
          sub={overview.next_scheduled_scan ? new Date(overview.next_scheduled_scan).toLocaleDateString() : "Scheduler initializing"}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Panel title="Active Security Modules" subtitle="Real operational state (no simulated layers)">
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            {Object.entries(overview.modules || {}).map(([name, active]) => (
              <div key={name} className="flex items-center justify-between px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-800/80">
                <span className="text-zinc-300 capitalize">{name.replace(/_/g, " ")}</span>
                <span className={`font-semibold ${active ? "text-emerald-400" : "text-zinc-500"}`}>
                  {active ? "ON" : "OFF"}
                </span>
              </div>
            ))}
          </div>
        </Panel>

        <div className="lg:col-span-2">
          <Panel title="Live System Telemetry" subtitle="CPU & Memory usage (%)">
            <div className="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={telemetry}>
                  <XAxis dataKey="time" stroke="#52525b" fontSize={11} />
                  <YAxis domain={[0, 100]} stroke="#52525b" fontSize={11} />
                  <Tooltip contentStyle={{ backgroundColor: "#11161d", borderColor: "#27272a", fontSize: 12 }} />
                  <Area type="monotone" dataKey="cpu" stroke="#10b981" fill="#10b981" fillOpacity={0.18} name="CPU %" />
                  <Area type="monotone" dataKey="mem" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.12} name="Memory %" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Panel>
        </div>
      </div>

      <Panel title="Recent Security Events" subtitle="Correlated telemetry from AEGIS Sentinel">
        {events.length === 0 ? (
          <p className="text-xs text-zinc-500">No security events recorded yet.</p>
        ) : (
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {events.slice(0, 12).map((ev) => (
              <div key={ev.event_id} className="flex items-start justify-between gap-4 p-3 rounded-lg bg-[#0d1117] border border-zinc-800/70 text-xs">
                <div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge level={ev.severity} />
                    <span className="font-semibold text-zinc-200">{ev.title}</span>
                    <span className="text-zinc-500">[{ev.module}]</span>
                  </div>
                  <p className="text-zinc-400 mt-1">{ev.description}</p>
                </div>
                <span className="text-zinc-500 shrink-0">{new Date(ev.timestamp).toLocaleTimeString()}</span>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}

export function ProtectionPage() {
  const [defData, setDefData] = useState<any>(null);
  const [persData, setPersData] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    setBusy(true);
    try {
      const [d, p] = await Promise.all([aegisApi.defenderStatus(), aegisApi.persistence()]);
      setDefData(d);
      setPersData(p);
    } catch (e: any) {
      setMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const triggerDef = async (type: "QuickScan" | "FullScan") => {
    setMsg(null);
    try {
      const res = await aegisApi.triggerDefenderScan(type);
      setMsg(res.triggered ? `Defender ${type} completed (exit ${res.exit_code}).` : res.error || "Defender scan not available.");
    } catch (e: any) {
      setMsg(e.message);
    }
  };

  const st = defData?.status;

  return (
    <div className="space-y-6">
      {msg && <div className="p-3 rounded-lg bg-zinc-900 border border-zinc-700 text-xs text-amber-300">{msg}</div>}

      <Panel
        title="Windows Defender Integration"
        subtitle="Primary OS-level on-access antivirus bridge (never disables Defender)"
        action={
          <div className="flex gap-2">
            <button onClick={() => triggerDef("QuickScan")} className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white flex items-center gap-1.5">
              <Play className="w-3.5 h-3.5" /> Defender Quick Scan
            </button>
            <button onClick={load} className="px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs text-zinc-200 flex items-center gap-1.5">
              <RefreshCw className={`w-3.5 h-3.5 ${busy ? "animate-spin" : ""}`} /> Refresh
            </button>
          </div>
        }
      >
        {!st ? (
          <p className="text-xs text-zinc-500">Querying Windows Defender...</p>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800">
                <div className="text-zinc-400">WinDefend Service</div>
                <div className={`text-sm font-bold mt-1 ${st.service_status === "Running" ? "text-emerald-400" : "text-amber-400"}`}>
                  {st.service_status}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800">
                <div className="text-zinc-400">Real-Time Protection</div>
                <div className="text-sm font-bold mt-1 text-zinc-100">
                  {st.realtime_protection_enabled === null ? "Unavailable" : st.realtime_protection_enabled ? "Enabled" : "Disabled"}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800">
                <div className="text-zinc-400">Behavior Monitor</div>
                <div className="text-sm font-bold mt-1 text-zinc-100">
                  {st.behavior_monitor_enabled === null ? "Unavailable" : st.behavior_monitor_enabled ? "Enabled" : "Disabled"}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800">
                <div className="text-zinc-400">Signatures</div>
                <div className="text-sm font-bold mt-1 text-zinc-100">{st.signature_version || "N/A"}</div>
              </div>
            </div>
            {st.error && <div className="p-3 rounded-lg bg-amber-950/40 border border-amber-500/30 text-xs text-amber-300">{st.error}</div>}
          </div>
        )}
      </Panel>

      <Panel
        title="Persistence & Startup Integrity Inspection"
        subtitle={persData?.rootkit_scope_note || "Run/RunOnce keys, Startup folders, Scheduled Tasks, and WMI subscriptions"}
      >
        {!persData ? (
          <p className="text-xs text-zinc-500">Scanning Windows persistence locations...</p>
        ) : (
          <div className="space-y-3">
            <div className="flex gap-4 text-xs text-zinc-400">
              <span>Total entries: <strong className="text-zinc-100">{persData.total_items}</strong></span>
              <span>New vs baseline: <strong className="text-amber-300">{persData.new_items?.length || 0}</strong></span>
              <span>Suspicious: <strong className="text-red-400">{persData.suspicious_items?.length || 0}</strong></span>
            </div>
            <div className="max-h-72 overflow-y-auto border border-zinc-800 rounded-lg">
              <table className="w-full text-xs text-left">
                <thead className="bg-[#0d1117] text-zinc-400 uppercase">
                  <tr>
                    <th className="p-2.5">Category</th>
                    <th className="p-2.5">Name</th>
                    <th className="p-2.5">Command / Value</th>
                    <th className="p-2.5">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/60">
                  {(persData.items || []).slice(0, 60).map((it: any) => (
                    <tr key={it.item_key} className="hover:bg-zinc-900/40">
                      <td className="p-2.5 text-zinc-400">{it.category}</td>
                      <td className="p-2.5 font-medium text-zinc-200">{it.name}</td>
                      <td className="p-2.5 text-zinc-400 truncate max-w-md font-mono">{it.value}</td>
                      <td className="p-2.5">
                        <SeverityBadge level={it.suspicious ? "SUSPICIOUS" : "CLEAN"} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
