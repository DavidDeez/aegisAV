import React, { useEffect, useState } from "react";
import { RefreshCw, OctagonX, Ban, Shield } from "lucide-react";
import { aegisApi } from "../api/client";
import { Panel, SeverityBadge } from "../components/Badges";

export function ProcessMonitorPage() {
  const [procs, setProcs] = useState<any[]>([]);
  const [query, setQuery] = useState("");
  const [riskyOnly, setRiskyOnly] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const res = await aegisApi.processes();
    setProcs(res.processes || []);
  };

  useEffect(() => {
    load();
  }, []);

  const killProc = async (pid: number, name: string) => {
    if (!window.confirm(`Confirm terminating process '${name}' (PID ${pid})?`)) return;
    const res = await aegisApi.terminateProcess(pid);
    setMsg(res.terminated ? `Terminated PID ${pid} (${name}).` : res.error || "Failed to terminate.");
    load();
  };

  const filtered = procs.filter((p) => {
    if (riskyOnly && p.risk_category === "CLEAN") return false;
    if (!query.trim()) return true;
    const q = query.toLowerCase();
    return (
      String(p.pid).includes(q) ||
      (p.name || "").toLowerCase().includes(q) ||
      (p.cmdline || "").toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-4">
      {msg && <div className="p-3 rounded-md bg-[#131B2E] border border-white/10 text-xs font-mono text-amber-300">{msg}</div>}
      <Panel
        title={`Live Windows Process Monitor (${filtered.length} / ${procs.length})`}
        subtitle="Parent-child ancestry, LOLBAS catalog (251 binaries) & command-line inspection"
        action={
          <div className="flex items-center gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter PID, name, cmdline..."
              className="px-2.5 py-1.5 rounded-md bg-[#090D16] border border-white/10 text-xs font-mono text-slate-100 w-52 focus:outline-none focus:border-cyan-500"
            />
            <button
              onClick={() => setRiskyOnly((v) => !v)}
              className={`px-2.5 py-1.5 rounded-md text-[11px] font-mono border transition duration-150 ${
                riskyOnly
                  ? "bg-amber-500/20 text-amber-200 border-amber-500/45"
                  : "bg-[#090D16] text-slate-400 border-white/10 hover:text-slate-200"
              }`}
            >
              {riskyOnly ? "RISKY ONLY" : "ALL"}
            </button>
            <button onClick={load} className="px-3 py-1.5 rounded-md bg-white/[0.06] hover:bg-white/[0.1] border border-white/10 text-xs text-slate-100 flex items-center gap-1.5">
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
          </div>
        }
      >
        <div className="max-h-[600px] overflow-y-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[#090D16] text-slate-400 font-mono uppercase text-[10px] sticky top-0">
              <tr>
                <th className="p-2.5">PID</th>
                <th className="p-2.5">Process</th>
                <th className="p-2.5">Memory</th>
                <th className="p-2.5">Risk</th>
                <th className="p-2.5">Command Line</th>
                <th className="p-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {filtered.map((p) => (
                <tr key={p.pid} className="hover:bg-white/[0.03] transition duration-150">
                  <td className="p-2.5 font-mono tabular-nums text-slate-400">{p.pid}</td>
                  <td className="p-2.5 font-semibold text-slate-100">{p.name}</td>
                  <td className="p-2.5 font-mono tabular-nums text-slate-300">{p.memory_mb} MB</td>
                  <td className="p-2.5"><SeverityBadge level={p.risk_category} /></td>
                  <td className="p-2.5 font-mono text-slate-400 truncate max-w-md">{p.cmdline || p.exe || "-"}</td>
                  <td className="p-2.5 text-right">
                    <button
                      onClick={() => killProc(p.pid, p.name)}
                      className="px-2 py-1 rounded bg-red-500/15 hover:bg-red-500/30 border border-red-500/35 text-red-300 inline-flex items-center gap-1 transition duration-150"
                    >
                      <OctagonX className="w-3 h-3" /> End
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export function NetworkMonitorPage() {
  const [conns, setConns] = useState<any[]>([]);
  const [query, setQuery] = useState("");
  const [riskyOnly, setRiskyOnly] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const res = await aegisApi.network();
    setConns(res.connections || []);
  };

  useEffect(() => {
    load();
  }, []);

  const toggleBlock = async (ip: string, blocked: boolean) => {
    const res = blocked ? await aegisApi.unblockIp(ip) : await aegisApi.blockIp(ip);
    setMsg(res.blocked || res.unblocked ? `Firewall updated for ${ip}.` : res.error || "Firewall operation failed.");
    load();
  };

  const filtered = conns.filter((c) => {
    if (riskyOnly && c.risk_category === "CLEAN") return false;
    if (!query.trim()) return true;
    const q = query.toLowerCase();
    return (
      (c.process_name || "").toLowerCase().includes(q) ||
      (c.remote_address || "").toLowerCase().includes(q) ||
      (c.local_address || "").toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-4">
      {msg && <div className="p-3 rounded-md bg-[#131B2E] border border-white/10 text-xs font-mono text-amber-300">{msg}</div>}
      <Panel
        title={`Active Network Connections (${filtered.length} / ${conns.length})`}
        subtitle="Process-to-socket inventory matched against 2,500+ Feodo & IPsum IOCs + Windows Firewall control"
        action={
          <div className="flex items-center gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter process or IP..."
              className="px-2.5 py-1.5 rounded-md bg-[#090D16] border border-white/10 text-xs font-mono text-slate-100 w-48 focus:outline-none focus:border-cyan-500"
            />
            <button
              onClick={() => setRiskyOnly((v) => !v)}
              className={`px-2.5 py-1.5 rounded-md text-[11px] font-mono border transition duration-150 ${
                riskyOnly
                  ? "bg-amber-500/20 text-amber-200 border-amber-500/45"
                  : "bg-[#090D16] text-slate-400 border-white/10 hover:text-slate-200"
              }`}
            >
              {riskyOnly ? "RISKY ONLY" : "ALL"}
            </button>
            <button onClick={load} className="px-3 py-1.5 rounded-md bg-white/[0.06] hover:bg-white/[0.1] border border-white/10 text-xs text-slate-100 flex items-center gap-1.5">
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
          </div>
        }
      >
        <div className="max-h-[600px] overflow-y-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[#090D16] text-slate-400 font-mono uppercase text-[10px] sticky top-0">
              <tr>
                <th className="p-2.5">Process (PID)</th>
                <th className="p-2.5">Local</th>
                <th className="p-2.5">Remote</th>
                <th className="p-2.5">State</th>
                <th className="p-2.5">Risk</th>
                <th className="p-2.5 text-right">Firewall</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {filtered.map((c, idx) => (
                <tr key={idx} className="hover:bg-white/[0.03] transition duration-150">
                  <td className="p-2.5 font-medium text-slate-100">{c.process_name} <span className="font-mono text-slate-400">({c.pid})</span></td>
                  <td className="p-2.5 font-mono text-slate-400">{c.local_address}</td>
                  <td className="p-2.5 font-mono text-slate-200">{c.remote_address || "-"}</td>
                  <td className="p-2.5 font-mono text-slate-400">{c.status}</td>
                  <td className="p-2.5"><SeverityBadge level={c.risk_category} /></td>
                  <td className="p-2.5 text-right">
                    {c.remote_ip && (
                      <button
                        onClick={() => toggleBlock(c.remote_ip, c.blocked)}
                        className="px-2.5 py-1 rounded bg-white/[0.06] hover:bg-white/[0.12] border border-white/10 text-slate-200 inline-flex items-center gap-1 transition duration-150"
                      >
                        <Ban className="w-3 h-3 text-red-400" /> {c.blocked ? "Unblock" : "Block IP"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export function RansomwareDefensePage() {
  const [rw, setRw] = useState<any>(null);

  useEffect(() => {
    aegisApi.ransomware().then(setRw);
  }, []);

  return (
    <div className="space-y-6">
      <Panel title="Protected Folders & Behavioral Ransomware Shield" subtitle="Monitors rapid modifications, mass renames, suspicious extensions, and entropy spikes">
        <div className="space-y-2 text-xs">
          {(rw?.protected_folders || []).map((f: string) => (
            <div key={f} className="px-3 py-2 rounded-lg bg-[#0d1117] border border-emerald-500/20 flex items-center gap-2 text-zinc-200">
              <Shield className="w-4 h-4 text-emerald-400 shrink-0" />
              <span className="font-mono">{f}</span>
            </div>
          ))}
        </div>
      </Panel>

      <Panel title="Recent Ransomware Behavioral Alerts" subtitle="Real-time detections from sliding-window engine">
        {!rw?.recent_alerts?.length ? (
          <p className="text-xs text-emerald-400">No ransomware-like behavior detected.</p>
        ) : (
          <div className="space-y-2">
            {rw.recent_alerts.map((a: any, i: number) => (
              <div key={i} className="p-3 rounded-lg bg-red-950/30 border border-red-500/30 text-xs">
                <div className="flex items-center justify-between">
                  <SeverityBadge level={a.severity} />
                  <span className="text-zinc-400">{new Date(a.timestamp).toLocaleString()}</span>
                </div>
                <p className="text-zinc-200 mt-1.5">{(a.reasons || []).join("; ")}</p>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="Ransomware Recovery Guidance" subtitle="Honest incident response playbook — AEGIS never claims automatic decryption">
        <div className="space-y-3">
          {(rw?.recovery_guidance || []).map((g: any) => (
            <div key={g.step} className="p-3.5 rounded-lg bg-[#0d1117] border border-zinc-800 text-xs">
              <div className="font-semibold text-zinc-100">Step {g.step}: {g.title}</div>
              <p className="text-zinc-400 mt-1">{g.detail}</p>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
