import React, { useEffect, useState } from "react";
import { Play, Pause, Square, FolderSearch, HardDrive, RefreshCw, ShieldAlert } from "lucide-react";
import { aegisApi } from "../api/client";
import { Panel, SeverityBadge } from "../components/Badges";

export function ScanCenterPage() {
  const [data, setData] = useState<any>(null);
  const [customPath, setCustomPath] = useState("");
  const [singleResult, setSingleResult] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = async () => {
    try {
      setData(await aegisApi.scans());
    } catch (e: any) {
      setErr(e.message);
    }
  };

  useEffect(() => {
    load();
    const id = setInterval(load, 2500);
    return () => clearInterval(id);
  }, []);

  const runScan = async (mode: string, targets?: string[]) => {
    setErr(null);
    try {
      await aegisApi.startScan(mode, targets);
      await load();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const scanOneFile = async () => {
    if (!customPath.trim()) return;
    setErr(null);
    try {
      const res = await aegisApi.scanFile(customPath.trim());
      setSingleResult(res);
      await load();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const active = data?.active_scan;
  const pct =
    active && active.files_total_estimate > 0
      ? Math.min(100, Math.round((active.files_scanned / active.files_total_estimate) * 100))
      : 0;

  return (
    <div className="space-y-6">
      {err && <div className="p-3 rounded-lg bg-red-950/50 border border-red-500/40 text-xs text-red-300">{err}</div>}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <button
          onClick={() => runScan("quick")}
          className="p-5 rounded-xl bg-[#11161d] border border-emerald-500/30 hover:border-emerald-400 text-left transition"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-bold text-white">Quick Scan</span>
            <Play className="w-4 h-4 text-emerald-400" />
          </div>
          <p className="text-xs text-zinc-400 mt-1.5">Downloads, Desktop, Temp, and Windows Startup locations.</p>
        </button>

        <button
          onClick={() => runScan("full")}
          className="p-5 rounded-xl bg-[#11161d] border border-zinc-800 hover:border-sky-400 text-left transition"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-bold text-white">Full Scan</span>
            <HardDrive className="w-4 h-4 text-sky-400" />
          </div>
          <p className="text-xs text-zinc-400 mt-1.5">Deep inspection across user profile and ProgramData directories.</p>
        </button>

        <button
          onClick={() => runScan("removable")}
          className="p-5 rounded-xl bg-[#11161d] border border-zinc-800 hover:border-amber-400 text-left transition"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-bold text-white">Removable Drive Scan</span>
            <FolderSearch className="w-4 h-4 text-amber-400" />
          </div>
          <p className="text-xs text-zinc-400 mt-1.5">Scan connected USB and external removable storage volumes.</p>
        </button>
      </div>

      <Panel title="Custom Path or Single-File Inspection" subtitle="Run Hash, YARA, ClamAV, Static PE, Heuristic & ML layers on any local file or folder">
        <div className="flex gap-2">
          <input
            value={customPath}
            onChange={(e) => setCustomPath(e.target.value)}
            placeholder="C:\Users\...\Downloads\file.exe or folder path"
            className="flex-1 px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100 focus:outline-none focus:border-emerald-500"
          />
          <button
            onClick={() => customPath.trim() && runScan("custom", [customPath.trim()])}
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
          >
            Scan Folder
          </button>
          <button
            onClick={scanOneFile}
            className="px-4 py-2 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs font-semibold text-zinc-100"
          >
            Inspect File
          </button>
        </div>

        {singleResult && (
          <div className="mt-4 p-4 rounded-lg bg-[#0d1117] border border-zinc-800 text-xs space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-mono text-zinc-200">{singleResult.file_path}</span>
              <SeverityBadge level={singleResult.category} />
            </div>
            <div className="text-zinc-400">
              Risk Score: <strong className="text-white">{singleResult.risk_score}/100</strong> • Source: {singleResult.primary_source} • SHA-256: <span className="font-mono">{singleResult.sha256 || "N/A"}</span>
            </div>
            {singleResult.evidence?.length > 0 && (
              <ul className="space-y-1 pt-1 text-amber-300">
                {singleResult.evidence.map((ev: any, i: number) => (
                  <li key={i}>• [{ev.source}] {ev.description} (+{ev.severity_points})</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </Panel>

      {active && (active.status === "running" || active.status === "paused") && (
        <Panel
          title={`Active Scan: ${active.mode.toUpperCase()} (${active.status.toUpperCase()})`}
          subtitle={active.current_path || "Enumerating files..."}
          action={
            <div className="flex gap-2">
              {active.status === "running" ? (
                <button onClick={() => aegisApi.pauseScan().then(load)} className="px-3 py-1 rounded bg-amber-600 text-xs text-white flex items-center gap-1">
                  <Pause className="w-3.5 h-3.5" /> Pause
                </button>
              ) : (
                <button onClick={() => aegisApi.resumeScan().then(load)} className="px-3 py-1 rounded bg-emerald-600 text-xs text-white flex items-center gap-1">
                  <Play className="w-3.5 h-3.5" /> Resume
                </button>
              )}
              <button onClick={() => aegisApi.cancelScan().then(load)} className="px-3 py-1 rounded bg-red-600 text-xs text-white flex items-center gap-1">
                <Square className="w-3.5 h-3.5" /> Cancel
              </button>
            </div>
          }
        >
          <div className="w-full h-2.5 bg-zinc-800 rounded-full overflow-hidden">
            <div className="h-full bg-emerald-500 transition-all" style={{ width: `${pct}%` }} />
          </div>
          <div className="flex justify-between text-xs text-zinc-400 mt-2">
            <span>{active.files_scanned} / {active.files_total_estimate} files ({pct}%)</span>
            <span>Threats discovered: <strong className={active.threats_found > 0 ? "text-red-400" : "text-emerald-400"}>{active.threats_found}</strong></span>
            <span>ETA: {active.eta_seconds !== null ? `${active.eta_seconds}s` : "calculating"}</span>
          </div>
        </Panel>
      )}

      <Panel title="Scan History" subtitle="Persisted in SQLite with audit trail">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[#0d1117] text-zinc-400 uppercase">
              <tr>
                <th className="p-2.5">Mode</th>
                <th className="p-2.5">Status</th>
                <th className="p-2.5">Files Scanned</th>
                <th className="p-2.5">Threats</th>
                <th className="p-2.5">Started</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {(data?.history || []).map((s: any) => (
                <tr key={s.scan_id} className="hover:bg-zinc-900/40">
                  <td className="p-2.5 font-semibold uppercase text-zinc-200">{s.mode}</td>
                  <td className="p-2.5 text-zinc-300">{s.status}</td>
                  <td className="p-2.5 text-zinc-300">{s.files_scanned}</td>
                  <td className="p-2.5">
                    <span className={s.threats_found > 0 ? "text-red-400 font-bold" : "text-emerald-400"}>{s.threats_found}</span>
                  </td>
                  <td className="p-2.5 text-zinc-400">{new Date(s.started_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export function ThreatIntelPage() {
  const [ti, setTi] = useState<any>(null);
  const [iocQuery, setIocQuery] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);

  const load = async () => setTi(await aegisApi.threatIntel());

  useEffect(() => {
    load();
  }, []);

  const reloadYara = async () => {
    const res = await aegisApi.reloadYara();
    setMsg(`Reloaded ${res.reloaded_files} YARA rule file(s).${res.error ? ` Error: ${res.error}` : ""}`);
    load();
  };

  const syncFeeds = async () => {
    setSyncing(true);
    setMsg(null);
    try {
      const res = await aegisApi.syncThreatIntel();
      const f = res.feeds || {};
      setMsg(
        `Synced open-source feeds — Neo23x0 YARA: ${f.neo23x0_yara?.ingested || 0} files, ` +
          `LOLBAS: ${f.lolbas?.ingested || 0} binaries, ` +
          `Feodo C2 IPs: ${f.feodo_tracker?.ingested || 0}, ` +
          `IPsum L5+ IPs: ${f.stamparm_ipsum?.ingested || 0}.`
      );
      await load();
    } catch (e: any) {
      setMsg(`Sync failed: ${e.message}`);
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-5">
      {msg && <div className="p-3 rounded-md bg-[#121720] border border-[#2a3444] text-xs font-mono text-emerald-300">{msg}</div>}
      <Panel
        title="Local Threat Intelligence & Open-Source Feeds"
        subtitle="Offline-capable SQLite IOCs synced from Neo23x0/signature-base, LOLBAS, abuse.ch Feodo Tracker, and stamparm/ipsum"
        action={
          <div className="flex gap-2">
            <button
              onClick={syncFeeds}
              disabled={syncing}
              className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncing ? "animate-spin" : ""}`} />
              {syncing ? "Syncing Feeds..." : "Sync GitHub Feeds"}
            </button>
            <button onClick={reloadYara} className="px-3 py-1.5 rounded bg-[#1a222d] hover:bg-[#242f3d] border border-[#2a3444] text-xs text-zinc-200 flex items-center gap-1.5">
              <RefreshCw className="w-3.5 h-3.5" /> Reload YARA
            </button>
          </div>
        }
      >
        {!ti ? (
          <p className="text-xs text-zinc-500">Loading threat intelligence...</p>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
              <div className="p-3 rounded bg-[#0a0d12] border border-[#1e2530]">
                <div className="text-[10px] font-mono uppercase text-zinc-500">SHA-256 Hashes</div>
                <div className="text-lg font-mono font-semibold text-white mt-1 tabular-nums">{ti.summary?.ioc_counts?.sha256 || 0}</div>
              </div>
              <div className="p-3 rounded bg-[#0a0d12] border border-[#1e2530]">
                <div className="text-[10px] font-mono uppercase text-zinc-500">Malicious IPs / Domains</div>
                <div className="text-lg font-mono font-semibold text-white mt-1 tabular-nums">
                  {(ti.summary?.ioc_counts?.ip || 0) + (ti.summary?.ioc_counts?.domain || 0)}
                </div>
              </div>
              <div className="p-3 rounded bg-[#0a0d12] border border-[#1e2530]">
                <div className="text-[10px] font-mono uppercase text-zinc-500">YARA Rule Files</div>
                <div className="text-lg font-mono font-semibold text-emerald-400 mt-1 tabular-nums">{ti.summary?.yara_rule_files?.length || 0}</div>
              </div>
              <div className="p-3 rounded bg-[#0a0d12] border border-[#1e2530]">
                <div className="text-[10px] font-mono uppercase text-zinc-500">LOLBAS Binaries</div>
                <div className="text-lg font-mono font-semibold text-sky-400 mt-1 tabular-nums">{ti.lolbas_count || 0}</div>
              </div>
              <div className="p-3 rounded bg-[#0a0d12] border border-[#1e2530]">
                <div className="text-[10px] font-mono uppercase text-zinc-500">ClamAV Engine</div>
                <div className={`text-sm font-mono font-semibold mt-1.5 ${ti.summary?.clamav_available ? "text-emerald-400" : "text-zinc-500"}`}>
                  {ti.summary?.clamav_available ? "INSTALLED" : "OPTIONAL"}
                </div>
              </div>
            </div>

            {ti.community_sources && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                {ti.community_sources.map((src: any) => (
                  <a
                    key={src.name}
                    href={src.url}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center justify-between px-3 py-2 rounded bg-[#0a0d12] border border-[#1e2530] hover:border-zinc-600 transition"
                  >
                    <span className="font-mono text-zinc-200">{src.name}</span>
                    <span className="text-[11px] text-zinc-500">{src.type}</span>
                  </a>
                ))}
              </div>
            )}
          </div>
        )}
      </Panel>

      {ti?.ml_model?.metrics && Object.keys(ti.ml_model.metrics).length > 0 && (
        <Panel title="Local PE Machine Learning Classifier (Advisory Only)" subtitle={ti.ml_model.metrics.policy_note}>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800"><div className="text-zinc-400">Precision</div><div className="text-base font-bold text-emerald-400 mt-1">{(ti.ml_model.metrics.precision * 100).toFixed(1)}%</div></div>
            <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800"><div className="text-zinc-400">Recall</div><div className="text-base font-bold text-emerald-400 mt-1">{(ti.ml_model.metrics.recall * 100).toFixed(1)}%</div></div>
            <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800"><div className="text-zinc-400">F1 Score</div><div className="text-base font-bold text-emerald-400 mt-1">{(ti.ml_model.metrics.f1_score * 100).toFixed(1)}%</div></div>
            <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800"><div className="text-zinc-400">False Positive Rate</div><div className="text-base font-bold text-amber-300 mt-1">{(ti.ml_model.metrics.false_positive_rate * 100).toFixed(2)}%</div></div>
            <div className="p-3 rounded-lg bg-[#0d1117] border border-zinc-800"><div className="text-zinc-400">ROC-AUC</div><div className="text-base font-bold text-sky-400 mt-1">{ti.ml_model.metrics.roc_auc}</div></div>
          </div>
        </Panel>
      )}

      <Panel
        title="Active IOC Indicators"
        subtitle="Verified local indicators"
        action={
          <input
            value={iocQuery}
            onChange={(e) => setIocQuery(e.target.value)}
            placeholder="Search IP, hash, threat..."
            className="px-2.5 py-1.5 rounded-md bg-[#090D16] border border-white/10 text-xs font-mono text-slate-100 w-56 focus:outline-none focus:border-cyan-500"
          />
        }
      >
        <div className="max-h-72 overflow-y-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[#090D16] text-slate-400 font-mono uppercase text-[10px] sticky top-0">
              <tr>
                <th className="p-2.5">Type</th>
                <th className="p-2.5">Indicator</th>
                <th className="p-2.5">Threat Name</th>
                <th className="p-2.5">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {(ti?.iocs || [])
                .filter((ioc: any) => {
                  if (!iocQuery.trim()) return true;
                  const q = iocQuery.toLowerCase();
                  return (
                    (ioc.value || "").toLowerCase().includes(q) ||
                    (ioc.threat_name || "").toLowerCase().includes(q) ||
                    (ioc.ioc_type || "").toLowerCase().includes(q)
                  );
                })
                .map((ioc: any, idx: number) => (
                  <tr key={idx} className="hover:bg-white/[0.03] transition duration-150">
                    <td className="p-2.5 font-mono uppercase text-slate-400">{ioc.ioc_type}</td>
                    <td className="p-2.5 font-mono text-slate-200 truncate max-w-xs">{ioc.value}</td>
                    <td className="p-2.5 text-slate-200">{ioc.threat_name}</td>
                    <td className="p-2.5"><SeverityBadge level={ioc.severity} /></td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
