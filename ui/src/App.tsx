import React, { useEffect, useState } from "react";
import {
  Shield,
  ShieldCheck,
  ScanSearch,
  Database,
  Cpu,
  Network,
  Lock,
  Archive,
  FileText,
  Settings,
  KeyRound,
} from "lucide-react";
import { aegisApi, setManualToken } from "./api/client";
import { OverviewPage, ProtectionPage } from "./pages/OverviewAndProtection";
import { ScanCenterPage, ThreatIntelPage } from "./pages/ScanAndIntel";
import { ProcessMonitorPage, NetworkMonitorPage, RansomwareDefensePage } from "./pages/MonitorsAndDefense";
import { QuarantinePage, ReportsPage, SettingsPage } from "./pages/QuarantineReportsSettings";

type NavKey =
  | "overview"
  | "protection"
  | "scans"
  | "intel"
  | "processes"
  | "network"
  | "ransomware"
  | "quarantine"
  | "reports"
  | "settings";

const NAV_ITEMS: { key: NavKey; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { key: "overview", label: "Overview", icon: Shield },
  { key: "protection", label: "Protection", icon: ShieldCheck },
  { key: "scans", label: "Scan Center", icon: ScanSearch },
  { key: "intel", label: "Threat Intelligence", icon: Database },
  { key: "processes", label: "Process Monitor", icon: Cpu },
  { key: "network", label: "Network Monitor", icon: Network },
  { key: "ransomware", label: "Ransomware Defence", icon: Lock },
  { key: "quarantine", label: "Quarantine", icon: Archive },
  { key: "reports", label: "Security Reports", icon: FileText },
  { key: "settings", label: "Settings", icon: Settings },
];

export default function App() {
  const [nav, setNav] = useState<NavKey>("overview");
  const [overview, setOverview] = useState<any>(null);
  const [events, setEvents] = useState<any[]>([]);
  const [telemetry, setTelemetry] = useState<any[]>([]);
  const [authError, setAuthError] = useState<string | null>(null);
  const [tokenInput, setTokenInput] = useState("");

  const poll = async () => {
    try {
      const [ov, th] = await Promise.all([aegisApi.overview(), aegisApi.threats()]);
      setOverview(ov);
      setEvents(th.events || []);
      setAuthError(null);
      setTelemetry((prev) => [
        ...prev.slice(-19),
        {
          time: new Date().toLocaleTimeString([], { minute: "2-digit", second: "2-digit" }),
          cpu: Math.round(ov.system_health?.cpu_percent || 0),
          mem: Math.round(ov.system_health?.memory_percent || 0),
        },
      ]);
    } catch (e: any) {
      setAuthError(e.message || "Unable to connect to AEGIS Sentinel engine on 127.0.0.1:17842");
    }
  };

  useEffect(() => {
    poll();
    const id = setInterval(poll, 4000);
    return () => clearInterval(id);
  }, []);

  const applyToken = (e: React.FormEvent) => {
    e.preventDefault();
    setManualToken(tokenInput);
    poll();
  };

  return (
    <div className="min-h-screen flex bg-[#090c10] text-zinc-100">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 bg-[#0d1117] border-r border-zinc-800/80 flex flex-col">
        <div className="px-5 py-5 border-b border-zinc-800/80 flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center">
            <Shield className="w-5 h-5 text-emerald-400" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wider text-white">AEGIS AV</div>
            <div className="text-[11px] text-zinc-400">Autonomous Endpoint Guard</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map(({ key, label, icon: Icon }) => {
            const active = nav === key;
            return (
              <button
                key={key}
                onClick={() => setNav(key)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-xs font-medium transition ${
                  active
                    ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                    : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200 border border-transparent"
                }`}
              >
                <Icon className={`w-4 h-4 ${active ? "text-emerald-400" : "text-zinc-500"}`} />
                <span>{label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-zinc-800/80 text-[11px] text-zinc-500">
          <div>Local IPC: 127.0.0.1:17842</div>
          <div className="mt-0.5">Offline-first • Zero SaaS</div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 flex flex-col min-w-0">
        <header className="h-14 px-6 border-b border-zinc-800/80 bg-[#0d1117]/70 backdrop-blur flex items-center justify-between">
          <h1 className="text-sm font-semibold text-zinc-100">
            {NAV_ITEMS.find((n) => n.key === nav)?.label}
          </h1>
          <div className="flex items-center gap-3 text-xs">
            <span className={`w-2 h-2 rounded-full ${authError ? "bg-red-500" : "bg-emerald-400"}`} />
            <span className="text-zinc-400">{authError ? "Engine Disconnected / Auth Required" : "Sentinel Connected"}</span>
          </div>
        </header>

        <div className="flex-1 p-6 overflow-y-auto">
          {authError ? (
            <div className="max-w-2xl mx-auto mt-8 space-y-5">
              <div className="p-6 rounded-xl bg-gradient-to-br from-emerald-950/50 via-[#11161d] to-[#11161d] border border-emerald-500/30 space-y-3">
                <div className="flex items-center justify-between gap-4">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center">
                      <Shield className="w-6 h-6 text-emerald-400" />
                    </div>
                    <div>
                      <h2 className="text-lg font-bold text-white">AEGIS AV — Windows Endpoint Protection</h2>
                      <p className="text-xs text-zinc-400">Offline-first autonomous antivirus &amp; EDR for Windows 10/11 (x64)</p>
                    </div>
                  </div>
                  <a
                    href="https://github.com/DavidDeez/aegisAV"
                    target="_blank"
                    rel="noreferrer"
                    className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white shrink-0"
                  >
                    Download on GitHub
                  </a>
                </div>
                <p className="text-xs text-zinc-300 leading-relaxed">
                  AEGIS AV runs its security engine locally on your Windows PC (<code className="text-emerald-300">127.0.0.1:17842</code>) with Hash, YARA, Static PE, Heuristic, Ransomware, Process, Persistence, Network, and Windows Defender layers — never uploading private files to the cloud.
                </p>
                <div className="p-3 rounded-lg bg-[#090c10] border border-zinc-800 font-mono text-[11px] text-zinc-300 space-y-1">
                  <div className="text-zinc-500"># Install &amp; start AEGIS AV on Windows 10/11 (PowerShell)</div>
                  <div>git clone https://github.com/DavidDeez/aegisAV.git</div>
                  <div>cd aegisAV &amp;&amp; powershell -ExecutionPolicy Bypass -File .\installer\install_aegis.ps1</div>
                  <div>.\engine\.venv\Scripts\python.exe -m aegis_engine.cli run</div>
                </div>
              </div>

              <div className="p-6 rounded-xl bg-[#11161d] border border-zinc-800 space-y-4">
                <div className="flex items-center gap-2 text-amber-400 font-semibold text-sm">
                  <KeyRound className="w-4 h-4" /> Connect to Local AEGIS Sentinel Engine
                </div>
                <p className="text-xs text-zinc-400">{authError}</p>
                <p className="text-xs text-zinc-500">
                  In Tauri desktop mode, the IPC token is read automatically from <code className="text-zinc-300">%LOCALAPPDATA%\AEGIS_AV\ipc.token</code>. To connect this web console to your local engine, paste your local token below:
                </p>
                <form onSubmit={applyToken} className="flex gap-2">
                  <input
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder="Paste local ipc.token"
                    className="flex-1 px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
                  />
                  <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white">
                    Connect
                  </button>
                </form>
              </div>
            </div>
          ) : (
            <>
              {nav === "overview" && <OverviewPage overview={overview} events={events} telemetry={telemetry} />}
              {nav === "protection" && <ProtectionPage />}
              {nav === "scans" && <ScanCenterPage />}
              {nav === "intel" && <ThreatIntelPage />}
              {nav === "processes" && <ProcessMonitorPage />}
              {nav === "network" && <NetworkMonitorPage />}
              {nav === "ransomware" && <RansomwareDefensePage />}
              {nav === "quarantine" && <QuarantinePage />}
              {nav === "reports" && <ReportsPage />}
              {nav === "settings" && <SettingsPage />}
            </>
          )}
        </div>
      </main>
    </div>
  );
}
