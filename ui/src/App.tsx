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
  Download,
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

const NAV_GROUPS: {
  group: string;
  items: { key: NavKey; label: string; icon: React.ComponentType<{ className?: string }> }[];
}[] = [
  {
    group: "COMMAND",
    items: [
      { key: "overview", label: "Overview", icon: Shield },
      { key: "protection", label: "Protection", icon: ShieldCheck },
      { key: "scans", label: "Scan Center", icon: ScanSearch },
    ],
  },
  {
    group: "DETECTION & HUNTING",
    items: [
      { key: "intel", label: "Threat Intelligence", icon: Database },
      { key: "processes", label: "Process Monitor", icon: Cpu },
      { key: "network", label: "Network Monitor", icon: Network },
      { key: "ransomware", label: "Ransomware Defence", icon: Lock },
    ],
  },
  {
    group: "CONTAINMENT & SYSTEM",
    items: [
      { key: "quarantine", label: "Quarantine", icon: Archive },
      { key: "reports", label: "Security Reports", icon: FileText },
      { key: "settings", label: "Settings", icon: Settings },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export default function App() {
  const [nav, setNav] = useState<NavKey>("overview");
  const [overview, setOverview] = useState<any>(null);
  const [events, setEvents] = useState<any[]>([]);
  const [telemetry, setTelemetry] = useState<any[]>([]);
  const [authError, setAuthError] = useState<string | null>(null);
  const [tokenInput, setTokenInput] = useState("");
  const [downloads, setDownloads] = useState<{
    version: string;
    windows: { url: string; sizeMb: string | null; direct: boolean };
    macos: { url: string; sizeMb: string | null; direct: boolean };
    linux: { url: string; sizeMb: string | null; direct: boolean };
  }>({
    version: "v1.2.0",
    windows: { url: "https://github.com/DavidDeez/aegisAV/releases/latest", sizeMb: null, direct: false },
    macos: { url: "https://github.com/DavidDeez/aegisAV/releases/latest", sizeMb: null, direct: false },
    linux: { url: "https://github.com/DavidDeez/aegisAV/releases/latest", sizeMb: null, direct: false },
  });

  const detectedOs: "windows" | "macos" | "linux" =
    typeof navigator !== "undefined" && /mac/i.test(navigator.userAgent)
      ? "macos"
      : typeof navigator !== "undefined" && /linux/i.test(navigator.userAgent)
      ? "linux"
      : "windows";

  useEffect(() => {
    fetch("https://api.github.com/repos/DavidDeez/aegisAV/releases/latest")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!data) return;
        const assets: any[] = data.assets || [];
        const fallback = data.html_url || "https://github.com/DavidDeez/aegisAV/releases/latest";
        const findAsset = (exts: string[]) =>
          assets.find((a) => typeof a.name === "string" && exts.some((e) => a.name.toLowerCase().endsWith(e)));

        const toEntry = (asset: any) =>
          asset?.browser_download_url
            ? {
                url: asset.browser_download_url,
                sizeMb: asset.size ? `${(asset.size / (1024 * 1024)).toFixed(1)} MB` : null,
                direct: true,
              }
            : { url: fallback, sizeMb: null, direct: false };

        setDownloads({
          version: data.tag_name || "v1.2.0",
          windows: toEntry(findAsset([".exe", ".msi"])),
          macos: toEntry(findAsset([".dmg"])),
          linux: toEntry(findAsset([".appimage", ".deb"])),
        });
      })
      .catch(() => {
        // Keep fallback releases URL when offline
      });
  }, []);

  const primaryDownload = downloads[detectedOs];
  const primaryLabel =
    detectedOs === "macos" ? "macOS (.dmg)" : detectedOs === "linux" ? "Linux (.AppImage / .deb)" : "Windows (.exe)";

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
    <div className="min-h-screen flex bg-[#0B0D10] text-neutral-100">
      {/* Quiet Monochrome Navigation Rail */}
      <aside className="w-60 shrink-0 bg-[#0E1115] border-r border-white/[0.07] flex flex-col">
        <div className="px-4 h-14 border-b border-white/[0.07] flex items-center gap-2.5">
          <div className="w-7 h-7 rounded bg-white/[0.05] border border-white/[0.09] flex items-center justify-center">
            <Shield className="w-4 h-4 text-emerald-400" />
          </div>
          <div>
            <div className="text-xs font-mono font-semibold tracking-widest text-neutral-100">AEGIS AV</div>
            <div className="text-[10px] text-neutral-500">Windows x64 EDR</div>
          </div>
        </div>

        <nav className="flex-1 p-2.5 space-y-5 overflow-y-auto">
          {NAV_GROUPS.map(({ group, items }) => (
            <div key={group} className="space-y-0.5">
              <div className="px-2.5 pb-1 text-[10px] font-mono uppercase tracking-widest text-neutral-500">
                {group}
              </div>
              {items.map(({ key, label, icon: Icon }) => {
                const active = nav === key;
                const qCount = key === "quarantine" ? overview?.quarantined_count || 0 : 0;
                return (
                  <button
                    key={key}
                    onClick={() => setNav(key)}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded text-xs font-medium transition duration-150 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-emerald-500/60 ${
                      active
                        ? "bg-white/[0.08] text-white"
                        : "text-neutral-400 hover:bg-white/[0.04] hover:text-neutral-200"
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className={`w-3.5 h-3.5 ${active ? "text-emerald-400" : "text-neutral-500"}`} />
                      <span>{label}</span>
                    </span>
                    {qCount > 0 && (
                      <span className="px-1.5 py-0.5 rounded bg-red-500/15 border border-red-500/30 text-[10px] font-mono text-red-300 tabular-nums">
                        {qCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="px-4 py-3 border-t border-white/[0.07] font-mono text-[10px] text-neutral-500">
          127.0.0.1:17842
        </div>
      </aside>

      {/* Main Workspace */}
      <main className="flex-1 flex flex-col min-w-0">
        <header className="h-14 px-6 border-b border-white/[0.07] bg-[#0B0D10] flex items-center justify-between">
          <div className="flex items-center gap-3">
            <h1 className="text-sm font-semibold text-neutral-100">
              {ALL_NAV_ITEMS.find((n) => n.key === nav)?.label}
            </h1>
            {overview?.protection_state && (
              <span className="hidden sm:inline-block text-[10px] font-mono text-neutral-500 border-l border-white/[0.08] pl-3">
                STATUS:{" "}
                <strong
                  className={
                    overview.protection_state === "PROTECTED"
                      ? "text-emerald-400"
                      : overview.protection_state === "AT_RISK"
                      ? "text-red-400"
                      : "text-amber-300"
                  }
                >
                  {overview.protection_state}
                </strong>
              </span>
            )}
          </div>
          <div className="flex items-center gap-4 text-xs">
            <a
              href={primaryDownload.url}
              target={primaryDownload.direct ? undefined : "_blank"}
              rel="noreferrer"
              className="px-3 py-1.5 rounded bg-white/[0.06] hover:bg-white/[0.11] border border-white/[0.1] text-neutral-100 font-medium inline-flex items-center gap-1.5 transition duration-150"
            >
              <Download className="w-3.5 h-3.5 text-emerald-400" />
              Download {primaryLabel}
            </a>
            <div className="flex items-center gap-2 font-mono text-[11px]">
              <span className={`w-1.5 h-1.5 rounded-full ${authError ? "bg-red-500" : "bg-emerald-400"}`} />
              <span className={authError ? "text-neutral-500" : "text-neutral-300"}>
                {authError ? "OFFLINE" : "LIVE"}
              </span>
            </div>
          </div>
        </header>

        <div className="flex-1 p-6 overflow-y-auto">
          {authError ? (
            <div className="max-w-2xl mx-auto mt-6 space-y-4">
              <div className="p-5 rounded-md bg-[#111418] border border-white/[0.07] space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.07] pb-4">
                  <div>
                    <div className="text-[10px] font-mono uppercase tracking-widest text-emerald-400">LOCAL ENDPOINT AGENT • WINDOWS • MACOS • LINUX</div>
                    <h2 className="text-base font-semibold text-neutral-100 mt-0.5">AEGIS AV — Autonomous Endpoint Guard</h2>
                  </div>
                  <a
                    href="https://github.com/DavidDeez/aegisAV"
                    target="_blank"
                    rel="noreferrer"
                    className="px-3 py-1.5 rounded bg-white/[0.05] hover:bg-white/[0.1] border border-white/[0.09] text-xs font-mono text-neutral-200 shrink-0"
                  >
                    GitHub ({downloads.version})
                  </a>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  {[
                    { key: "windows", label: "Windows x64", ext: ".exe installer", entry: downloads.windows },
                    { key: "macos", label: "macOS Apple Silicon", ext: ".dmg bundle", entry: downloads.macos },
                    { key: "linux", label: "Linux x64", ext: ".AppImage / .deb", entry: downloads.linux },
                  ].map((item) => (
                    <a
                      key={item.key}
                      href={item.entry.url}
                      target={item.entry.direct ? undefined : "_blank"}
                      rel="noreferrer"
                      className={`p-3 rounded border transition duration-150 flex flex-col justify-between gap-1 ${
                        detectedOs === item.key
                          ? "bg-emerald-500/10 border-emerald-500/40 hover:bg-emerald-500/15"
                          : "bg-[#0B0D10] border-white/[0.08] hover:border-white/[0.18]"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold text-neutral-100">{item.label}</span>
                        <Download className="w-3.5 h-3.5 text-emerald-400" />
                      </div>
                      <div className="text-[11px] font-mono text-neutral-400">
                        {item.ext}
                        {item.entry.sizeMb ? ` • ${item.entry.sizeMb}` : ""}
                      </div>
                    </a>
                  ))}
                </div>
                <p className="text-xs text-zinc-400 leading-relaxed">
                  AEGIS AV operates locally on <code className="text-zinc-200 font-mono">127.0.0.1:17842</code> using Hash, YARA (<code className="text-zinc-300">Neo23x0/signature-base</code>), LOLBAS (<code className="text-zinc-300">LOLBAS-Project</code>), Feodo/IPsum threat feeds, Static PE, Ransomware Defence, and Windows Defender integration.
                </p>
                <div className="p-3 rounded bg-[#0a0d12] border border-[#1e2530] font-mono text-[11px] text-zinc-300 space-y-1">
                  <div className="text-zinc-500"># Install, sync open-source feeds, and run AEGIS Sentinel</div>
                  <div>git clone https://github.com/DavidDeez/aegisAV.git</div>
                  <div>cd aegisAV &amp;&amp; powershell -ExecutionPolicy Bypass -File .\installer\install_aegis.ps1</div>
                  <div>.\engine\.venv\Scripts\python.exe -m aegis_engine.cli sync-feeds</div>
                  <div>.\engine\.venv\Scripts\python.exe -m aegis_engine.cli run</div>
                </div>
              </div>

              <div className="p-5 rounded-md bg-[#0f1319] border border-[#1e2530] space-y-3">
                <div className="flex items-center gap-2 text-amber-400 font-mono uppercase tracking-wider text-xs font-semibold">
                  <KeyRound className="w-3.5 h-3.5" /> Local IPC Authentication
                </div>
                <p className="text-xs font-mono text-zinc-400">{authError}</p>
                <p className="text-[11px] text-zinc-500">
                  Desktop mode reads <code className="text-zinc-300">%LOCALAPPDATA%\AEGIS_AV\ipc.token</code> automatically. For browser access, paste your local token:
                </p>
                <form onSubmit={applyToken} className="flex gap-2">
                  <input
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder="Paste local ipc.token"
                    className="flex-1 px-3 py-1.5 rounded bg-[#0a0d12] border border-[#2a3444] font-mono text-xs text-zinc-100 focus:outline-none focus:border-emerald-500"
                  />
                  <button type="submit" className="px-4 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white">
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
