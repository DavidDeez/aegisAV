import React from "react";
import { ShieldCheck, AlertTriangle, ShieldAlert, OctagonAlert, Info } from "lucide-react";

/**
 * Accessible SOC Severity Badge: always pairs Icon + Text + High-Contrast Color
 * (never relies on color alone).
 */
export function SeverityBadge({ level }: { level: string }) {
  const norm = (level || "CLEAN").toUpperCase();
  const config: Record<string, { cls: string; Icon: React.ComponentType<{ className?: string }> }> = {
    "CONFIRMED MALICIOUS": {
      cls: "bg-red-500/15 text-red-300 border-red-500/45",
      Icon: OctagonAlert,
    },
    AT_RISK: {
      cls: "bg-red-500/15 text-red-300 border-red-500/45",
      Icon: OctagonAlert,
    },
    "HIGH RISK": {
      cls: "bg-orange-500/15 text-orange-300 border-orange-500/45",
      Icon: ShieldAlert,
    },
    SUSPICIOUS: {
      cls: "bg-amber-500/15 text-amber-200 border-amber-500/45",
      Icon: AlertTriangle,
    },
    DEGRADED: {
      cls: "bg-amber-500/15 text-amber-200 border-amber-500/45",
      Icon: AlertTriangle,
    },
    INFORMATIONAL: {
      cls: "bg-sky-500/15 text-sky-300 border-sky-500/45",
      Icon: Info,
    },
    CLEAN: {
      cls: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
      Icon: ShieldCheck,
    },
    PROTECTED: {
      cls: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
      Icon: ShieldCheck,
    },
  };

  const entry = config[norm] || {
    cls: "bg-slate-800/80 text-slate-300 border-white/10",
    Icon: Info,
  };
  const Icon = entry.Icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase tracking-wider border ${entry.cls}`}
    >
      <Icon className="w-3 h-3 shrink-0" />
      <span>{norm}</span>
    </span>
  );
}

export function Panel({
  title,
  subtitle,
  action,
  children,
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-lg bg-[#101622] border border-white/[0.08] overflow-hidden">
      <div className="px-4 py-3 border-b border-white/[0.08] bg-[#131B2E]/60 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-100">{title}</h3>
          {subtitle && <p className="text-[11px] text-slate-400 mt-0.5">{subtitle}</p>}
        </div>
        {action}
      </div>
      <div className="p-4">{children}</div>
    </section>
  );
}

export function StatCard({
  label,
  value,
  sub,
  tone = "neutral",
}: {
  label: string;
  value: string | number;
  sub?: string;
  tone?: "emerald" | "amber" | "red" | "neutral";
}) {
  const accent = {
    emerald: "text-emerald-400",
    amber: "text-amber-300",
    red: "text-red-400",
    neutral: "text-slate-100",
  }[tone];
  const bar = {
    emerald: "bg-emerald-500",
    amber: "bg-amber-400",
    red: "bg-red-500",
    neutral: "bg-cyan-500/70",
  }[tone];
  return (
    <div className="rounded-lg bg-[#101622] border border-white/[0.08] hover:border-white/[0.15] transition duration-150 p-4 relative overflow-hidden">
      <div className={`absolute top-0 left-0 right-0 h-[2px] ${bar} opacity-75`} />
      <div className="text-[10px] font-mono uppercase tracking-widest text-slate-400">{label}</div>
      <div className={`text-2xl font-mono font-semibold tabular-nums mt-1.5 ${accent}`}>{value}</div>
      {sub && <div className="text-[11px] text-slate-400 mt-1 truncate">{sub}</div>}
    </div>
  );
}
