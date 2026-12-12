import React from "react";
import { ShieldCheck, AlertTriangle, ShieldAlert, OctagonAlert, Info } from "lucide-react";

/**
 * Quiet-chrome semantic badge: Icon + Text + Restrained Semantic Tint.
 */
export function SeverityBadge({ level }: { level: string }) {
  const norm = (level || "CLEAN").toUpperCase();
  const config: Record<string, { cls: string; Icon: React.ComponentType<{ className?: string }> }> = {
    "CONFIRMED MALICIOUS": {
      cls: "bg-red-500/10 text-red-300 border-red-500/30",
      Icon: OctagonAlert,
    },
    AT_RISK: {
      cls: "bg-red-500/10 text-red-300 border-red-500/30",
      Icon: OctagonAlert,
    },
    "HIGH RISK": {
      cls: "bg-orange-500/10 text-orange-300 border-orange-500/30",
      Icon: ShieldAlert,
    },
    SUSPICIOUS: {
      cls: "bg-amber-500/10 text-amber-200 border-amber-500/30",
      Icon: AlertTriangle,
    },
    DEGRADED: {
      cls: "bg-amber-500/10 text-amber-200 border-amber-500/30",
      Icon: AlertTriangle,
    },
    INFORMATIONAL: {
      cls: "bg-neutral-500/10 text-neutral-300 border-white/15",
      Icon: Info,
    },
    CLEAN: {
      cls: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25",
      Icon: ShieldCheck,
    },
    PROTECTED: {
      cls: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25",
      Icon: ShieldCheck,
    },
  };

  const entry = config[norm] || {
    cls: "bg-white/[0.04] text-neutral-300 border-white/10",
    Icon: Info,
  };
  const Icon = entry.Icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-mono font-medium uppercase tracking-wider border ${entry.cls}`}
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
    <section className="rounded-md bg-[#111418] border border-white/[0.07] overflow-hidden">
      <div className="px-5 py-3.5 border-b border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-[11px] font-mono font-semibold uppercase tracking-widest text-neutral-200">{title}</h3>
          {subtitle && <p className="text-xs text-neutral-400 mt-0.5">{subtitle}</p>}
        </div>
        {action}
      </div>
      <div className="p-5">{children}</div>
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
    neutral: "text-neutral-100",
  }[tone];
  return (
    <div className="rounded-md bg-[#111418] border border-white/[0.07] p-4">
      <div className="text-[10px] font-mono uppercase tracking-widest text-neutral-500">{label}</div>
      <div className={`text-2xl font-mono font-semibold tabular-nums mt-2 ${accent}`}>{value}</div>
      {sub && <div className="text-[11px] text-neutral-400 mt-1 truncate">{sub}</div>}
    </div>
  );
}
