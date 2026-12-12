import React from "react";

export function SeverityBadge({ level }: { level: string }) {
  const norm = (level || "CLEAN").toUpperCase();
  const styles: Record<string, string> = {
    "CONFIRMED MALICIOUS": "bg-red-500/10 text-red-400 border-red-500/40",
    "HIGH RISK": "bg-orange-500/10 text-orange-400 border-orange-500/40",
    SUSPICIOUS: "bg-amber-500/10 text-amber-300 border-amber-500/40",
    INFORMATIONAL: "bg-sky-500/10 text-sky-300 border-sky-500/40",
    CLEAN: "bg-emerald-500/10 text-emerald-400 border-emerald-500/35",
    PROTECTED: "bg-emerald-500/10 text-emerald-400 border-emerald-500/35",
    DEGRADED: "bg-amber-500/10 text-amber-300 border-amber-500/40",
    AT_RISK: "bg-red-500/10 text-red-400 border-red-500/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase tracking-wider border ${
        styles[norm] || "bg-zinc-900 text-zinc-400 border-zinc-700"
      }`}
    >
      {norm}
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
    <section className="rounded-md bg-[#0f1319] border border-[#1e2530] overflow-hidden">
      <div className="px-4 py-3 border-b border-[#1e2530] bg-[#121720] flex items-center justify-between gap-4">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">{title}</h3>
          {subtitle && <p className="text-[11px] text-zinc-500 mt-0.5">{subtitle}</p>}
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
    neutral: "text-zinc-100",
  }[tone];
  return (
    <div className="rounded-md bg-[#0f1319] border border-[#1e2530] p-4">
      <div className="text-[10px] font-mono uppercase tracking-widest text-zinc-500">{label}</div>
      <div className={`text-2xl font-mono font-semibold tabular-nums mt-1.5 ${accent}`}>{value}</div>
      {sub && <div className="text-[11px] text-zinc-500 mt-1 truncate">{sub}</div>}
    </div>
  );
}
