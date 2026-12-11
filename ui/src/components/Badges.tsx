import React from "react";

export function SeverityBadge({ level }: { level: string }) {
  const norm = (level || "CLEAN").toUpperCase();
  const styles: Record<string, string> = {
    "CONFIRMED MALICIOUS": "bg-red-500/15 text-red-400 border-red-500/40",
    "HIGH RISK": "bg-orange-500/15 text-orange-400 border-orange-500/40",
    SUSPICIOUS: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    INFORMATIONAL: "bg-sky-500/15 text-sky-300 border-sky-500/40",
    CLEAN: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
    PROTECTED: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
    DEGRADED: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    AT_RISK: "bg-red-500/15 text-red-400 border-red-500/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
        styles[norm] || "bg-zinc-800 text-zinc-300 border-zinc-700"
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
    <div className="rounded-xl bg-[#11161d] border border-zinc-800/80 shadow-lg overflow-hidden">
      <div className="px-5 py-3.5 border-b border-zinc-800/70 flex items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-zinc-100 tracking-wide">{title}</h3>
          {subtitle && <p className="text-xs text-zinc-400 mt-0.5">{subtitle}</p>}
        </div>
        {action}
      </div>
      <div className="p-5">{children}</div>
    </div>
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
    <div className="rounded-xl bg-[#11161d] border border-zinc-800/80 p-4">
      <div className="text-xs uppercase tracking-wider text-zinc-400 font-medium">{label}</div>
      <div className={`text-2xl font-bold mt-1.5 ${accent}`}>{value}</div>
      {sub && <div className="text-xs text-zinc-500 mt-1 truncate">{sub}</div>}
    </div>
  );
}
