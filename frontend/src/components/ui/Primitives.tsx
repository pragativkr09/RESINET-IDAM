"use client";

import React from "react";

export function Panel({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-xl border border-slate-800/80 bg-[#0f1624] shadow-panel transition-colors ${className}`}
    >
      {children}
    </section>
  );
}

export function PanelHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800/70 px-5 py-4">
      <div>
        <h3 className="text-sm font-semibold tracking-tight text-slate-100">{title}</h3>
        {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export function StatCard({
  label,
  value,
  hint,
  tone = "neutral",
  icon,
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  tone?: "neutral" | "blue" | "teal" | "emerald" | "amber" | "rose";
  icon?: React.ReactNode;
}) {
  const toneClasses: Record<string, string> = {
    neutral: "text-slate-100",
    blue: "text-blue-400",
    teal: "text-teal-400",
    emerald: "text-emerald-400",
    amber: "text-amber-400",
    rose: "text-rose-400",
  };

  return (
    <div className="rounded-xl border border-slate-800/80 bg-[#0f1624] p-4 shadow-panel">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
          {label}
        </span>
        {icon && <span className="text-slate-500">{icon}</span>}
      </div>
      <div className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${toneClasses[tone]}`}>
        {value}
      </div>
      {hint && <div className="mt-1 text-[11px] text-slate-500">{hint}</div>}
    </div>
  );
}

export function StatusBadge({
  label,
  variant = "slate",
}: {
  label: string;
  variant?: "slate" | "blue" | "teal" | "emerald" | "amber" | "rose";
}) {
  const styles: Record<string, string> = {
    slate: "border-slate-700/80 bg-slate-800/70 text-slate-300",
    blue: "border-blue-500/30 bg-blue-500/10 text-blue-300",
    teal: "border-teal-500/30 bg-teal-500/10 text-teal-300",
    emerald: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    amber: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    rose: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  };
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${styles[variant]}`}
    >
      {label}
    </span>
  );
}

export function SectionIntro({
  eyebrow,
  title,
  description,
  rightSlot,
}: {
  eyebrow: string;
  title: string;
  description: string;
  rightSlot?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 pb-1">
      <div>
        <div className="text-[11px] font-semibold uppercase tracking-widest text-teal-400">
          {eyebrow}
        </div>
        <h2 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">{title}</h2>
        <p className="mt-1 max-w-3xl text-sm text-slate-400">{description}</p>
      </div>
      {rightSlot && <div className="shrink-0">{rightSlot}</div>}
    </div>
  );
}
