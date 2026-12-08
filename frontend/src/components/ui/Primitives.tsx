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
      className={`rounded-xl border border-[#DCE4ED] bg-[#FFFFFF] shadow-panel ${className}`}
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
    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#DCE4ED] px-5 py-4">
      <div>
        <h3 className="text-base font-semibold tracking-tight text-[#172B43]">{title}</h3>
        {subtitle && <p className="mt-0.5 text-xs text-[#64748B]">{subtitle}</p>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export type SemanticTone = "safe" | "warn" | "critical" | "navy" | "muted";

export function StatusBadge({
  label,
  tone = "muted",
}: {
  label: string;
  tone?: SemanticTone;
}) {
  const styles: Record<SemanticTone, string> = {
    safe: "border-[#24845A]/30 bg-[#EBF7F1] text-[#1D6B49]",
    warn: "border-[#D99524]/35 bg-[#FDF6E9] text-[#A36D12]",
    critical: "border-[#D9534F]/35 bg-[#FDF0F0] text-[#B53935]",
    navy: "border-[#142B4A]/25 bg-[#EAF1F8] text-[#142B4A]",
    muted: "border-[#DCE4ED] bg-[#F5F7FA] text-[#64748B]",
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-medium ${styles[tone]}`}
    >
      {label}
    </span>
  );
}

export function StatusBanner({
  tone,
  title,
  message,
  action,
}: {
  tone: "safe" | "warn" | "critical";
  title: string;
  message: string;
  action?: React.ReactNode;
}) {
  const styles = {
    safe: "border-[#24845A]/35 bg-[#EBF7F1] text-[#172B43]",
    warn: "border-[#D99524]/40 bg-[#FDF6E9] text-[#172B43]",
    critical: "border-[#D9534F]/40 bg-[#FDF0F0] text-[#172B43]",
  };
  const dot = {
    safe: "bg-[#24845A]",
    warn: "bg-[#D99524]",
    critical: "bg-[#D9534F]",
  };

  return (
    <div
      className={`rounded-xl border px-5 py-4 flex flex-wrap items-center justify-between gap-4 shadow-panel ${styles[tone]}`}
    >
      <div className="flex items-start gap-3">
        <span className={`mt-1.5 h-3 w-3 shrink-0 rounded-full ${dot[tone]}`} />
        <div>
          <div className="text-base font-semibold text-[#172B43]">{title}</div>
          <p className="mt-0.5 text-sm text-[#475569]">{message}</p>
        </div>
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export function SectionIntro({
  title,
  description,
  rightSlot,
}: {
  title: string;
  description: string;
  rightSlot?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 pb-1">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-[#142B4A]">{title}</h2>
        <p className="mt-1 max-w-2xl text-sm text-[#64748B]">{description}</p>
      </div>
      {rightSlot && <div className="shrink-0">{rightSlot}</div>}
    </div>
  );
}
