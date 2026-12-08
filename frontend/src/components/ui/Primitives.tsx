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
      className={`rounded-xl border border-[#2F4A3C] bg-[#22372D] shadow-panel ${className}`}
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
    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#2F4A3C] px-5 py-4">
      <div>
        <h3 className="text-base font-semibold tracking-tight text-[#E8E8D8]">{title}</h3>
        {subtitle && <p className="mt-0.5 text-xs text-[#A9B5A8]">{subtitle}</p>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export type SemanticTone = "safe" | "warn" | "critical" | "gold" | "muted";

export function StatusBadge({
  label,
  tone = "muted",
}: {
  label: string;
  tone?: SemanticTone;
}) {
  const styles: Record<SemanticTone, string> = {
    safe: "border-[#6BBF8E]/40 bg-[#6BBF8E]/15 text-[#9EE0B8]",
    warn: "border-[#E6A15A]/40 bg-[#E6A15A]/15 text-[#F2BA7D]",
    critical: "border-[#D87568]/45 bg-[#D87568]/15 text-[#F09D92]",
    gold: "border-[#D9A441]/45 bg-[#D9A441]/15 text-[#EAC06B]",
    muted: "border-[#3B5949] bg-[#2A4034] text-[#A9B5A8]",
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
    safe: "border-[#6BBF8E]/40 bg-[#1B3328] text-[#E8E8D8]",
    warn: "border-[#E6A15A]/45 bg-[#2E291F] text-[#E8E8D8]",
    critical: "border-[#D87568]/50 bg-[#332220] text-[#E8E8D8]",
  };
  const dot = {
    safe: "bg-[#6BBF8E]",
    warn: "bg-[#E6A15A]",
    critical: "bg-[#D87568]",
  };

  return (
    <div
      className={`rounded-xl border px-5 py-4 flex flex-wrap items-center justify-between gap-4 shadow-panel ${styles[tone]}`}
    >
      <div className="flex items-start gap-3">
        <span className={`mt-1.5 h-3 w-3 shrink-0 rounded-full ${dot[tone]}`} />
        <div>
          <div className="text-base font-semibold text-[#E8E8D8]">{title}</div>
          <p className="mt-0.5 text-sm text-[#A9B5A8]">{message}</p>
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
        <h2 className="text-2xl font-semibold tracking-tight text-[#E8E8D8]">{title}</h2>
        <p className="mt-1 max-w-2xl text-sm text-[#A9B5A8]">{description}</p>
      </div>
      {rightSlot && <div className="shrink-0">{rightSlot}</div>}
    </div>
  );
}
