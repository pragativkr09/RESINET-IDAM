"use client";

import React from "react";
import {
  Activity,
  BookOpen,
  KeyRound,
  LogOut,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { HealthResponse, SectionId, UserProfile } from "@/lib/types";

interface SidebarNavProps {
  activeSection: SectionId;
  onSelectSection: (section: SectionId) => void;
  user: UserProfile | null;
  health: HealthResponse | null;
  onLogout: () => void;
}

export const NAV_ITEMS: {
  id: SectionId;
  label: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: "protection",
    label: "IT-OT Protection",
    subtitle: "Hybrid Threat Detection",
    icon: Shield,
  },
  {
    id: "monitoring",
    label: "Adaptive Monitoring",
    subtitle: "Drift & Calibration Guard",
    icon: Activity,
  },
  {
    id: "zero-trust",
    label: "Zero-Trust Security",
    subtitle: "Policy Decision Engine",
    icon: ShieldCheck,
  },
  {
    id: "iam",
    label: "Identity & Access",
    subtitle: "RBAC, Sessions & Audits",
    icon: KeyRound,
  },
  {
    id: "about",
    label: "About ResiNet-IDAM",
    subtitle: "Architecture & Scope",
    icon: BookOpen,
  },
];

export default function SidebarNav({
  activeSection,
  onSelectSection,
  user,
  health,
  onLogout,
}: SidebarNavProps) {
  return (
    <aside className="w-full lg:w-68 lg:max-w-[268px] shrink-0 bg-[#0b101b] border-b lg:border-b-0 lg:border-r border-slate-800/80 flex flex-col justify-between">
      <div className="p-4 lg:p-5">
        {/* Brand */}
        <div className="flex items-center gap-3 pb-4 border-b border-slate-800/80">
          <div className="h-9 w-9 rounded-lg bg-gradient-to-br from-blue-500/20 to-teal-500/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-slate-100">
              ResiNet-IDAM
            </div>
            <div className="text-[11px] text-slate-400">Enterprise IT-OT Defense</div>
          </div>
        </div>

        {/* Strictly 5 Primary Navigation Sections */}
        <div className="mt-5">
          <div className="px-2.5 mb-2 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
            Platform Modules
          </div>
          <nav className="space-y-1" aria-label="Primary sections">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectSection(item.id)}
                  className={`group w-full text-left flex items-center gap-3 px-3 py-2.5 rounded-lg border transition-all ${
                    active
                      ? "bg-blue-500/10 border-blue-500/30 text-slate-100 shadow-sm"
                      : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40"
                  }`}
                >
                  <span
                    className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md transition-colors ${
                      active
                        ? "bg-blue-500/15 text-blue-400"
                        : "bg-slate-900/70 text-slate-500 group-hover:text-slate-300"
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-medium truncate">{item.label}</div>
                    <div className="text-[11px] text-slate-500 truncate">{item.subtitle}</div>
                  </div>
                </button>
              );
            })}
          </nav>
        </div>
      </div>

      {/* System Health & Operator Card */}
      <div className="p-4 lg:p-5 border-t border-slate-800/80 space-y-3">
        {health && (
          <div className="rounded-lg border border-slate-800/80 bg-[#090d16] px-3 py-2.5 text-[11px] space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">MySQL Store</span>
              <span
                className={`inline-flex items-center gap-1.5 font-mono font-medium ${
                  health.database.connected ? "text-emerald-400" : "text-amber-400"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    health.database.connected ? "bg-emerald-400" : "bg-amber-400"
                  }`}
                />
                {health.database.connected ? "Connected" : "Standby"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">DL Inference</span>
              <span className="font-mono font-medium text-teal-400">
                {health.loaded_models.unsw_resnet_dl ? "Active" : "Loading"}
              </span>
            </div>
          </div>
        )}

        {user ? (
          <div className="rounded-lg border border-slate-800/80 bg-[#0f1624] p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-medium text-slate-100 truncate">
                  {user.full_name}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-blue-400 truncate">
                  {user.role_name} · {user.clearance_level}
                </div>
              </div>
              <button
                type="button"
                onClick={onLogout}
                title="Sign out"
                className="p-1.5 rounded-md text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 transition-colors"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          </div>
        ) : (
          <div className="text-xs text-slate-500 px-1">Public Architecture Preview</div>
        )}
      </div>
    </aside>
  );
}
