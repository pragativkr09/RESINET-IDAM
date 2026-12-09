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
import { SectionId, UserProfile } from "@/lib/types";

interface SidebarNavProps {
  activeSection: SectionId;
  onSelectSection: (section: SectionId) => void;
  user: UserProfile;
  loginMode: "IT" | "OT";
  onLogout: () => void;
}

export const NAV_ITEMS: {
  id: SectionId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: "protection",
    label: "IT-OT Protection",
    icon: Shield,
  },
  {
    id: "monitoring",
    label: "Adaptive Monitoring",
    icon: Activity,
  },
  {
    id: "zero-trust",
    label: "Zero-Trust Security",
    icon: ShieldCheck,
  },
  {
    id: "iam",
    label: "Identity & Access Management",
    icon: KeyRound,
  },
  {
    id: "about",
    label: "About ResiNet-IDAM",
    icon: BookOpen,
  },
];

export default function SidebarNav({
  activeSection,
  onSelectSection,
  user,
  loginMode,
  onLogout,
}: SidebarNavProps) {
  return (
    <aside className="w-full lg:w-64 shrink-0 bg-[#0b101b] border-b lg:border-b-0 lg:border-r border-slate-800/80 flex flex-col justify-between">
      <div className="p-5">
        {/* Brand */}
        <div className="flex items-center gap-3 pb-4 border-b border-slate-800/80">
          <div className="h-9 w-9 rounded-lg bg-blue-500/15 border border-blue-500/30 flex items-center justify-center text-blue-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-slate-100">
              RESINET-IDAM
            </div>
            <div className="text-[11px] text-slate-400">Enterprise IT-OT Security</div>
          </div>
        </div>

        {/* Strictly 5 Main Navigation Sections */}
        <nav className="mt-5 space-y-1.5" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectSection(item.id)}
                className={`w-full text-left flex items-center gap-3 px-3 py-2.5 rounded-lg border text-xs font-medium transition-colors ${
                  active
                    ? "bg-blue-500/10 border-blue-500/35 text-slate-100"
                    : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40"
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    active ? "text-blue-400" : "text-slate-500"
                  }`}
                />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Signed-In User & Logout */}
      <div className="p-5 border-t border-slate-800/80 space-y-3">
        <div className="rounded-lg border border-slate-800/80 bg-[#090d16] p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-100 truncate">
              {user.full_name}
            </span>
            <span className="rounded px-1.5 py-0.5 font-mono text-[10px] font-medium bg-blue-500/15 text-blue-300 border border-blue-500/30">
              {loginMode}
            </span>
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400 truncate">
            {user.username} · {user.role_name === "admin" ? "Administrator" : user.department}
          </div>
        </div>

        <button
          type="button"
          onClick={onLogout}
          className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-slate-800 bg-[#0f1624] hover:bg-slate-800/60 px-3 py-2 text-xs font-medium text-slate-200 transition-colors"
        >
          <LogOut className="h-3.5 w-3.5 text-slate-400" />
          Sign Out
        </button>
      </div>
    </aside>
  );
}
