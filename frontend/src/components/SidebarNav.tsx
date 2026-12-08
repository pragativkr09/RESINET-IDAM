"use client";

import React from "react";
import {
  Activity,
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
    label: "Infrastructure Protection",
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
];

export default function SidebarNav({
  activeSection,
  onSelectSection,
  user,
  loginMode,
  onLogout,
}: SidebarNavProps) {
  return (
    <aside className="w-full lg:w-64 shrink-0 bg-[#0D1B2A] text-[#FFFFFF] flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-[#243F60]">
      <div className="p-5">
        {/* Brand */}
        <div className="flex items-center gap-3 pb-4 border-b border-[#243F60]">
          <div className="h-9 w-9 rounded-lg bg-[#142B4A] border border-[#243F60] flex items-center justify-center text-[#FFFFFF]">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-[#FFFFFF]">
              ResiNet-IDAM
            </div>
            <div className="text-xs text-[#94A3B8]">Security Platform</div>
          </div>
        </div>

        {/* Strictly 4 Primary Navigation Sections */}
        <nav className="mt-5 space-y-1.5" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectSection(item.id)}
                className={`w-full text-left flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  active
                    ? "bg-[#243F60] text-[#FFFFFF]"
                    : "text-[#CBD5E1] hover:text-[#FFFFFF] hover:bg-[#142B4A]"
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    active ? "text-[#FFFFFF]" : "text-[#94A3B8]"
                  }`}
                />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Signed-In User & Logout */}
      <div className="p-5 border-t border-[#243F60] space-y-3">
        <div className="rounded-lg bg-[#142B4A] border border-[#243F60] p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-medium text-[#FFFFFF] truncate">
              {user.full_name}
            </span>
            <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-[#243F60] text-[#EAF1F8]">
              {loginMode}
            </span>
          </div>
          <div className="mt-0.5 text-xs text-[#94A3B8] truncate">
            {user.username} · {user.role_name === "admin" ? "Administrator" : user.department}
          </div>
        </div>

        <button
          type="button"
          onClick={onLogout}
          className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-[#243F60] bg-[#142B4A] hover:bg-[#243F60] px-3 py-2 text-xs font-medium text-[#FFFFFF] transition-colors"
        >
          <LogOut className="h-3.5 w-3.5 text-[#CBD5E1]" />
          Sign Out
        </button>
      </div>
    </aside>
  );
}
