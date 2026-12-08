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
    <aside className="w-full lg:w-64 shrink-0 bg-[#1A2C24] border-b lg:border-b-0 lg:border-r border-[#2F4A3C] flex flex-col justify-between">
      <div className="p-5">
        {/* Brand */}
        <div className="flex items-center gap-3 pb-4 border-b border-[#2F4A3C]">
          <div className="h-9 w-9 rounded-lg bg-[#2A4034] border border-[#D9A441]/40 flex items-center justify-center text-[#D9A441]">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-[#E8E8D8]">
              ResiNet-IDAM
            </div>
            <div className="text-xs text-[#A9B5A8]">Security Platform</div>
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
                className={`w-full text-left flex items-center gap-3 px-3 py-2.5 rounded-lg border text-sm font-medium transition-colors ${
                  active
                    ? "bg-[#2A4034] border-[#D9A441]/50 text-[#E8E8D8]"
                    : "border-transparent text-[#A9B5A8] hover:text-[#E8E8D8] hover:bg-[#22372D]"
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    active ? "text-[#D9A441]" : "text-[#7D8F82]"
                  }`}
                />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Signed-In User & Logout */}
      <div className="p-5 border-t border-[#2F4A3C] space-y-3">
        <div className="rounded-lg border border-[#2F4A3C] bg-[#22372D] p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-medium text-[#E8E8D8] truncate">
              {user.full_name}
            </span>
            <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-[#2A4034] text-[#D9A441] border border-[#D9A441]/30">
              {loginMode}
            </span>
          </div>
          <div className="mt-0.5 text-xs text-[#A9B5A8] truncate">
            {user.username} · {user.role_name === "admin" ? "Administrator" : user.department}
          </div>
        </div>

        <button
          type="button"
          onClick={onLogout}
          className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-[#2F4A3C] bg-[#22372D] hover:bg-[#2A4034] px-3 py-2 text-xs font-medium text-[#E8E8D8] transition-colors"
        >
          <LogOut className="h-3.5 w-3.5 text-[#A9B5A8]" />
          Sign Out
        </button>
      </div>
    </aside>
  );
}
