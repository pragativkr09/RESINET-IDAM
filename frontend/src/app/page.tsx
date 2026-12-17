"use client";

import React, { useEffect, useState } from "react";
import { apiRequest } from "@/lib/api";
import { LoginResponse, SectionId, UserProfile } from "@/lib/types";
import AuthGate from "@/components/AuthGate";
import SidebarNav, { NAV_ITEMS } from "@/components/SidebarNav";
import ProtectionSection from "@/components/sections/ProtectionSection";
import MonitoringSection from "@/components/sections/MonitoringSection";
import ZeroTrustSection from "@/components/sections/ZeroTrustSection";
import IamSection from "@/components/sections/IamSection";
import AboutSection from "@/components/sections/AboutSection";

export default function HomePage() {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [activeSection, setActiveSection] = useState<SectionId>("protection");
  const [visitedMonitoring, setVisitedMonitoring] = useState(false);

  useEffect(() => {
    const savedToken = window.sessionStorage.getItem("resinet_token");
    if (!savedToken) {
      setCheckingSession(false);
      return;
    }
    apiRequest<UserProfile>("/api/auth/me", { timeoutMs: 12_000 }, savedToken)
      .then((u) => {
        if (u.role_name.toLowerCase() !== "admin") {
          window.sessionStorage.removeItem("resinet_token");
          return;
        }
        setToken(savedToken);
        setUser(u);
      })
      .catch(() => {
        window.sessionStorage.removeItem("resinet_token");
      })
      .finally(() => {
        setCheckingSession(false);
      });
  }, []);

  const handleSelectSection = (section: SectionId) => {
    if (section === "monitoring") {
      setVisitedMonitoring(true);
    }
    setActiveSection(section);
  };

  const handleLoginSuccess = (resp: LoginResponse) => {
    window.sessionStorage.setItem("resinet_token", resp.access_token);
    setToken(resp.access_token);
    setUser(resp.user);
    setVisitedMonitoring(false);
    setActiveSection("protection");
  };

  const handleLogout = async () => {
    if (token) {
      try {
        await apiRequest("/api/auth/logout", { method: "POST", timeoutMs: 8_000 }, token);
      } catch {
        // ignore if already expired
      }
    }
    window.sessionStorage.removeItem("resinet_token");
    setToken(null);
    setUser(null);
    setVisitedMonitoring(false);
  };

  if (checkingSession) {
    return (
      <div className="min-h-screen bg-[#090d16] flex items-center justify-center px-4">
        <div className="text-xs font-medium text-slate-400">
          Restoring RESINET-IDAM session...
        </div>
      </div>
    );
  }

  if (!token || !user) {
    return <AuthGate onLoginSuccess={handleLoginSuccess} />;
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === activeSection);

  return (
    <div key={user.user_id} className="min-h-screen flex flex-col lg:flex-row bg-[#090d16]">
      <SidebarNav
        activeSection={activeSection}
        onSelectSection={handleSelectSection}
        user={user}
        onLogout={handleLogout}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-[#090d16]/90 backdrop-blur px-6 lg:px-8 py-3.5">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="font-semibold text-slate-200">RESINET-IDAM</span>
            <span>/</span>
            <span className="font-medium text-blue-400">{currentNav?.label}</span>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <span className="rounded-md border border-blue-500/30 bg-blue-500/10 px-2.5 py-1 font-mono text-[11px] text-blue-300">
              Admin Portal
            </span>
            <span className="rounded-md border border-slate-800 bg-[#0f1624] px-2.5 py-1 text-[11px] font-medium text-slate-300">
              {user.role_name === "admin" ? "Administrator" : user.role_name}
            </span>
          </div>
        </header>

        <main className="flex-1 px-5 py-6 lg:px-8 lg:py-7 max-w-[1400px] w-full mx-auto">
          {/* Keep Protection and visited Monitoring mounted across tab switches so state never resets */}
          <div className={activeSection === "protection" ? "block" : "hidden"}>
            <ProtectionSection token={token} user={user} />
          </div>
          {visitedMonitoring && (
            <div className={activeSection === "monitoring" ? "block" : "hidden"}>
              <MonitoringSection
                token={token}
                user={user}
                isActive={activeSection === "monitoring"}
              />
            </div>
          )}
          {activeSection === "zero-trust" && <ZeroTrustSection token={token} />}
          {activeSection === "iam" && <IamSection token={token} currentUser={user} />}
          {activeSection === "about" && <AboutSection />}
        </main>
      </div>
    </div>
  );
}
