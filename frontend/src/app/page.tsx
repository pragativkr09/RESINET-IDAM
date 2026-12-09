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
  const [loginMode, setLoginMode] = useState<"IT" | "OT">("IT");
  const [activeSection, setActiveSection] = useState<SectionId>("protection");

  useEffect(() => {
    const savedToken = window.sessionStorage.getItem("resinet_token");
    const savedMode = window.sessionStorage.getItem("resinet_login_mode");
    if (savedMode === "IT" || savedMode === "OT") {
      setLoginMode(savedMode);
    }
    if (savedToken) {
      apiRequest<UserProfile>("/api/auth/me", {}, savedToken)
        .then((u) => {
          setToken(savedToken);
          setUser(u);
        })
        .catch(() => {
          window.sessionStorage.removeItem("resinet_token");
          window.sessionStorage.removeItem("resinet_login_mode");
        });
    }
  }, []);

  const handleLoginSuccess = (resp: LoginResponse, mode: "IT" | "OT") => {
    window.sessionStorage.setItem("resinet_token", resp.access_token);
    window.sessionStorage.setItem("resinet_login_mode", mode);
    setToken(resp.access_token);
    setUser(resp.user);
    setLoginMode(mode);
    setActiveSection("protection");
  };

  const handleLogout = async () => {
    if (token) {
      try {
        await apiRequest("/api/auth/logout", { method: "POST" }, token);
      } catch {
        // ignore if already expired
      }
    }
    window.sessionStorage.removeItem("resinet_token");
    window.sessionStorage.removeItem("resinet_login_mode");
    setToken(null);
    setUser(null);
  };

  if (!token || !user) {
    return <AuthGate onLoginSuccess={handleLoginSuccess} />;
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === activeSection);

  return (
    <div key={user.user_id} className="min-h-screen flex flex-col lg:flex-row bg-[#090d16]">
      <SidebarNav
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        user={user}
        loginMode={loginMode}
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
              {loginMode === "OT" ? "OT Portal" : "IT Portal"}
            </span>
            <span className="rounded-md border border-slate-800 bg-[#0f1624] px-2.5 py-1 text-[11px] font-medium text-slate-300">
              {user.role_name === "admin" ? "Administrator" : user.role_name}
            </span>
          </div>
        </header>

        <main className="flex-1 px-5 py-6 lg:px-8 lg:py-7 max-w-[1400px] w-full mx-auto">
          {/* Keep Protection and Monitoring mounted across tab switches so state never resets */}
          <div className={activeSection === "protection" ? "block" : "hidden"}>
            <ProtectionSection token={token} user={user} />
          </div>
          <div className={activeSection === "monitoring" ? "block" : "hidden"}>
            <MonitoringSection token={token} user={user} />
          </div>
          {activeSection === "zero-trust" && <ZeroTrustSection token={token} />}
          {activeSection === "iam" && <IamSection token={token} currentUser={user} />}
          {activeSection === "about" && <AboutSection />}
        </main>
      </div>
    </div>
  );
}
