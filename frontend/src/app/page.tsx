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
    <div className="min-h-screen flex flex-col lg:flex-row bg-[#14231D]">
      <SidebarNav
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        user={user}
        loginMode={loginMode}
        onLogout={handleLogout}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-[#2F4A3C] bg-[#14231D]/95 backdrop-blur px-6 lg:px-8 py-3.5">
          <div className="text-sm font-medium text-[#E8E8D8]">
            {currentNav?.label}
          </div>
          <div className="flex items-center gap-2 text-xs text-[#A9B5A8]">
            <span className="rounded-md border border-[#2F4A3C] bg-[#22372D] px-2.5 py-1 text-[#A9C6AE]">
              {loginMode === "OT" ? "OT Portal" : "IT Portal"}
            </span>
            <span className="rounded-md border border-[#2F4A3C] bg-[#22372D] px-2.5 py-1 text-[#E8E8D8]">
              {user.role_name === "admin" ? "Administrator" : user.role_name}
            </span>
          </div>
        </header>

        <main className="flex-1 px-5 py-6 lg:px-8 lg:py-7 max-w-6xl w-full mx-auto">
          {activeSection === "protection" && (
            <ProtectionSection token={token} user={user} />
          )}
          {activeSection === "monitoring" && (
            <MonitoringSection token={token} user={user} />
          )}
          {activeSection === "zero-trust" && (
            <ZeroTrustSection token={token} user={user} />
          )}
          {activeSection === "iam" && (
            <IamSection token={token} currentUser={user} />
          )}
        </main>
      </div>
    </div>
  );
}
