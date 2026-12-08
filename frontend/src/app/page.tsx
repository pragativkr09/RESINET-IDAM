"use client";

import React, { useEffect, useState } from "react";
import { apiRequest } from "@/lib/api";
import { HealthResponse, LoginResponse, SectionId, UserProfile } from "@/lib/types";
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
  const [activeSection, setActiveSection] = useState<SectionId>("protection");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [publicAboutMode, setPublicAboutMode] = useState(false);

  const loadHealth = async () => {
    try {
      const h = await apiRequest<HealthResponse>("/api/system/health");
      setHealth(h);
    } catch {
      // backend unreachable handled cleanly
    }
  };

  useEffect(() => {
    loadHealth();
    const savedToken = window.sessionStorage.getItem("resinet_token");
    if (savedToken) {
      apiRequest<UserProfile>("/api/auth/me", {}, savedToken)
        .then((u) => {
          setToken(savedToken);
          setUser(u);
        })
        .catch(() => {
          window.sessionStorage.removeItem("resinet_token");
        });
    }
  }, []);

  const handleLoginSuccess = (resp: LoginResponse) => {
    window.sessionStorage.setItem("resinet_token", resp.access_token);
    setToken(resp.access_token);
    setUser(resp.user);
    setPublicAboutMode(false);
    setActiveSection("protection");
  };

  const handleLogout = async () => {
    if (token) {
      try {
        await apiRequest("/api/auth/logout", { method: "POST" }, token);
      } catch {
        // ignore logout error if token already expired
      }
    }
    window.sessionStorage.removeItem("resinet_token");
    setToken(null);
    setUser(null);
  };

  if (!token && !publicAboutMode) {
    return (
      <AuthGate
        health={health}
        onLoginSuccess={handleLoginSuccess}
        onViewAbout={() => {
          setPublicAboutMode(true);
          setActiveSection("about");
        }}
      />
    );
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === activeSection);

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-[#090d16]">
      <SidebarNav
        activeSection={activeSection}
        onSelectSection={(sec) => {
          if (!token && sec !== "about") {
            setPublicAboutMode(false);
            return;
          }
          setActiveSection(sec);
        }}
        user={user}
        health={health}
        onLogout={handleLogout}
      />

      <div className="flex-1 flex flex-col min-w-0">
        {/* Enterprise Top Context Bar */}
        <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-[#090d16]/90 backdrop-blur px-6 lg:px-8 py-3.5">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="font-medium text-slate-300">ResiNet-IDAM</span>
            <span>/</span>
            <span className="text-slate-100 font-medium">{currentNav?.label}</span>
          </div>

          <div className="flex items-center gap-3 text-xs">
            {health && (
              <span className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-slate-800 bg-[#0f1624] px-3 py-1 text-[11px] text-slate-300">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    health.database.connected ? "bg-teal-400" : "bg-amber-400"
                  }`}
                />
                {health.database.connected ? "MySQL Verified" : "DB Standby"}
              </span>
            )}
            {user && (
              <span className="rounded-full border border-blue-500/30 bg-blue-500/10 px-3 py-1 font-mono text-[11px] text-blue-300">
                @{user.username} · Trust {user.trust_baseline}
              </span>
            )}
          </div>
        </header>

        <main className="flex-1 px-5 py-6 lg:px-8 lg:py-7 max-w-[1440px] w-full mx-auto">
          {!token && (
            <div className="mb-6 flex items-center justify-between rounded-xl border border-blue-500/30 bg-blue-500/10 px-4 py-3 text-xs text-blue-200">
              <span>
                Sign in to access IT-OT detection, adaptive monitoring, Zero-Trust evaluation, and IAM administration.
              </span>
              <button
                type="button"
                onClick={() => setPublicAboutMode(false)}
                className="rounded-lg bg-blue-600 hover:bg-blue-500 text-white px-3.5 py-1.5 font-medium transition-colors"
              >
                Sign In
              </button>
            </div>
          )}

          {activeSection === "protection" && token && <ProtectionSection token={token} />}
          {activeSection === "monitoring" && token && <MonitoringSection token={token} />}
          {activeSection === "zero-trust" && token && <ZeroTrustSection token={token} />}
          {activeSection === "iam" && token && <IamSection token={token} />}
          {activeSection === "about" && <AboutSection />}
        </main>
      </div>
    </div>
  );
}
