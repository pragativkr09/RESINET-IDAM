"use client";

import React, { useState } from "react";
import {
  Activity,
  ArrowRight,
  Database,
  KeyRound,
  Lock,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import { HealthResponse, LoginResponse } from "@/lib/types";

interface AuthGateProps {
  health: HealthResponse | null;
  onLoginSuccess: (resp: LoginResponse) => void;
  onViewAbout: () => void;
}

export default function AuthGate({
  health,
  onLoginSuccess,
  onViewAbout,
}: AuthGateProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [networkZone, setNetworkZone] = useState("CORPORATE_IT");
  const [devicePosture, setDevicePosture] = useState(90);
  const [mfaVerified, setMfaVerified] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const resp = await apiRequest<LoginResponse>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username,
          password,
          network_zone: networkZone,
          device_posture_score: devicePosture,
          mfa_verified: mfaVerified,
        }),
      });
      onLoginSuccess(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090d16] flex items-center justify-center px-4 py-10">
      <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
        {/* Left: Enterprise Platform Overview */}
        <div className="lg:col-span-6 space-y-6 pr-0 lg:pr-6">
          <div className="inline-flex items-center gap-2 rounded-full border border-slate-800 bg-[#0f1624] px-3 py-1 text-xs text-slate-300">
            <span className="h-2 w-2 rounded-full bg-teal-400" />
            IT-OT Critical Infrastructure Defense
          </div>

          <div className="space-y-3">
            <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-slate-50">
              ResiNet-IDAM
            </h1>
            <p className="text-sm sm:text-base text-slate-400 leading-relaxed">
              An Adaptive Deep Learning and Zero-Trust Framework for detecting known threats and zero-day behavioral anomalies across converged IT and OT networks.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            {[
              {
                icon: Shield,
                title: "Hybrid IT-OT Detection",
                desc: "ResNetTabular, RandomForest & normal-only Autoencoders.",
              },
              {
                icon: Activity,
                title: "Adaptive Monitoring",
                desc: "PSI drift analysis with anti-poisoning calibration gates.",
              },
              {
                icon: ShieldCheck,
                title: "Zero-Trust PDP",
                desc: "Continuous trust evaluation across zones, posture & MFA.",
              },
              {
                icon: KeyRound,
                title: "Enterprise IAM",
                desc: "Bcrypt credentials, JWT session binding & RBAC audits.",
              },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.title}
                  className="rounded-xl border border-slate-800/80 bg-[#0f1624]/80 p-3.5"
                >
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                    <Icon className="h-4 w-4 text-blue-400" />
                    {item.title}
                  </div>
                  <p className="mt-1 text-xs text-slate-400 leading-relaxed">{item.desc}</p>
                </div>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80 text-xs">
            <div className="flex items-center gap-2 text-slate-400">
              <Database className="h-3.5 w-3.5 text-teal-400" />
              {health ? (
                <span>
                  MySQL ({health.database.database}):{" "}
                  <strong
                    className={
                      health.database.connected ? "text-emerald-400 font-medium" : "text-amber-400 font-medium"
                    }
                  >
                    {health.database.connected ? "Connected" : "Standby"}
                  </strong>
                </span>
              ) : (
                <span>Connecting to control plane...</span>
              )}
            </div>
            <button
              type="button"
              onClick={onViewAbout}
              className="inline-flex items-center gap-1.5 font-medium text-blue-400 hover:text-blue-300 transition-colors"
            >
              Read Architecture &amp; Methodology
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Right: Sign-In Card */}
        <div className="lg:col-span-6">
          <div className="rounded-2xl border border-slate-800/90 bg-[#0f1624] p-7 sm:p-8 shadow-panel">
            <div className="mb-6">
              <h2 className="text-lg font-semibold text-slate-100">Operator Sign In</h2>
              <p className="mt-1 text-xs text-slate-400">
                Sessions are cryptographically bound to your network zone and device posture.
              </p>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Username
                </label>
                <input
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Enter operator username"
                  className="w-full rounded-lg border border-slate-700/90 bg-[#090d16] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500/40"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Password
                </label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  className="w-full rounded-lg border border-slate-700/90 bg-[#090d16] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500/40"
                />
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Zero-Trust Context Claim
                  </span>
                  <span className="font-mono text-[11px] text-teal-400">
                    Posture {devicePosture}%
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">
                      Origin Network Zone
                    </label>
                    <select
                      value={networkZone}
                      onChange={(e) => setNetworkZone(e.target.value)}
                      className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-2.5 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                    >
                      <option value="CORPORATE_IT">CORPORATE_IT</option>
                      <option value="OT_CONTROL_NET">OT_CONTROL_NET</option>
                      <option value="VPN_REMOTE">VPN_REMOTE</option>
                      <option value="UNTRUSTED_EXTERNAL">UNTRUSTED_EXTERNAL</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">
                      Device Posture Score
                    </label>
                    <input
                      type="range"
                      min={20}
                      max={100}
                      value={devicePosture}
                      onChange={(e) => setDevicePosture(Number(e.target.value))}
                      className="w-full accent-blue-500 mt-2"
                    />
                  </div>
                </div>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer pt-0.5">
                  <input
                    type="checkbox"
                    checked={mfaVerified}
                    onChange={(e) => setMfaVerified(e.target.checked)}
                    className="rounded border-slate-700 bg-[#090d16] accent-teal-500"
                  />
                  MFA Hardware / TOTP Verification Active
                </label>
              </div>

              {error && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full flex items-center justify-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-medium py-2.5 transition-colors shadow-sm"
              >
                <Lock className="h-4 w-4" />
                {loading ? "Verifying Identity..." : "Sign In to Control Plane"}
              </button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
}
