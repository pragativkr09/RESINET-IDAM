"use client";

import React, { useState } from "react";
import { Eye, EyeOff, Factory, Monitor, ShieldCheck } from "lucide-react";
import { apiRequest } from "@/lib/api";
import { LoginResponse } from "@/lib/types";

interface AuthGateProps {
  onLoginSuccess: (resp: LoginResponse, loginMode: "IT" | "OT") => void;
}

export default function AuthGate({ onLoginSuccess }: AuthGateProps) {
  const [loginMode, setLoginMode] = useState<"IT" | "OT">("IT");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const networkZone = loginMode === "OT" ? "OT_CONTROL_NET" : "CORPORATE_IT";
      const resp = await apiRequest<LoginResponse>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: username.trim(),
          password,
          network_zone: networkZone,
        }),
      });
      onLoginSuccess(resp, loginMode);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to sign in. Please verify your username, password, and login option."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090d16] flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-slate-800/90 bg-[#0f1624] p-7 sm:p-8 shadow-panel">
        {/* Highlighted RESINET-IDAM Brand Header */}
        <div className="flex items-center gap-3.5 rounded-xl border border-blue-500/30 bg-blue-500/10 px-4 py-3">
          <div className="h-10 w-10 rounded-lg bg-blue-600/25 border border-blue-400/40 flex items-center justify-center text-blue-300 shrink-0">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <h1 className="text-2xl font-bold tracking-wide text-slate-50">
            RESINET-IDAM
          </h1>
        </div>

        {/* IT Login / OT Login Selector on the Same Page */}
        <div className="mt-6">
          <span className="block text-xs font-medium text-slate-300 mb-2">
            Select Login Portal
          </span>
          <div className="grid grid-cols-2 gap-2.5" role="group" aria-label="Login portal selection">
            <button
              type="button"
              onClick={() => {
                setLoginMode("IT");
                setError(null);
              }}
              aria-pressed={loginMode === "IT"}
              className={`flex items-center justify-center gap-2 rounded-xl border px-3 py-2.5 text-sm font-medium transition-colors ${
                loginMode === "IT"
                  ? "border-blue-500 bg-blue-500/15 text-slate-50"
                  : "border-slate-800 bg-[#0b101b] text-slate-400 hover:text-slate-200 hover:border-slate-700"
              }`}
            >
              <Monitor className={`h-4 w-4 ${loginMode === "IT" ? "text-blue-400" : "text-slate-500"}`} />
              IT Login
            </button>

            <button
              type="button"
              onClick={() => {
                setLoginMode("OT");
                setError(null);
              }}
              aria-pressed={loginMode === "OT"}
              className={`flex items-center justify-center gap-2 rounded-xl border px-3 py-2.5 text-sm font-medium transition-colors ${
                loginMode === "OT"
                  ? "border-blue-500 bg-blue-500/15 text-slate-50"
                  : "border-slate-800 bg-[#0b101b] text-slate-400 hover:text-slate-200 hover:border-slate-700"
              }`}
            >
              <Factory className={`h-4 w-4 ${loginMode === "OT" ? "text-blue-400" : "text-slate-500"}`} />
              OT Login
            </button>
          </div>
        </div>

        {/* Credentials Form */}
        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label htmlFor="login-username" className="block text-xs font-medium text-slate-300 mb-1.5">
              Username
            </label>
            <input
              id="login-username"
              type="text"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter your username"
              className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-slate-300 mb-1.5">
              Password
            </label>
            <div className="relative">
              <input
                id="login-password"
                type={showPassword ? "text" : "password"}
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="w-full rounded-lg border border-slate-800 bg-[#090d16] pl-3.5 pr-10 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 hover:text-slate-200"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white font-semibold text-sm py-2.5 transition-colors"
          >
            {loading ? "Signing in..." : `Sign In (${loginMode} Login)`}
          </button>
        </form>
      </div>
    </div>
  );
}
