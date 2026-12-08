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
    <div className="min-h-screen bg-[#14231D] flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-[#2F4A3C] bg-[#22372D] p-7 sm:p-8 shadow-panel">
        {/* Brand Header */}
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-[#2A4034] border border-[#D9A441]/40 flex items-center justify-center text-[#D9A441]">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-[#E8E8D8]">
              ResiNet-IDAM
            </h1>
            <p className="text-xs text-[#A9B5A8]">IT-OT Security Management</p>
          </div>
        </div>

        <p className="mt-4 text-sm text-[#A9B5A8] leading-relaxed">
          Sign in to monitor infrastructure protection, review threats, verify access, and manage accounts.
        </p>

        {/* IT Login / OT Login Selector on the Same Page */}
        <div className="mt-6">
          <span className="block text-xs font-medium text-[#A9B5A8] mb-2">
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
                  ? "border-[#D9A441] bg-[#D9A441]/15 text-[#E8E8D8]"
                  : "border-[#2F4A3C] bg-[#1A2C24] text-[#A9B5A8] hover:text-[#E8E8D8]"
              }`}
            >
              <Monitor className={`h-4 w-4 ${loginMode === "IT" ? "text-[#D9A441]" : "text-[#7D8F82]"}`} />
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
                  ? "border-[#D9A441] bg-[#D9A441]/15 text-[#E8E8D8]"
                  : "border-[#2F4A3C] bg-[#1A2C24] text-[#A9B5A8] hover:text-[#E8E8D8]"
              }`}
            >
              <Factory className={`h-4 w-4 ${loginMode === "OT" ? "text-[#D9A441]" : "text-[#7D8F82]"}`} />
              OT Login
            </button>
          </div>
          <p className="mt-2 text-xs text-[#A9B5A8]">
            {loginMode === "IT"
              ? "For IT security personnel and administrators."
              : "For industrial OT operators and administrators."}
          </p>
        </div>

        {/* Credentials Form */}
        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label htmlFor="login-username" className="block text-xs font-medium text-[#E8E8D8] mb-1.5">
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
              className="w-full rounded-lg border border-[#2F4A3C] bg-[#1A2C24] px-3.5 py-2.5 text-sm text-[#E8E8D8] placeholder-[#7D8F82] focus:border-[#D9A441] focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-[#E8E8D8] mb-1.5">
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
                className="w-full rounded-lg border border-[#2F4A3C] bg-[#1A2C24] pl-3.5 pr-10 py-2.5 text-sm text-[#E8E8D8] placeholder-[#7D8F82] focus:border-[#D9A441] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                className="absolute inset-y-0 right-0 flex items-center px-3 text-[#A9B5A8] hover:text-[#E8E8D8]"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[#D87568]/50 bg-[#D87568]/15 px-3.5 py-2.5 text-xs text-[#F09D92]"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-[#D9A441] hover:bg-[#C69234] disabled:opacity-60 text-[#14231D] font-semibold text-sm py-2.5 transition-colors"
          >
            {loading ? "Signing in..." : `Sign In (${loginMode} Login)`}
          </button>
        </form>
      </div>
    </div>
  );
}
