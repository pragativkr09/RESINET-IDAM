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
    <div className="min-h-screen bg-[#F5F7FA] flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-[#DCE4ED] bg-[#FFFFFF] p-7 sm:p-8 shadow-panel">
        {/* Brand Header */}
        <div className="flex items-center gap-3">
          <div className="h-11 w-11 rounded-xl bg-[#142B4A] flex items-center justify-center text-[#FFFFFF]">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-[#142B4A]">
              ResiNet-IDAM
            </h1>
            <p className="text-xs text-[#64748B]">IT-OT Security Management Platform</p>
          </div>
        </div>

        <p className="mt-4 text-sm text-[#64748B] leading-relaxed">
          Sign in to monitor IT-OT protection, review adaptive monitoring, verify Zero-Trust principles, and manage user access.
        </p>

        {/* IT Login / OT Login Selector on the Same Page */}
        <div className="mt-6">
          <span className="block text-xs font-medium text-[#172B43] mb-2">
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
                  ? "border-[#142B4A] bg-[#EAF1F8] text-[#142B4A]"
                  : "border-[#DCE4ED] bg-[#FFFFFF] text-[#64748B] hover:text-[#172B43] hover:bg-[#F5F7FA]"
              }`}
            >
              <Monitor className={`h-4 w-4 ${loginMode === "IT" ? "text-[#142B4A]" : "text-[#64748B]"}`} />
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
                  ? "border-[#142B4A] bg-[#EAF1F8] text-[#142B4A]"
                  : "border-[#DCE4ED] bg-[#FFFFFF] text-[#64748B] hover:text-[#172B43] hover:bg-[#F5F7FA]"
              }`}
            >
              <Factory className={`h-4 w-4 ${loginMode === "OT" ? "text-[#142B4A]" : "text-[#64748B]"}`} />
              OT Login
            </button>
          </div>
          <p className="mt-2 text-xs text-[#64748B]">
            {loginMode === "IT"
              ? "For IT security personnel and administrators."
              : "For industrial OT operators and administrators."}
          </p>
        </div>

        {/* Credentials Form */}
        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label htmlFor="login-username" className="block text-xs font-medium text-[#172B43] mb-1.5">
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
              className="w-full rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-3.5 py-2.5 text-sm text-[#172B43] placeholder-[#94A3B8] focus:border-[#142B4A] focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-[#172B43] mb-1.5">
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
                className="w-full rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] pl-3.5 pr-10 py-2.5 text-sm text-[#172B43] placeholder-[#94A3B8] focus:border-[#142B4A] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                className="absolute inset-y-0 right-0 flex items-center px-3 text-[#64748B] hover:text-[#172B43]"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[#D9534F]/40 bg-[#FDF0F0] px-3.5 py-2.5 text-xs text-[#B53935]"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-[#142B4A] hover:bg-[#243F60] disabled:opacity-60 text-[#FFFFFF] font-semibold text-sm py-2.5 transition-colors"
          >
            {loading ? "Signing in..." : `Sign In (${loginMode} Login)`}
          </button>
        </form>
      </div>
    </div>
  );
}
