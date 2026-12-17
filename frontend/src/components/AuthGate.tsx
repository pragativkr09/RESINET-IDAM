"use client";

import React, { useState } from "react";
import { Eye, EyeOff, Lock, ShieldCheck } from "lucide-react";
import { apiRequest } from "@/lib/api";
import { LoginResponse } from "@/lib/types";

interface AuthGateProps {
  onLoginSuccess: (resp: LoginResponse) => void;
}

export default function AuthGate({ onLoginSuccess }: AuthGateProps) {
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
      const resp = await apiRequest<LoginResponse>("/api/auth/admin-login", {
        method: "POST",
        body: JSON.stringify({
          username: username.trim(),
          password,
        }),
      });
      onLoginSuccess(resp);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to sign in. Please verify your administrator credentials."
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
          <div>
            <h1 className="text-xl font-bold tracking-wide text-slate-50">
              RESINET-IDAM
            </h1>
            <p className="text-[11px] text-blue-200/80">
              IT-OT Security &amp; Zero-Trust Control Plane
            </p>
          </div>
        </div>

        {/* Admin Login Header */}
        <div className="mt-6 flex items-center justify-between border-b border-slate-800/80 pb-3">
          <div>
            <h2 className="text-base font-semibold tracking-tight text-slate-100">
              Admin Login
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Sign in with an authorized administrator account.
            </p>
          </div>
          <span className="inline-flex items-center gap-1 rounded-md border border-blue-500/30 bg-blue-500/10 px-2 py-1 font-mono text-[10px] font-medium text-blue-300">
            <Lock className="h-3 w-3" />
            ADMIN ONLY
          </span>
        </div>

        {/* Administrator Credentials Form */}
        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label
              htmlFor="login-username"
              className="block text-xs font-medium text-slate-300 mb-1.5"
            >
              Administrator Username
            </label>
            <input
              id="login-username"
              type="text"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter administrator username"
              className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="login-password"
              className="block text-xs font-medium text-slate-300 mb-1.5"
            >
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
            {loading ? "Signing in..." : "Sign In"}
          </button>
        </form>
      </div>
    </div>
  );
}
