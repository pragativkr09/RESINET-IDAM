"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  UserCheck,
  XCircle,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import {
  AccessDecisionRecord,
  AccessEvaluationResponse,
  UserProfile,
  ZeroTrustPolicy,
  ZeroTrustResourceOption,
  ZeroTrustStats,
} from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatCard,
  StatusBadge,
} from "@/components/ui/Primitives";

interface ZeroTrustSectionProps {
  token: string;
}

type HistoryFilter = "ALL" | "ALLOW" | "DENY" | "HIGH_RISK";

const NETWORK_ZONES = [
  { id: "CORPORATE_IT", label: "Corporate IT Network" },
  { id: "OT_CONTROL_NET", label: "OT Control Network" },
  { id: "VPN_REMOTE", label: "Remote VPN" },
  { id: "UNTRUSTED_EXTERNAL", label: "Untrusted External" },
];

const DEVICE_TRUST_OPTIONS = [
  { id: "TRUSTED", label: "Trusted (Compliant Endpoint)", posture: 92 },
  { id: "DEGRADED", label: "Degraded (Pending Patch / Warning)", posture: 58 },
  { id: "UNTRUSTED", label: "Untrusted (Unmanaged / Compromised)", posture: 25 },
];

const PAGE_SIZE = 10;

function formatDecisionLabel(decision: string): string {
  if (decision === "STEP_UP_REQUIRED") return "ADDITIONAL VERIFICATION REQUIRED";
  return decision;
}

function decisionVariant(decision: string): "emerald" | "amber" | "rose" {
  if (decision === "ALLOW") return "emerald";
  if (decision === "STEP_UP_REQUIRED") return "amber";
  return "rose";
}

function riskVariant(level: string): "emerald" | "blue" | "amber" | "rose" {
  if (level === "CRITICAL" || level === "HIGH") return "rose";
  if (level === "MODERATE") return "amber";
  return "emerald";
}

function factorBadgeVariant(status: string): "emerald" | "amber" | "rose" | "blue" {
  if (status === "PASS") return "emerald";
  if (status === "WARN") return "amber";
  if (status === "FAIL") return "rose";
  return "blue";
}

export default function ZeroTrustSection({ token }: ZeroTrustSectionProps) {
  const [authUser, setAuthUser] = useState<UserProfile | null>(null);
  const [stats, setStats] = useState<ZeroTrustStats | null>(null);
  const [policies, setPolicies] = useState<ZeroTrustPolicy[]>([]);
  const [resources, setResources] = useState<ZeroTrustResourceOption[]>([]);
  const [decisions, setDecisions] = useState<AccessDecisionRecord[]>([]);

  const [loadingOverview, setLoadingOverview] = useState(true);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);

  // Access Verification Engine form state
  const [selectedResourceKey, setSelectedResourceKey] = useState("it_ot_ids_engine::analyze_traffic");
  const [networkZone, setNetworkZone] = useState("CORPORATE_IT");
  const [deviceTrustStatus, setDeviceTrustStatus] = useState("TRUSTED");
  const [mfaVerified, setMfaVerified] = useState(true);
  const [accessPurpose, setAccessPurpose] = useState("Scheduled IT-OT security verification");
  const [evaluating, setEvaluating] = useState(false);
  const [evalResult, setEvalResult] = useState<AccessEvaluationResponse | null>(null);
  const [evalError, setEvalError] = useState<string | null>(null);

  // Access Decision History filter & pagination
  const [historyFilter, setHistoryFilter] = useState<HistoryFilter>("ALL");
  const [pageIndex, setPageIndex] = useState(0);

  // Policy inline editing state (admin only)
  const [editingPolicyId, setEditingPolicyId] = useState<number | null>(null);
  const [editMinTrust, setEditMinTrust] = useState<string>("65");
  const [editAllowedZones, setEditAllowedZones] = useState<string[]>([]);
  const [editRequireMfa, setEditRequireMfa] = useState<boolean>(true);
  const [editDescription, setEditDescription] = useState<string>("");
  const [savingPolicyId, setSavingPolicyId] = useState<number | null>(null);

  const canEvaluate = Boolean(authUser?.permissions.includes("zero_trust:evaluate"));
  const isAdminPolicyManager = Boolean(
    authUser &&
      authUser.role_name === "admin" &&
      authUser.permissions.includes("zero_trust:manage_policy")
  );

  const loadHistory = useCallback(
    async (filter: HistoryFilter, page: number) => {
      setLoadingHistory(true);
      try {
        const params = new URLSearchParams();
        params.set("limit", String(PAGE_SIZE));
        params.set("offset", String(page * PAGE_SIZE));
        if (filter === "ALLOW") params.set("decision_filter", "ALLOW");
        if (filter === "DENY") params.set("decision_filter", "DENY");
        if (filter === "HIGH_RISK") params.set("high_risk_only", "true");
        const rows = await apiRequest<AccessDecisionRecord[]>(
          `/api/zero-trust/decisions?${params.toString()}`,
          {},
          token
        );
        setDecisions(rows);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load access decision history.");
      } finally {
        setLoadingHistory(false);
      }
    },
    [token]
  );

  const loadZeroTrustOverview = useCallback(async () => {
    setLoadingOverview(true);
    setError(null);
    try {
      const [me, st, pols, resOpts] = await Promise.all([
        apiRequest<UserProfile>("/api/auth/me", {}, token),
        apiRequest<ZeroTrustStats>("/api/zero-trust/stats", {}, token),
        apiRequest<ZeroTrustPolicy[]>("/api/zero-trust/policies", {}, token),
        apiRequest<ZeroTrustResourceOption[]>("/api/zero-trust/resources", {}, token),
      ]);
      setAuthUser(me);
      setStats(st);
      setPolicies(pols);
      setResources(resOpts);
      if (resOpts.length > 0) {
        setSelectedResourceKey((prev) =>
          resOpts.some((r) => `${r.resource_name}::${r.action_name}` === prev)
            ? prev
            : `${resOpts[0].resource_name}::${resOpts[0].action_name}`
        );
      }
      if (me.role_name === "ot_operator" || me.department.toUpperCase() === "OT") {
        setNetworkZone((prev) => (prev === "CORPORATE_IT" ? "OT_CONTROL_NET" : prev));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load Zero-Trust control plane.");
    } finally {
      setLoadingOverview(false);
    }
  }, [token]);

  useEffect(() => {
    void loadZeroTrustOverview();
  }, [loadZeroTrustOverview]);

  useEffect(() => {
    void loadHistory(historyFilter, pageIndex);
  }, [historyFilter, pageIndex, loadHistory]);

  const selectedResource = useMemo(
    () =>
      resources.find((r) => `${r.resource_name}::${r.action_name}` === selectedResourceKey) || null,
    [resources, selectedResourceKey]
  );

  const handleVerifyAccess = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedResource) return;
    setEvaluating(true);
    setEvalError(null);
    const posture =
      DEVICE_TRUST_OPTIONS.find((d) => d.id === deviceTrustStatus)?.posture ?? 85;
    try {
      const result = await apiRequest<AccessEvaluationResponse>(
        "/api/zero-trust/evaluate",
        {
          method: "POST",
          body: JSON.stringify({
            resource_name: selectedResource.resource_name,
            action_name: selectedResource.action_name,
            network_zone: networkZone,
            device_posture_score: posture,
            device_trust_status: deviceTrustStatus,
            mfa_verified: mfaVerified,
            recent_anomalies_count: 0,
            access_purpose: accessPurpose.trim() || undefined,
          }),
        },
        token
      );
      setEvalResult(result);
      const [st] = await Promise.all([
        apiRequest<ZeroTrustStats>("/api/zero-trust/stats", {}, token),
        loadHistory(historyFilter, 0),
      ]);
      setStats(st);
      setPageIndex(0);
    } catch (err) {
      setEvalError(err instanceof Error ? err.message : "Zero-Trust verification failed.");
    } finally {
      setEvaluating(false);
    }
  };

  const handleTogglePolicy = async (policy: ZeroTrustPolicy) => {
    setSavingPolicyId(policy.policy_id);
    setPolicyNotice(null);
    setError(null);
    try {
      const updated = await apiRequest<ZeroTrustPolicy>(
        `/api/zero-trust/policies/${policy.policy_id}`,
        {
          method: "PATCH",
          body: JSON.stringify({ is_enabled: !policy.is_enabled }),
        },
        token
      );
      setPolicies((prev) => prev.map((p) => (p.policy_id === updated.policy_id ? updated : p)));
      const [st, resOpts] = await Promise.all([
        apiRequest<ZeroTrustStats>("/api/zero-trust/stats", {}, token),
        apiRequest<ZeroTrustResourceOption[]>("/api/zero-trust/resources", {}, token),
      ]);
      setStats(st);
      setResources(resOpts);
      setPolicyNotice(
        `Policy '${updated.policy_name}' is now ${updated.is_enabled ? "enabled" : "disabled"}.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update policy state.");
    } finally {
      setSavingPolicyId(null);
    }
  };

  const beginEditPolicy = (policy: ZeroTrustPolicy) => {
    setEditingPolicyId(policy.policy_id);
    setEditMinTrust(String(policy.min_trust_score));
    setEditAllowedZones(
      policy.allowed_zones
        .split(",")
        .map((z) => z.trim())
        .filter(Boolean)
    );
    setEditRequireMfa(policy.require_mfa);
    setEditDescription(policy.description);
    setPolicyNotice(null);
    setError(null);
  };

  const toggleEditZone = (zoneId: string) => {
    setEditAllowedZones((prev) =>
      prev.includes(zoneId) ? prev.filter((z) => z !== zoneId) : [...prev, zoneId]
    );
  };

  const handleSavePolicy = async (policyId: number) => {
    const minTrustVal = Number(editMinTrust);
    if (Number.isNaN(minTrustVal) || minTrustVal < 0 || minTrustVal > 100) {
      setError("Minimum trust score must be between 0 and 100.");
      return;
    }
    if (editAllowedZones.length === 0) {
      setError("Select at least one allowed network zone.");
      return;
    }
    setSavingPolicyId(policyId);
    setError(null);
    setPolicyNotice(null);
    try {
      const updated = await apiRequest<ZeroTrustPolicy>(
        `/api/zero-trust/policies/${policyId}`,
        {
          method: "PATCH",
          body: JSON.stringify({
            min_trust_score: minTrustVal,
            allowed_zones: editAllowedZones.join(","),
            require_mfa: editRequireMfa,
            description: editDescription.trim(),
          }),
        },
        token
      );
      setPolicies((prev) => prev.map((p) => (p.policy_id === updated.policy_id ? updated : p)));
      const [st, resOpts] = await Promise.all([
        apiRequest<ZeroTrustStats>("/api/zero-trust/stats", {}, token),
        apiRequest<ZeroTrustResourceOption[]>("/api/zero-trust/resources", {}, token),
      ]);
      setStats(st);
      setResources(resOpts);
      setEditingPolicyId(null);
      setPolicyNotice(`Updated Zero-Trust policy '${updated.policy_name}'.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save policy changes.");
    } finally {
      setSavingPolicyId(null);
    }
  };

  const derivedUserDomain = authUser
    ? authUser.role_name === "admin"
      ? "ADMIN"
      : authUser.role_name === "ot_operator" ||
        ["OT", "OPERATIONAL TECHNOLOGY", "OT_SUB_CONTROL", "ICS", "SCADA"].includes(
          authUser.department.toUpperCase()
        )
      ? "OT"
      : "IT"
    : "—";

  const baselineRiskFactors = useMemo(() => {
    if (evalResult?.risk_factors && evalResult.risk_factors.length > 0) {
      return evalResult.risk_factors;
    }
    return [
      {
        factor: "Identity Verification",
        status: authUser ? "PASS" : "INFO",
        impact: authUser ? `Baseline ${authUser.trust_baseline}/100` : "Session Check",
        detail: authUser
          ? `Authenticated session for '${authUser.username}' (${authUser.role_name}).`
          : "Loading authenticated identity from backend session.",
      },
      {
        factor: "Role & Permission Validation",
        status: authUser ? "PASS" : "INFO",
        impact: authUser ? `${authUser.permissions.length} Permissions` : "RBAC",
        detail: "Backend evaluates required RBAC permission on every access request.",
      },
      {
        factor: "Department Compatibility",
        status: "INFO",
        impact: `${derivedUserDomain} Domain`,
        detail: "Enforces strict IT/OT domain separation for restricted infrastructure resources.",
      },
      {
        factor: "Device Trust",
        status: deviceTrustStatus === "TRUSTED" ? "PASS" : deviceTrustStatus === "DEGRADED" ? "WARN" : "FAIL",
        impact: `${DEVICE_TRUST_OPTIONS.find((d) => d.id === deviceTrustStatus)?.posture ?? 92}/100`,
        detail: "Endpoint posture capped server-side by authenticated session posture.",
      },
      {
        factor: "Network Trust",
        status: networkZone === "UNTRUSTED_EXTERNAL" ? "FAIL" : "PASS",
        impact: networkZone,
        detail: "Micro-segmentation policy checks network zone allowlist.",
      },
      {
        factor: "Resource Sensitivity",
        status: selectedResource?.sensitivity === "CRITICAL" ? "WARN" : "INFO",
        impact: selectedResource?.sensitivity || "HIGH",
        detail: selectedResource
          ? `${selectedResource.label} (${selectedResource.domain} domain).`
          : "Policy sensitivity and MFA requirements applied.",
      },
    ];
  }, [evalResult, authUser, derivedUserDomain, deviceTrustStatus, networkZone, selectedResource]);

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="Objective 03 · Continuous Policy Enforcement"
        title="Zero-Trust Security"
        description="Real-time Policy Decision Point (PDP), deterministic risk scoring, policy governance, and MySQL-persisted access audit history."
        rightSlot={
          <div className="flex items-center gap-2.5">
            <StatusBadge
              label={
                stats
                  ? `${stats.active_policies}/${stats.total_policies} Policies Active`
                  : "Default-Deny Enforced"
              }
              variant="emerald"
            />
            <button
              type="button"
              onClick={() => {
                void loadZeroTrustOverview();
                void loadHistory(historyFilter, pageIndex);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090d16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-blue-500/60 hover:text-white transition-colors"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingOverview ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        }
      />

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* 4 Live Statistics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Total Access Requests"
          value={stats ? stats.total_requests : "—"}
          hint="Persisted in MySQL access_decisions"
          tone="blue"
          icon={<Activity className="h-4 w-4" />}
        />
        <StatCard
          label="Access Granted"
          value={stats ? stats.access_granted : "—"}
          hint="ALLOW decisions authorized by PDP"
          tone="emerald"
          icon={<CheckCircle2 className="h-4 w-4" />}
        />
        <StatCard
          label="Access Denied"
          value={stats ? stats.access_denied : "—"}
          hint={
            stats && stats.additional_verification_required > 0
              ? `+ ${stats.additional_verification_required} step-up required`
              : "Blocked by RBAC, zone, or default-deny"
          }
          tone="rose"
          icon={<XCircle className="h-4 w-4" />}
        />
        <StatCard
          label="High-Risk Requests"
          value={stats ? stats.high_risk_requests : "—"}
          hint="Risk score >= 50 or hard policy denial"
          tone="amber"
          icon={<ShieldAlert className="h-4 w-4" />}
        />
      </div>

      {/* Zero-Trust Access Verification + Access Risk Assessment */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel className="lg:col-span-7">
          <PanelHeader
            title="Zero-Trust Access Verification"
            subtitle="Identity, role, and department are bound strictly to your authenticated backend session."
            action={
              authUser && (
                <StatusBadge label={`Session: ${authUser.username}`} variant="blue" />
              )
            }
          />
          <form onSubmit={handleVerifyAccess} className="p-5 space-y-4">
            {/* Authenticated Identity Context (Read-Only) */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 rounded-xl border border-slate-800 bg-[#090d16] p-3.5">
              <div>
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  User Identity
                </div>
                <div className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                  <Lock className="h-3 w-3 text-teal-400" />
                  {authUser ? `${authUser.full_name} (${authUser.username})` : "Loading..."}
                </div>
              </div>
              <div>
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  User Role
                </div>
                <div className="mt-1 text-xs font-semibold text-blue-300 font-mono">
                  {authUser ? authUser.role_name : "—"}
                </div>
              </div>
              <div>
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Department / Domain
                </div>
                <div className="mt-1 text-xs font-semibold text-teal-300">
                  {authUser ? `${authUser.department} (${derivedUserDomain})` : "—"}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Requested Resource
                </label>
                <select
                  value={selectedResourceKey}
                  onChange={(e) => setSelectedResourceKey(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  {resources.map((res) => (
                    <option
                      key={`${res.resource_name}::${res.action_name}`}
                      value={`${res.resource_name}::${res.action_name}`}
                    >
                      {res.label} [{res.domain} · {res.sensitivity}]
                    </option>
                  ))}
                </select>
                {selectedResource && (
                  <p className="mt-1 text-[11px] text-slate-400">
                    {selectedResource.description}
                  </p>
                )}
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Network Zone
                </label>
                <select
                  value={networkZone}
                  onChange={(e) => setNetworkZone(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  {NETWORK_ZONES.map((z) => (
                    <option key={z.id} value={z.id}>
                      {z.label} ({z.id})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Device Trust Status
                </label>
                <select
                  value={deviceTrustStatus}
                  onChange={(e) => setDeviceTrustStatus(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  {DEVICE_TRUST_OPTIONS.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Multi-Factor Authentication (MFA)
                </label>
                <div className="flex items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => setMfaVerified(true)}
                    className={`flex-1 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
                      mfaVerified
                        ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                        : "border-slate-800 bg-[#090d16] text-slate-400"
                    }`}
                  >
                    MFA Verified
                  </button>
                  <button
                    type="button"
                    onClick={() => setMfaVerified(false)}
                    className={`flex-1 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
                      !mfaVerified
                        ? "border-amber-500/50 bg-amber-500/15 text-amber-300"
                        : "border-slate-800 bg-[#090d16] text-slate-400"
                    }`}
                  >
                    Unverified
                  </button>
                </div>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Access Purpose
              </label>
              <input
                type="text"
                maxLength={140}
                value={accessPurpose}
                onChange={(e) => setAccessPurpose(e.target.value)}
                placeholder="e.g. Incident triage or scheduled OT telemetry review"
                className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="text-[11px] text-slate-400">
                {canEvaluate
                  ? "Evaluated on backend PDP and persisted to access_decisions."
                  : "Your role does not hold 'zero_trust:evaluate' permission."}
              </div>
              <button
                type="submit"
                disabled={evaluating || !canEvaluate || !selectedResource}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed px-4 py-2 text-xs font-semibold text-white transition-colors"
              >
                <ShieldCheck className="h-4 w-4" />
                {evaluating ? "Verifying..." : "Verify Access"}
              </button>
            </div>

            {evalError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
                {evalError}
              </div>
            )}

            {evalResult && (
              <div
                className={`rounded-xl border p-4 space-y-3 ${
                  evalResult.decision === "ALLOW"
                    ? "border-emerald-500/40 bg-emerald-500/10"
                    : evalResult.decision === "STEP_UP_REQUIRED"
                    ? "border-amber-500/40 bg-amber-500/10"
                    : "border-rose-500/40 bg-rose-500/10"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <StatusBadge
                      label={formatDecisionLabel(evalResult.decision)}
                      variant={decisionVariant(evalResult.decision)}
                    />
                    <span className="font-mono text-xs text-slate-300">
                      Decision #{evalResult.decision_id}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-300">
                    {new Date(evalResult.evaluated_at).toLocaleString()}
                  </div>
                </div>

                <p className="text-xs text-slate-100 leading-relaxed">{evalResult.reason}</p>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-1 text-xs">
                  <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/80 px-3 py-2">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400">
                      Risk Score
                    </div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-100">
                      {evalResult.risk_score.toFixed(1)}/100 ({evalResult.risk_level})
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/80 px-3 py-2">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400">
                      Trust Score
                    </div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-100">
                      {evalResult.computed_trust_score.toFixed(1)} / min{" "}
                      {evalResult.required_trust_score.toFixed(0)}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/80 px-3 py-2 col-span-2">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400">
                      Policy Evaluated
                    </div>
                    <div className="mt-0.5 font-mono font-semibold text-blue-300 truncate">
                      {evalResult.policy_name}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                  {evalResult.checks.map((chk) => (
                    <div
                      key={chk.check}
                      className="flex items-start gap-2 rounded-lg border border-slate-800/80 bg-[#090d16]/70 px-3 py-2 text-[11px]"
                    >
                      {chk.passed ? (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400 mt-0.5" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400 mt-0.5" />
                      )}
                      <div>
                        <div className="font-semibold text-slate-200">{chk.check}</div>
                        <div className="text-slate-400">{chk.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </form>
        </Panel>

        {/* Access Risk Assessment */}
        <Panel className="lg:col-span-5">
          <PanelHeader
            title="Access Risk Assessment"
            subtitle="Deterministic 6-factor scoring (Trust = 0.40·Identity + 0.35·Device + Zone − Penalty; Risk = 100 − Trust)."
            action={
              evalResult ? (
                <StatusBadge
                  label={`Risk ${evalResult.risk_score.toFixed(1)} · ${evalResult.risk_level}`}
                  variant={riskVariant(evalResult.risk_level)}
                />
              ) : (
                <StatusBadge label="Deterministic Model" variant="blue" />
              )
            }
          />
          <div className="p-5 space-y-2.5">
            {baselineRiskFactors.map((item) => (
              <div
                key={item.factor}
                className="rounded-xl border border-slate-800 bg-[#090d16] p-3 space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-100">{item.factor}</span>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono text-[11px] text-slate-400">{item.impact}</span>
                    <StatusBadge
                      label={item.status}
                      variant={factorBadgeVariant(item.status)}
                    />
                  </div>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">{item.detail}</p>
              </div>
            ))}
            <div className="rounded-lg border border-slate-800/80 bg-[#0b101b] px-3 py-2 text-[11px] text-slate-400">
              Hard boundary failures (missing RBAC permission, IT/OT domain mismatch, or disallowed network zone) cap trust at 35.0/100 (Risk &ge; 65.0) and enforce DENY.
            </div>
          </div>
        </Panel>
      </div>

      {/* Zero-Trust Policy Management */}
      <Panel>
        <PanelHeader
          title="Zero-Trust Policy Management"
          subtitle="Policies enforced from MySQL zero_trust_policies. Only authorized administrators can modify rules."
          action={
            isAdminPolicyManager ? (
              <StatusBadge label="Admin Governance Enabled" variant="blue" />
            ) : (
              <StatusBadge label="Read-Only View" variant="slate" />
            )
          }
        />

        {policyNotice && (
          <div className="mx-5 mt-4 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
            {policyNotice}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-[#090d16] text-slate-400">
              <tr>
                <th className="py-2.5 px-4 font-medium">Policy & Resource</th>
                <th className="py-2.5 px-4 font-medium">Permission</th>
                <th className="py-2.5 px-4 font-medium">Allowed Zones</th>
                <th className="py-2.5 px-4 font-medium">Min Trust</th>
                <th className="py-2.5 px-4 font-medium">MFA</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
                {isAdminPolicyManager && (
                  <th className="py-2.5 px-4 font-medium text-right">Controls</th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {policies.length === 0 ? (
                <tr>
                  <td
                    colSpan={isAdminPolicyManager ? 7 : 6}
                    className="py-8 px-4 text-center text-xs text-slate-400"
                  >
                    {loadingOverview
                      ? "Loading Zero-Trust policies..."
                      : "No policies found in zero_trust_policies."}
                  </td>
                </tr>
              ) : (
                policies.map((pol) => {
                  const isEditing = editingPolicyId === pol.policy_id;
                  const isSaving = savingPolicyId === pol.policy_id;
                  return (
                    <React.Fragment key={pol.policy_id}>
                      <tr className="hover:bg-slate-800/35">
                        <td className="py-3 px-4">
                          <div className="font-mono font-semibold text-slate-100">
                            {pol.policy_name}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            {pol.resource_name} · {pol.action_name}
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5 max-w-md">
                            {pol.description}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-blue-300">
                          {pol.required_permission}
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex flex-wrap gap-1">
                            {pol.allowed_zones
                              .split(",")
                              .map((z) => z.trim())
                              .filter(Boolean)
                              .map((z) => (
                                <StatusBadge key={z} label={z} variant="slate" />
                              ))}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-200 tabular-nums">
                          {pol.min_trust_score.toFixed(0)}
                        </td>
                        <td className="py-3 px-4">
                          <StatusBadge
                            label={pol.require_mfa ? "Required" : "Optional"}
                            variant={pol.require_mfa ? "teal" : "slate"}
                          />
                        </td>
                        <td className="py-3 px-4">
                          <StatusBadge
                            label={pol.is_enabled ? "Enabled" : "Disabled"}
                            variant={pol.is_enabled ? "emerald" : "rose"}
                          />
                        </td>
                        {isAdminPolicyManager && (
                          <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                            <button
                              type="button"
                              disabled={isSaving}
                              onClick={() =>
                                isEditing ? setEditingPolicyId(null) : beginEditPolicy(pol)
                              }
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#090d16] px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-blue-500/60"
                            >
                              <SlidersHorizontal className="h-3 w-3" />
                              {isEditing ? "Close" : "Edit"}
                            </button>
                            <button
                              type="button"
                              disabled={isSaving}
                              onClick={() => void handleTogglePolicy(pol)}
                              className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors ${
                                pol.is_enabled
                                  ? "border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
                                  : "border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                              }`}
                            >
                              {isSaving
                                ? "Saving..."
                                : pol.is_enabled
                                ? "Disable"
                                : "Enable"}
                            </button>
                          </td>
                        )}
                      </tr>

                      {isEditing && isAdminPolicyManager && (
                        <tr className="bg-[#090d16]/90">
                          <td colSpan={7} className="p-4 border-t border-slate-800">
                            <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
                              <div className="md:col-span-2">
                                <label className="block text-[11px] font-medium text-slate-300 mb-1">
                                  Min Trust (0–100)
                                </label>
                                <input
                                  type="number"
                                  min={0}
                                  max={100}
                                  step={1}
                                  value={editMinTrust}
                                  onChange={(e) => setEditMinTrust(e.target.value)}
                                  className="w-full rounded-lg border border-slate-700 bg-[#0f1624] px-2.5 py-1.5 text-xs text-slate-100"
                                />
                              </div>

                              <div className="md:col-span-4">
                                <label className="block text-[11px] font-medium text-slate-300 mb-1">
                                  Allowed Zones
                                </label>
                                <div className="flex flex-wrap gap-1.5">
                                  {NETWORK_ZONES.filter((z) => z.id !== "UNTRUSTED_EXTERNAL").map(
                                    (z) => {
                                      const active = editAllowedZones.includes(z.id);
                                      return (
                                        <button
                                          key={z.id}
                                          type="button"
                                          onClick={() => toggleEditZone(z.id)}
                                          className={`rounded-md border px-2 py-1 font-mono text-[10px] ${
                                            active
                                              ? "border-blue-500 bg-blue-500/20 text-blue-200"
                                              : "border-slate-700 bg-[#0f1624] text-slate-400"
                                          }`}
                                        >
                                          {z.id}
                                        </button>
                                      );
                                    }
                                  )}
                                </div>
                              </div>

                              <div className="md:col-span-2">
                                <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer pb-1">
                                  <input
                                    type="checkbox"
                                    checked={editRequireMfa}
                                    onChange={(e) => setEditRequireMfa(e.target.checked)}
                                    className="rounded border-slate-700 bg-[#0f1624]"
                                  />
                                  Require MFA
                                </label>
                              </div>

                              <div className="md:col-span-3">
                                <label className="block text-[11px] font-medium text-slate-300 mb-1">
                                  Description
                                </label>
                                <input
                                  type="text"
                                  maxLength={255}
                                  value={editDescription}
                                  onChange={(e) => setEditDescription(e.target.value)}
                                  className="w-full rounded-lg border border-slate-700 bg-[#0f1624] px-2.5 py-1.5 text-xs text-slate-100"
                                />
                              </div>

                              <div className="md:col-span-1 text-right">
                                <button
                                  type="button"
                                  disabled={isSaving}
                                  onClick={() => void handleSavePolicy(pol.policy_id)}
                                  className="rounded-lg bg-blue-600 hover:bg-blue-500 px-3 py-1.5 text-xs font-semibold text-white"
                                >
                                  Save
                                </button>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Access Decision History */}
      <Panel>
        <PanelHeader
          title="Access Decision History"
          subtitle="Live policy evaluations recorded in MySQL access_decisions."
          action={
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: "ALL", label: "All" },
                  { id: "ALLOW", label: "Allowed" },
                  { id: "DENY", label: "Denied" },
                  { id: "HIGH_RISK", label: "High Risk" },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setHistoryFilter(tab.id);
                    setPageIndex(0);
                  }}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                    historyFilter === tab.id
                      ? "border-blue-500 bg-blue-600 text-white"
                      : "border-slate-800 bg-[#090d16] text-slate-300 hover:text-white"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          }
        />

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-[#090d16] text-slate-400">
              <tr>
                <th className="py-2.5 px-4 font-medium">Decision ID</th>
                <th className="py-2.5 px-4 font-medium">User</th>
                <th className="py-2.5 px-4 font-medium">Requested Resource</th>
                <th className="py-2.5 px-4 font-medium">Decision</th>
                <th className="py-2.5 px-4 font-medium">Risk Score</th>
                <th className="py-2.5 px-4 font-medium">Reason</th>
                <th className="py-2.5 px-4 font-medium">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loadingHistory ? (
                <tr>
                  <td colSpan={7} className="py-8 px-4 text-center text-xs text-slate-400">
                    Loading access decisions...
                  </td>
                </tr>
              ) : decisions.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 px-4 text-center text-xs text-slate-400">
                    No access decisions match the selected filter.
                  </td>
                </tr>
              ) : (
                decisions.map((d) => (
                  <tr key={d.decision_id} className="hover:bg-slate-800/35">
                    <td className="py-3 px-4 font-mono text-slate-300 tabular-nums">
                      #{d.decision_id}
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-100 flex items-center gap-1.5">
                        <UserCheck className="h-3.5 w-3.5 text-slate-500" />
                        {d.username || `user:${d.user_id ?? "unknown"}`}
                      </div>
                      {(d.user_role || d.user_department) && (
                        <div className="text-[11px] text-slate-400">
                          {d.user_role || "—"} · {d.user_department || "—"}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-mono text-blue-300">{d.resource_name}</div>
                      <div className="text-[11px] text-slate-400">
                        {d.action_name} · {d.network_zone}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge
                        label={formatDecisionLabel(d.decision)}
                        variant={decisionVariant(d.decision)}
                      />
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge
                        label={`${Number(d.risk_score ?? 0).toFixed(1)} · ${d.risk_level || "LOW"}`}
                        variant={riskVariant(d.risk_level || "LOW")}
                      />
                    </td>
                    <td className="py-3 px-4 text-slate-300 max-w-xs">{d.reason}</td>
                    <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                      {new Date(d.evaluated_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="flex items-center justify-between border-t border-slate-800/70 px-5 py-3 text-xs text-slate-400">
          <span>
            Page {pageIndex + 1} · Showing {decisions.length} record(s)
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={pageIndex === 0 || loadingHistory}
              onClick={() => setPageIndex((p) => Math.max(0, p - 1))}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#090d16] px-2.5 py-1 text-slate-300 disabled:opacity-40 hover:text-white"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Previous
            </button>
            <button
              type="button"
              disabled={decisions.length < PAGE_SIZE || loadingHistory}
              onClick={() => setPageIndex((p) => p + 1)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#090d16] px-2.5 py-1 text-slate-300 disabled:opacity-40 hover:text-white"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </Panel>
    </div>
  );
}
