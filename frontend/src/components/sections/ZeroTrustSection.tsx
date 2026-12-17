"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Eye,
  HelpCircle,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
  XCircle,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import {
  AccessDecisionRecord,
  AccessEvaluationResponse,
  UserProfile,
  ZeroTrustPolicy,
  ZeroTrustResourceOption,
  ZeroTrustSessionContext,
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
type CheckBadge = "PASS" | "FAIL" | "INFO";

interface RiskCheckItem {
  name: string;
  status: CheckBadge;
  summary: string;
  detail: string;
}

const NETWORK_ZONES = [
  { id: "CORPORATE_IT", label: "Corporate IT (CORPORATE_IT)" },
  { id: "OT_CONTROL_NET", label: "OT Control Network (OT_CONTROL_NET)" },
  { id: "VPN_REMOTE", label: "Remote VPN (VPN_REMOTE)" },
  { id: "UNTRUSTED_EXTERNAL", label: "Untrusted External (UNTRUSTED_EXTERNAL)" },
];

const POLICY_EDIT_ZONES = ["CORPORATE_IT", "OT_CONTROL_NET", "VPN_REMOTE"];
const PAGE_SIZE = 10;

function formatDecisionLabel(decision: string): string {
  if (decision === "STEP_UP_REQUIRED") return "STEP-UP REQUIRED";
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

function checkBadgeVariant(status: CheckBadge): "emerald" | "rose" | "blue" {
  if (status === "PASS") return "emerald";
  if (status === "FAIL") return "rose";
  return "blue";
}

export default function ZeroTrustSection({ token }: ZeroTrustSectionProps) {
  const [authUser, setAuthUser] = useState<UserProfile | null>(null);
  const [sessionCtx, setSessionCtx] = useState<ZeroTrustSessionContext | null>(null);
  const [stats, setStats] = useState<ZeroTrustStats | null>(null);
  const [policies, setPolicies] = useState<ZeroTrustPolicy[]>([]);
  const [resources, setResources] = useState<ZeroTrustResourceOption[]>([]);
  const [decisions, setDecisions] = useState<AccessDecisionRecord[]>([]);
  const [hasNextPage, setHasNextPage] = useState(false);

  const [loadingOverview, setLoadingOverview] = useState(true);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);

  // Component 2: Zero-Trust Access Verification state (only 5 inputs + button)
  const [selectedResourceKey, setSelectedResourceKey] = useState("");
  const [networkZone, setNetworkZone] = useState("CORPORATE_IT");
  const [accessPurpose, setAccessPurpose] = useState("");
  const [evaluating, setEvaluating] = useState(false);
  const [evalResult, setEvalResult] = useState<AccessEvaluationResponse | null>(null);
  const [evalError, setEvalError] = useState<string | null>(null);

  // Component 3: Expandable formula explanation
  const [showFormulaDetails, setShowFormulaDetails] = useState(false);

  // Component 4: Compact expandable policy management
  const [policiesExpanded, setPoliciesExpanded] = useState(false);
  const [expandedPolicyInfoId, setExpandedPolicyInfoId] = useState<number | null>(null);
  const [editingPolicyId, setEditingPolicyId] = useState<number | null>(null);
  const [editMinTrust, setEditMinTrust] = useState<string>("65");
  const [editAllowedZones, setEditAllowedZones] = useState<string[]>([]);
  const [editRequireMfa, setEditRequireMfa] = useState<boolean>(true);
  const [savingPolicyId, setSavingPolicyId] = useState<number | null>(null);

  // Component 5: Access Decision History filter, search, pagination, details modal
  const [historyFilter, setHistoryFilter] = useState<HistoryFilter>("ALL");
  const [searchInput, setSearchInput] = useState("");
  const [appliedSearch, setAppliedSearch] = useState("");
  const [pageIndex, setPageIndex] = useState(0);
  const [inspectedDecision, setInspectedDecision] = useState<AccessDecisionRecord | null>(null);

  const canEvaluate = Boolean(authUser?.permissions.includes("zero_trust:evaluate"));
  const isAdminPolicyManager = Boolean(
    authUser &&
      authUser.role_name === "admin" &&
      authUser.permissions.includes("zero_trust:manage_policy")
  );

  const supportedResources = useMemo(
    () => resources.filter((r) => r.policy_configured),
    [resources]
  );

  const selectedResource = useMemo(
    () =>
      supportedResources.find((r) => `${r.resource_name}::${r.action_name}` === selectedResourceKey) ||
      null,
    [supportedResources, selectedResourceKey]
  );

  const loadHistory = useCallback(
    async (filter: HistoryFilter, page: number, searchTerm: string) => {
      setLoadingHistory(true);
      try {
        const params = new URLSearchParams();
        params.set("limit", String(PAGE_SIZE + 1));
        params.set("offset", String(page * PAGE_SIZE));
        if (filter === "ALLOW") params.set("decision_filter", "ALLOW");
        if (filter === "DENY") params.set("decision_filter", "DENY");
        if (filter === "HIGH_RISK") params.set("high_risk_only", "true");
        if (searchTerm.trim()) params.set("search", searchTerm.trim());

        const rows = await apiRequest<AccessDecisionRecord[]>(
          `/api/zero-trust/decisions?${params.toString()}`,
          {},
          token
        );
        setHasNextPage(rows.length > PAGE_SIZE);
        setDecisions(rows.slice(0, PAGE_SIZE));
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
      const [me, ctx, st, pols, resOpts] = await Promise.all([
        apiRequest<UserProfile>("/api/auth/me", {}, token),
        apiRequest<ZeroTrustSessionContext>("/api/zero-trust/context", {}, token),
        apiRequest<ZeroTrustStats>("/api/zero-trust/stats", {}, token),
        apiRequest<ZeroTrustPolicy[]>("/api/zero-trust/policies", {}, token),
        apiRequest<ZeroTrustResourceOption[]>("/api/zero-trust/resources", {}, token),
      ]);
      setAuthUser(me);
      setSessionCtx(ctx);
      setStats(st);
      setPolicies(pols);
      setResources(resOpts);

      const configured = resOpts.filter((r) => r.policy_configured);
      if (configured.length > 0) {
        setSelectedResourceKey((prev) =>
          configured.some((r) => `${r.resource_name}::${r.action_name}` === prev)
            ? prev
            : `${configured[0].resource_name}::${configured[0].action_name}`
        );
      }
      if (ctx.session_zone && NETWORK_ZONES.some((z) => z.id === ctx.session_zone)) {
        setNetworkZone((prev) => (prev === "CORPORATE_IT" ? ctx.session_zone : prev));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load Zero-Trust module.");
    } finally {
      setLoadingOverview(false);
    }
  }, [token]);

  useEffect(() => {
    void loadZeroTrustOverview();
  }, [loadZeroTrustOverview]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setAppliedSearch(searchInput);
      setPageIndex(0);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    void loadHistory(historyFilter, pageIndex, appliedSearch);
  }, [historyFilter, pageIndex, appliedSearch, loadHistory]);

  const handleVerifyAccess = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedResource) return;
    setEvaluating(true);
    setEvalError(null);
    try {
      const result = await apiRequest<AccessEvaluationResponse>(
        "/api/zero-trust/evaluate",
        {
          method: "POST",
          body: JSON.stringify({
            resource_name: selectedResource.resource_name,
            action_name: selectedResource.action_name,
            network_zone: networkZone,
            access_purpose: accessPurpose.trim() || undefined,
          }),
        },
        token
      );
      setEvalResult(result);
      const [st] = await Promise.all([
        apiRequest<ZeroTrustStats>("/api/zero-trust/stats", {}, token),
        loadHistory(historyFilter, 0, appliedSearch),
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
        `Policy '${updated.policy_name}' ${updated.is_enabled ? "enabled" : "disabled"}.`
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
      setPolicyNotice(`Saved changes to '${updated.policy_name}'.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save policy changes.");
    } finally {
      setSavingPolicyId(null);
    }
  };

  // Component 3: Exactly five verification checks derived from backend evaluation / session context
  const fiveVerificationChecks: RiskCheckItem[] = useMemo(() => {
    if (evalResult) {
      const findCheck = (label: string) =>
        evalResult.checks.find((c) => c.check === label);
      const rbacChk = findCheck("RBAC Permission");
      const domainChk = findCheck("IT/OT Department Compatibility");
      const deviceChk = findCheck("Device Posture Compliance");
      const zoneChk = findCheck("Network Micro-Segmentation Zone");
      const mfaChk = findCheck("MFA Verification");
      const trustChk = findCheck("Continuous Trust Threshold");
      const policyLookupChk = findCheck("Policy Lookup");

      const rbacPassed = policyLookupChk
        ? false
        : Boolean(rbacChk?.passed) && Boolean(domainChk?.passed);
      const devicePassed = Boolean(deviceChk?.passed);
      const zonePassed = Boolean(zoneChk?.passed);
      const sensitivityPassed = policyLookupChk
        ? false
        : Boolean(mfaChk?.passed) && Boolean(trustChk?.passed);

      const failedLogins = sessionCtx?.failed_login_attempts ?? 0;

      return [
        {
          name: "Identity Verification",
          status: failedLogins === 0 ? "PASS" : "FAIL",
          summary: sessionCtx
            ? `Baseline ${sessionCtx.trust_baseline.toFixed(0)}/100`
            : "Session Verified",
          detail:
            failedLogins === 0
              ? `Authenticated session for '${sessionCtx?.username || authUser?.username || "user"}'.`
              : `${failedLogins} failed login attempt(s) recorded (-${Math.min(45, failedLogins * 5)} penalty).`,
        },
        {
          name: "Role & Permission Validation",
          status: rbacPassed ? "PASS" : "FAIL",
          summary: policyLookupChk
            ? "No Active Policy"
            : rbacPassed
            ? "Authorized"
            : "Denied",
          detail: policyLookupChk
            ? "Default-Deny: no enabled policy matches this resource."
            : `${rbacChk?.detail || "RBAC checked"} · ${domainChk?.detail || ""}`,
        },
        {
          name: "Device Trust",
          status: devicePassed ? "PASS" : "FAIL",
          summary: `${evalResult.effective_posture.toFixed(1)}/100`,
          detail: `Session posture ${evalResult.effective_posture.toFixed(1)}/100 (min 50.0). ${
            sessionCtx?.device_verification_source || "Backend session posture"
          }.`,
        },
        {
          name: "Network Zone Verification",
          status: zonePassed ? "PASS" : "FAIL",
          summary: evalResult.effective_zone,
          detail: zoneChk?.detail || `Evaluated zone '${evalResult.effective_zone}'.`,
        },
        {
          name: "Resource Sensitivity",
          status: sensitivityPassed ? "PASS" : "FAIL",
          summary: `${evalResult.resource_sensitivity} · Min ${evalResult.required_trust_score.toFixed(0)}`,
          detail: `Session MFA: ${evalResult.effective_mfa ? "Verified" : "Unverified"} (${
            sessionCtx?.mfa_verification_source || "session-backed"
          }).`,
        },
      ];
    }

    const sessionPosture = sessionCtx?.device_posture_score;
    return [
      {
        name: "Identity Verification",
        status: sessionCtx
          ? sessionCtx.failed_login_attempts === 0
            ? "PASS"
            : "FAIL"
          : "INFO",
        summary: sessionCtx
          ? `Baseline ${sessionCtx.trust_baseline.toFixed(0)}/100`
          : "Loading",
        detail: sessionCtx
          ? `Authenticated backend session for '${sessionCtx.username}'.`
          : "Verifying session identity.",
      },
      {
        name: "Role & Permission Validation",
        status: "INFO",
        summary: authUser ? authUser.role_name : "Pending",
        detail: "Checked server-side against policy RBAC and IT/OT domain rules on verify.",
      },
      {
        name: "Device Trust",
        status:
          sessionPosture === undefined
            ? "INFO"
            : sessionPosture >= 50.0
            ? "PASS"
            : "FAIL",
        summary:
          sessionPosture !== undefined ? `${sessionPosture.toFixed(1)}/100` : "Loading",
        detail: sessionCtx
          ? `${sessionCtx.device_verification_source}.`
          : "Loading session posture.",
      },
      {
        name: "Network Zone Verification",
        status: "INFO",
        summary: networkZone,
        detail: sessionCtx
          ? `Requested '${networkZone}' (session origin '${sessionCtx.session_zone}').`
          : "Validated against policy allowed zones on verify.",
      },
      {
        name: "Resource Sensitivity",
        status: "INFO",
        summary: selectedResource
          ? `${selectedResource.sensitivity} · Min ${selectedResource.min_trust_score ?? "—"}`
          : "Pending",
        detail: sessionCtx
          ? `Session MFA: ${sessionCtx.mfa_verified ? "Verified" : "Unverified"} (${sessionCtx.mfa_verification_source}).`
          : "Policy threshold and MFA checked on verify.",
      },
    ];
  }, [evalResult, sessionCtx, authUser, networkZone, selectedResource]);

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="OBJECTIVE 02 · ZERO-TRUST SECURITY"
        title="Zero-Trust Security"
        description="Continuous session verification, deterministic risk scoring, policy governance, and persisted access history."
        rightSlot={
          <button
            type="button"
            onClick={() => {
              void loadZeroTrustOverview();
              void loadHistory(historyFilter, pageIndex, appliedSearch);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090d16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-blue-500/60 hover:text-white transition-colors"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingOverview ? "animate-spin" : ""}`} />
            Refresh
          </button>
        }
      />

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* 1. ACCESS REQUEST OVERVIEW */}
      <section aria-label="Access Request Overview" className="space-y-2">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <StatCard
            label="Total Access Requests"
            value={stats ? stats.total_requests : "—"}
            tone="blue"
            icon={<Activity className="h-4 w-4" />}
          />
          <StatCard
            label="Access Granted"
            value={stats ? stats.access_granted : "—"}
            tone="emerald"
            icon={<CheckCircle2 className="h-4 w-4" />}
          />
          <StatCard
            label="Access Denied"
            value={stats ? stats.access_denied : "—"}
            tone="rose"
            icon={<XCircle className="h-4 w-4" />}
          />
          <StatCard
            label="Step-up Verification Required"
            value={stats ? stats.additional_verification_required : "—"}
            tone="amber"
            icon={<ShieldAlert className="h-4 w-4" />}
          />
        </div>
        {stats && (
          <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-[11px] text-slate-400">
            <span>
              Decisions are mutually exclusive (Total = Granted + Denied + Step-up).
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-amber-300">
              High-Risk Requests: {stats.high_risk_requests}
              <span className="text-amber-400/75">(overlaps Denied/Step-up)</span>
            </span>
          </div>
        )}
      </section>

      {/* 2. ZERO-TRUST ACCESS VERIFICATION & 3. ACCESS RISK ASSESSMENT */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* 2. Zero-Trust Access Verification */}
        <Panel className="lg:col-span-7">
          <PanelHeader
            title="Zero-Trust Access Verification"
            subtitle="Requests are evaluated server-side using your authenticated backend session."
          />
          <form onSubmit={handleVerifyAccess} className="p-5 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1.5">
                  Authenticated User
                </label>
                <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs font-medium text-slate-100">
                  <Lock className="h-3.5 w-3.5 shrink-0 text-teal-400" />
                  <span className="truncate">
                    {authUser ? `${authUser.full_name} (${authUser.username})` : "Loading..."}
                  </span>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1.5">
                  User Role
                </label>
                <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs">
                  <span className="font-mono font-semibold text-blue-300">
                    {authUser ? authUser.role_name : "—"}
                  </span>
                  {sessionCtx && (
                    <span className="text-[11px] text-slate-400">
                      {sessionCtx.user_domain} Domain
                    </span>
                  )}
                </div>
              </div>

              <div>
                <label
                  htmlFor="zt-resource"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Requested Resource
                </label>
                <select
                  id="zt-resource"
                  value={selectedResourceKey}
                  onChange={(e) => setSelectedResourceKey(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  {supportedResources.map((res) => (
                    <option
                      key={`${res.resource_name}::${res.action_name}`}
                      value={`${res.resource_name}::${res.action_name}`}
                    >
                      {res.label}
                      {!res.policy_enabled ? " (Policy Disabled)" : ""}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="zt-zone"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Network Zone
                </label>
                <select
                  id="zt-zone"
                  value={networkZone}
                  onChange={(e) => setNetworkZone(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  {NETWORK_ZONES.map((z) => (
                    <option key={z.id} value={z.id}>
                      {z.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <label
                htmlFor="zt-purpose"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Access Purpose
              </label>
              <input
                id="zt-purpose"
                type="text"
                maxLength={140}
                value={accessPurpose}
                onChange={(e) => setAccessPurpose(e.target.value)}
                placeholder="Briefly describe why access is requested"
                className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="text-[11px] text-slate-400">
                {canEvaluate
                  ? "Device posture and MFA status are resolved from your backend session."
                  : "Current role does not hold 'zero_trust:evaluate' permission."}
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
                      #{evalResult.decision_id}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">
                    {new Date(evalResult.evaluated_at).toLocaleString()}
                  </span>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
                  <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/80 px-3 py-2">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400">
                      Trust Score
                    </div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-100">
                      {evalResult.computed_trust_score.toFixed(1)} / min{" "}
                      {evalResult.required_trust_score.toFixed(0)}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/80 px-3 py-2">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400">
                      Risk Score
                    </div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-100">
                      {evalResult.risk_score.toFixed(1)} / 100
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/80 px-3 py-2">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400">
                      Risk Level
                    </div>
                    <div className="mt-0.5">
                      <StatusBadge
                        label={evalResult.risk_level}
                        variant={riskVariant(evalResult.risk_level)}
                      />
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/80 px-3 py-2">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400">
                      Applied Policy
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] font-semibold text-blue-300 truncate">
                      {evalResult.policy_name}
                    </div>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800/80 bg-[#090d16]/70 px-3 py-2 text-[11px] text-slate-300">
                  <span className="font-semibold text-slate-200">Verification Status:</span>{" "}
                  Zone {evalResult.effective_zone} · Device Posture{" "}
                  {evalResult.effective_posture.toFixed(1)}/100 (session) · MFA{" "}
                  {evalResult.effective_mfa ? "Verified (session)" : "Unverified"}
                </div>

                <div className="text-xs text-slate-100 leading-relaxed">
                  <span className="font-semibold text-slate-300">Reason:</span>{" "}
                  {evalResult.reason}
                </div>
              </div>
            )}
          </form>
        </Panel>

        {/* 3. Access Risk Assessment */}
        <Panel className="lg:col-span-5">
          <PanelHeader
            title="Access Risk Assessment"
            subtitle="Five-point verification and deterministic trust evaluation."
            action={
              evalResult ? (
                <StatusBadge
                  label={`${evalResult.risk_level} RISK`}
                  variant={riskVariant(evalResult.risk_level)}
                />
              ) : (
                <StatusBadge label="Awaiting Request" variant="blue" />
              )
            }
          />
          <div className="p-5 space-y-3">
            {/* Overall Scores Summary */}
            <div className="grid grid-cols-3 gap-2.5">
              <div className="rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2">
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  Trust Score
                </div>
                <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                  {evalResult ? `${evalResult.computed_trust_score.toFixed(1)}/100` : "—"}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2">
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  Risk Score
                </div>
                <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                  {evalResult ? `${evalResult.risk_score.toFixed(1)}/100` : "—"}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2">
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  Risk Level
                </div>
                <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                  {evalResult ? evalResult.risk_level : "—"}
                </div>
              </div>
            </div>

            {/* Strictly 5 Verification Checks */}
            <div className="space-y-2">
              {fiveVerificationChecks.map((item) => (
                <div
                  key={item.name}
                  className="rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2.5 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">{item.name}</span>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] text-slate-400">
                        {item.summary}
                      </span>
                      <StatusBadge
                        label={item.status}
                        variant={checkBadgeVariant(item.status)}
                      />
                    </div>
                  </div>
                  <p className="text-[11px] text-slate-400 leading-snug">{item.detail}</p>
                </div>
              ))}
            </div>

            {/* Expandable Formula Explanation */}
            <div className="rounded-lg border border-slate-800/80 bg-[#0b101b]">
              <button
                type="button"
                onClick={() => setShowFormulaDetails((prev) => !prev)}
                className="w-full flex items-center justify-between px-3 py-2 text-xs font-medium text-slate-300 hover:text-white transition-colors"
              >
                <span className="inline-flex items-center gap-1.5">
                  <HelpCircle className="h-3.5 w-3.5 text-blue-400" />
                  How is this calculated?
                </span>
                {showFormulaDetails ? (
                  <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                )}
              </button>
              {showFormulaDetails && (
                <div className="border-t border-slate-800/80 px-3 py-2.5 text-[11px] text-slate-400 space-y-1.5 leading-relaxed">
                  <div className="font-mono text-slate-200">
                    Trust = clamp(0, 100, 0.40 × Identity + 0.35 × Device + Zone − Penalty)
                  </div>
                  <div className="font-mono text-slate-200">
                    Risk = 100 − Trust
                  </div>
                  <p>
                    <span className="text-slate-300 font-medium">Zone weights:</span>{" "}
                    CORPORATE_IT (+25), OT_CONTROL_NET (+25), VPN_REMOTE (+16), UNTRUSTED_EXTERNAL (0).
                  </p>
                  <p>
                    <span className="text-slate-300 font-medium">Penalty:</span>{" "}
                    min(45, recent_anomalies × 4.5 + failed_logins × 5.0).
                  </p>
                  <p>
                    <span className="text-slate-300 font-medium">Thresholds &amp; caps:</span>{" "}
                    Missing RBAC permission, IT/OT domain mismatch, disallowed zone, or Device Posture &lt; 50 caps Trust at 35.0 (Risk &ge; 65.0) and enforces DENY. Risk levels: LOW (&lt;25), MODERATE (25–49.9), HIGH (50–74.9), CRITICAL (&ge;75).
                  </p>
                </div>
              )}
            </div>
          </div>
        </Panel>
      </div>

      {/* 4. ZERO-TRUST POLICY MANAGEMENT (Compact Expandable Panel) */}
      <Panel>
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
          <div className="flex items-center gap-3">
            <div>
              <h3 className="text-sm font-semibold tracking-tight text-slate-100">
                Zero-Trust Policy Management
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">
                {stats
                  ? `${stats.active_policies} of ${stats.total_policies} policies active`
                  : "Server-side Zero-Trust enforcement rules"}
                {!isAdminPolicyManager && " · Read-only"}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setPoliciesExpanded((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090d16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-blue-500/60 hover:text-white transition-colors"
          >
            {isAdminPolicyManager ? "Manage Policies" : "View Policies"}
            {policiesExpanded ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
          </button>
        </div>

        {policiesExpanded && (
          <div className="border-t border-slate-800/70">
            {policyNotice && (
              <div className="mx-5 mt-4 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
                {policyNotice}
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-[#090d16] text-slate-400">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Policy Name</th>
                    <th className="py-2.5 px-4 font-medium">Permission</th>
                    <th className="py-2.5 px-4 font-medium">Allowed Zones</th>
                    <th className="py-2.5 px-4 font-medium">Min Trust</th>
                    <th className="py-2.5 px-4 font-medium">MFA Requirement</th>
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
                        className="py-6 px-4 text-center text-xs text-slate-400"
                      >
                        {loadingOverview ? "Loading policies..." : "No policies configured."}
                      </td>
                    </tr>
                  ) : (
                    policies.map((pol) => {
                      const isEditing = editingPolicyId === pol.policy_id;
                      const isSaving = savingPolicyId === pol.policy_id;
                      const isInfoOpen = expandedPolicyInfoId === pol.policy_id;

                      return (
                        <React.Fragment key={pol.policy_id}>
                          <tr className="hover:bg-slate-800/35">
                            <td className="py-3 px-4">
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedPolicyInfoId(isInfoOpen ? null : pol.policy_id)
                                }
                                className="inline-flex items-center gap-1.5 text-left font-mono font-semibold text-slate-100 hover:text-blue-300"
                              >
                                {isInfoOpen ? (
                                  <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
                                ) : (
                                  <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                                )}
                                {pol.policy_name}
                              </button>
                              {isInfoOpen && (
                                <div className="mt-1.5 pl-5 text-[11px] text-slate-400 space-y-0.5 max-w-md">
                                  <div>
                                    Resource: <span className="font-mono text-slate-300">{pol.resource_name}</span> ({pol.action_name})
                                  </div>
                                  <div>{pol.description}</div>
                                </div>
                              )}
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
                                      Minimum Trust (0–100)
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

                                  <div className="md:col-span-5">
                                    <label className="block text-[11px] font-medium text-slate-300 mb-1">
                                      Allowed Zones
                                    </label>
                                    <div className="flex flex-wrap gap-1.5">
                                      {POLICY_EDIT_ZONES.map((zoneId) => {
                                        const active = editAllowedZones.includes(zoneId);
                                        return (
                                          <button
                                            key={zoneId}
                                            type="button"
                                            onClick={() => toggleEditZone(zoneId)}
                                            className={`rounded-md border px-2 py-1 font-mono text-[10px] ${
                                              active
                                                ? "border-blue-500 bg-blue-500/20 text-blue-200"
                                                : "border-slate-700 bg-[#0f1624] text-slate-400"
                                            }`}
                                          >
                                            {zoneId}
                                          </button>
                                        );
                                      })}
                                    </div>
                                  </div>

                                  <div className="md:col-span-3">
                                    <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer pb-1.5">
                                      <input
                                        type="checkbox"
                                        checked={editRequireMfa}
                                        onChange={(e) => setEditRequireMfa(e.target.checked)}
                                        className="rounded border-slate-700 bg-[#0f1624]"
                                      />
                                      Require MFA Verification
                                    </label>
                                  </div>

                                  <div className="md:col-span-2 flex justify-end gap-2">
                                    <button
                                      type="button"
                                      disabled={isSaving}
                                      onClick={() => setEditingPolicyId(null)}
                                      className="rounded-lg border border-slate-700 bg-[#0f1624] px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white"
                                    >
                                      Cancel
                                    </button>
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
          </div>
        )}
      </Panel>

      {/* 5. ACCESS DECISION HISTORY */}
      <Panel>
        <PanelHeader
          title="Access Decision History"
          subtitle="Persisted access decisions and audit details."
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="search"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Search ID, user, resource..."
                  aria-label="Search access decisions"
                  className="w-48 sm:w-56 rounded-lg border border-slate-800 bg-[#090d16] pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                />
              </div>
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
                    No access decisions match the current filter or search.
                  </td>
                </tr>
              ) : (
                decisions.map((d) => (
                  <tr
                    key={d.decision_id}
                    className="hover:bg-slate-800/35 transition-colors"
                  >
                    <td className="py-3 px-4 font-mono text-slate-300 tabular-nums">
                      #{d.decision_id}
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-100">
                      {d.username || `user:${d.user_id ?? "unknown"}`}
                    </td>
                    <td className="py-3 px-4 font-mono text-blue-300">
                      {d.resource_name}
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
                    <td className="py-3 px-4 text-slate-300 max-w-xs truncate" title={d.reason}>
                      {d.reason}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-slate-400 tabular-nums">
                          {new Date(d.evaluated_at).toLocaleString()}
                        </span>
                        <button
                          type="button"
                          onClick={() => setInspectedDecision(d)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-[#090d16] px-2 py-1 text-[11px] font-medium text-slate-200 hover:border-blue-500/60 hover:text-white"
                        >
                          <Eye className="h-3 w-3" />
                          Details
                        </button>
                      </div>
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
              disabled={!hasNextPage || loadingHistory}
              onClick={() => setPageIndex((p) => p + 1)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#090d16] px-2.5 py-1 text-slate-300 disabled:opacity-40 hover:text-white"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </Panel>

      {/* Inspect / View Details Modal */}
      {inspectedDecision && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 px-4 py-6"
          role="dialog"
          aria-modal="true"
          aria-label={`Access Decision #${inspectedDecision.decision_id} Details`}
        >
          <div className="w-full max-w-2xl rounded-2xl border border-slate-800 bg-[#0f1624] shadow-panel overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <div className="flex items-center gap-2.5">
                <span className="font-mono text-sm font-semibold text-slate-100">
                  Access Decision #{inspectedDecision.decision_id}
                </span>
                <StatusBadge
                  label={formatDecisionLabel(inspectedDecision.decision)}
                  variant={decisionVariant(inspectedDecision.decision)}
                />
              </div>
              <button
                type="button"
                onClick={() => setInspectedDecision(null)}
                aria-label="Close details"
                className="rounded-lg border border-slate-800 bg-[#090d16] p-1.5 text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="p-5 space-y-4 text-xs max-h-[80vh] overflow-y-auto">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Request Information
                  </div>
                  <div className="text-slate-100">
                    Action: <span className="font-mono text-blue-300">{inspectedDecision.action_name}</span>
                  </div>
                  <div className="text-slate-400">
                    Source IP: <span className="font-mono text-slate-300">{inspectedDecision.ip_source}</span>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Timestamp
                  </div>
                  <div className="font-mono text-slate-100">
                    {new Date(inspectedDecision.evaluated_at).toLocaleString()}
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    User Identity
                  </div>
                  <div className="font-semibold text-slate-100">
                    {inspectedDecision.user_full_name || inspectedDecision.username || "Unknown"}
                  </div>
                  <div className="font-mono text-slate-400">
                    {inspectedDecision.username || `user:${inspectedDecision.user_id ?? "unknown"}`}
                    {inspectedDecision.user_department ? ` · ${inspectedDecision.user_department}` : ""}
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    User Role
                  </div>
                  <div className="font-mono font-semibold text-blue-300">
                    {inspectedDecision.user_role || "—"}
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Requested Resource
                  </div>
                  <div className="font-mono text-blue-300">{inspectedDecision.resource_name}</div>
                  <div className="text-slate-400">{inspectedDecision.action_name}</div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Network Zone
                  </div>
                  <div className="font-mono text-slate-100">{inspectedDecision.network_zone}</div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1 sm:col-span-2">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Applied Policy
                  </div>
                  <div className="font-mono font-semibold text-blue-300">
                    {inspectedDecision.policy_name || "DEFAULT_DENY"}
                  </div>
                  {inspectedDecision.policy_name && (
                    <div className="text-slate-400">
                      Permission: <span className="font-mono text-slate-300">{inspectedDecision.required_permission}</span>
                      {" · "}Min Trust:{" "}
                      <span className="font-mono text-slate-300">
                        {inspectedDecision.required_trust_score?.toFixed(0) ?? "—"}
                      </span>
                      {" · "}MFA:{" "}
                      <span className="text-slate-300">
                        {inspectedDecision.require_mfa ? "Required" : "Optional"}
                      </span>
                      {inspectedDecision.allowed_zones
                        ? ` · Allowed Zones: ${inspectedDecision.allowed_zones}`
                        : ""}
                    </div>
                  )}
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1 sm:col-span-2">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Verification Results
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1 text-slate-300">
                    <div>
                      Device Posture:{" "}
                      <span className="font-mono text-slate-100">
                        {Number(inspectedDecision.device_posture_score).toFixed(1)}/100
                      </span>
                    </div>
                    <div>
                      Risk Penalty:{" "}
                      <span className="font-mono text-slate-100">
                        -{Number(inspectedDecision.behavior_risk_penalty).toFixed(1)}
                      </span>
                    </div>
                    <div>
                      Session MFA:{" "}
                      <span className="font-mono text-slate-100">
                        {inspectedDecision.session_mfa_verified === null ||
                        inspectedDecision.session_mfa_verified === undefined
                          ? "Recorded on Session"
                          : inspectedDecision.session_mfa_verified
                          ? "Verified"
                          : "Unverified"}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Trust Score
                  </div>
                  <div className="font-mono text-sm font-semibold text-slate-100">
                    {Number(inspectedDecision.computed_trust_score).toFixed(1)} / 100
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Risk Score
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-slate-100">
                      {Number(inspectedDecision.risk_score).toFixed(1)} / 100
                    </span>
                    <StatusBadge
                      label={inspectedDecision.risk_level}
                      variant={riskVariant(inspectedDecision.risk_level)}
                    />
                  </div>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3 space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  Decision Reason
                </div>
                <p className="text-slate-100 leading-relaxed">{inspectedDecision.reason}</p>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
