"use client";

import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  XCircle,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import {
  AccessDecisionRecord,
  AccessEvaluationResponse,
  ZeroTrustPolicy,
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

const RESOURCE_ACTIONS = [
  { label: "IT-OT IDS Engine → analyze_traffic", resource: "it_ot_ids_engine", action: "analyze_traffic" },
  { label: "OT Telemetry Stream → run_monitoring", resource: "ot_telemetry_stream", action: "run_monitoring" },
  { label: "Adaptive Engine → apply_model_update", resource: "adaptive_monitoring_engine", action: "apply_model_update" },
  { label: "IAM Directory → manage_users", resource: "iam_directory", action: "manage_users" },
  { label: "Zero-Trust PDP → modify_policy", resource: "zero_trust_pdp", action: "modify_policy" },
  { label: "Security Audit Log → read_audit", resource: "security_audit_log", action: "read_audit" },
];

const ZONES = [
  { id: "CORPORATE_IT", label: "Corporate IT", weight: "+25 pts", tier: "Trusted" },
  { id: "OT_CONTROL_NET", label: "OT Control Net", weight: "+25 pts", tier: "Isolated" },
  { id: "VPN_REMOTE", label: "Remote VPN", weight: "+16 pts", tier: "Conditional" },
  { id: "UNTRUSTED_EXTERNAL", label: "Untrusted External", weight: "+0 pts", tier: "Blocked" },
];

export default function ZeroTrustSection({ token }: ZeroTrustSectionProps) {
  const [selectedPairIdx, setSelectedPairIdx] = useState(0);
  const [networkZone, setNetworkZone] = useState("CORPORATE_IT");
  const [devicePosture, setDevicePosture] = useState(90);
  const [mfaVerified, setMfaVerified] = useState(true);
  const [recentAnomalies, setRecentAnomalies] = useState(0);

  const [evalResult, setEvalResult] = useState<AccessEvaluationResponse | null>(null);
  const [policies, setPolicies] = useState<ZeroTrustPolicy[]>([]);
  const [decisions, setDecisions] = useState<AccessDecisionRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    try {
      const [pols, decs] = await Promise.all([
        apiRequest<ZeroTrustPolicy[]>("/api/zero-trust/policies", {}, token),
        apiRequest<AccessDecisionRecord[]>("/api/zero-trust/decisions?limit=40", {}, token),
      ]);
      setPolicies(pols);
      setDecisions(decs);
    } catch {
      // handled on action
    }
  };

  useEffect(() => {
    loadData();
  }, [token]);

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    const pair = RESOURCE_ACTIONS[selectedPairIdx];
    try {
      const res = await apiRequest<AccessEvaluationResponse>(
        "/api/zero-trust/evaluate",
        {
          method: "POST",
          body: JSON.stringify({
            resource_name: pair.resource,
            action_name: pair.action,
            network_zone: networkZone,
            device_posture_score: devicePosture,
            mfa_verified: mfaVerified,
            recent_anomalies_count: recentAnomalies,
          }),
        },
        token
      );
      setEvalResult(res);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Evaluation failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleTogglePolicy = async (pol: ZeroTrustPolicy) => {
    setError(null);
    try {
      await apiRequest<ZeroTrustPolicy>(
        `/api/zero-trust/policies/${pol.policy_id}`,
        {
          method: "PATCH",
          body: JSON.stringify({ is_enabled: !pol.is_enabled }),
        },
        token
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update policy.");
    }
  };

  const allowCount = decisions.filter((d) => d.decision === "ALLOW").length;
  const stepUpCount = decisions.filter((d) => d.decision === "STEP_UP_REQUIRED").length;
  const denyCount = decisions.filter((d) => d.decision === "DENY").length;
  const enabledPolicies = policies.filter((p) => p.is_enabled).length;

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="Objective 3 · Continuous Access Verification"
        title="Zero-Trust Security"
        description="Enforces 'Never Trust, Always Verify' through dynamic trust computation across user baseline, device posture, network micro-segmentation, MFA state, and behavioral anomaly risk."
        rightSlot={<StatusBadge label="Default-Deny Architecture" variant="blue" />}
      />

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <StatCard
          label="Active Policies"
          value={`${enabledPolicies} / ${policies.length}`}
          hint="Enforced at PDP"
          tone="blue"
          icon={<Lock className="h-4 w-4" />}
        />
        <StatCard
          label="Approved Requests"
          value={allowCount}
          hint="ALLOW decisions"
          tone="emerald"
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        <StatCard
          label="Step-Up Challenges"
          value={stepUpCount}
          hint="MFA / posture re-verify"
          tone="amber"
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <StatCard
          label="Denied Requests"
          value={denyCount}
          hint="Blocked by policy/zone"
          tone="rose"
          icon={<ShieldOff className="h-4 w-4" />}
        />
      </div>

      {/* Continuous Access Evaluator & Verdict */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <Panel className="xl:col-span-6">
          <PanelHeader
            title="Policy Decision Point (PDP) Access Verification"
            subtitle="Test real-time access authorization against current session identity and contextual telemetry."
          />
          <form onSubmit={handleEvaluate} className="p-5 space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Target Resource &amp; Action
              </label>
              <select
                value={selectedPairIdx}
                onChange={(e) => setSelectedPairIdx(Number(e.target.value))}
                className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2.5 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              >
                {RESOURCE_ACTIONS.map((ra, idx) => (
                  <option key={ra.label} value={idx}>
                    {ra.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Origin Micro-Segmentation Zone
              </label>
              <div className="grid grid-cols-2 gap-2.5">
                {ZONES.map((z) => {
                  const selected = networkZone === z.id;
                  return (
                    <button
                      key={z.id}
                      type="button"
                      onClick={() => setNetworkZone(z.id)}
                      className={`text-left rounded-lg border p-2.5 transition-all ${
                        selected
                          ? "border-blue-500/60 bg-blue-500/10"
                          : "border-slate-800 bg-[#090d16] hover:border-slate-700"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-slate-200">{z.label}</span>
                        <span className="font-mono text-[10px] text-teal-400">{z.weight}</span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-slate-500">{z.tier}</div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-slate-300">Device Posture</span>
                  <span className="font-mono text-blue-300">{devicePosture}%</span>
                </div>
                <input
                  type="range"
                  min={10}
                  max={100}
                  value={devicePosture}
                  onChange={(e) => setDevicePosture(Number(e.target.value))}
                  className="w-full accent-blue-500"
                />
              </div>
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-slate-300">Anomaly Risk Events</span>
                  <span className="font-mono text-amber-300">{recentAnomalies} events</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={12}
                  value={recentAnomalies}
                  onChange={(e) => setRecentAnomalies(Number(e.target.value))}
                  className="w-full accent-amber-500"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={mfaVerified}
                  onChange={(e) => setMfaVerified(e.target.checked)}
                  className="accent-teal-500"
                />
                MFA Hardware / TOTP Claim Verified
              </label>

              <button
                type="submit"
                disabled={loading}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white transition-colors"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {loading ? "Evaluating..." : "Evaluate Access Request"}
              </button>
            </div>
          </form>
        </Panel>

        <Panel className="xl:col-span-6 flex flex-col">
          <PanelHeader
            title="Trust Evaluation Outcome"
            subtitle="Real-time decision breakdown persisted to access_decisions."
          />
          <div className="p-5 flex-1 flex flex-col justify-center">
            {evalResult ? (
              <div className="space-y-4">
                <div
                  className={`rounded-xl border p-4 flex flex-wrap items-center justify-between gap-4 ${
                    evalResult.decision === "ALLOW"
                      ? "border-emerald-500/40 bg-emerald-500/10"
                      : evalResult.decision === "STEP_UP_REQUIRED"
                      ? "border-amber-500/40 bg-amber-500/10"
                      : "border-rose-500/40 bg-rose-500/10"
                  }`}
                >
                  <div className="flex items-center gap-4">
                    {/* Continuous Trust SVG Gauge */}
                    <svg viewBox="0 0 80 80" className="w-16 h-16 shrink-0">
                      <circle
                        cx="40"
                        cy="40"
                        r="32"
                        fill="none"
                        stroke="#1e293b"
                        strokeWidth="6"
                      />
                      <circle
                        cx="40"
                        cy="40"
                        r="32"
                        fill="none"
                        stroke={
                          evalResult.decision === "ALLOW"
                            ? "#10b981"
                            : evalResult.decision === "STEP_UP_REQUIRED"
                            ? "#f59e0b"
                            : "#f43f5e"
                        }
                        strokeWidth="6"
                        strokeLinecap="round"
                        strokeDasharray={`${(evalResult.computed_trust_score / 100) * 201} 201`}
                        transform="rotate(-90 40 40)"
                      />
                      <text
                        x="40"
                        y="44"
                        textAnchor="middle"
                        fill="#f8fafc"
                        fontSize="14"
                        fontWeight="600"
                        fontFamily="monospace"
                      >
                        {Math.round(evalResult.computed_trust_score)}
                      </text>
                    </svg>
                    <div>
                      <div className="text-[11px] font-mono uppercase tracking-wider text-slate-300">
                        {evalResult.policy_name}
                      </div>
                      <div className="text-sm font-medium text-slate-100 mt-0.5">
                        {evalResult.reason}
                      </div>
                    </div>
                  </div>
                  <StatusBadge
                    label={evalResult.decision}
                    variant={
                      evalResult.decision === "ALLOW"
                        ? "emerald"
                        : evalResult.decision === "STEP_UP_REQUIRED"
                        ? "amber"
                        : "rose"
                    }
                  />
                </div>

                <div className="grid grid-cols-3 gap-3 text-xs font-mono">
                  <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                    <div className="text-[10px] text-slate-400 uppercase">Computed Trust</div>
                    <div className="mt-1 text-lg font-semibold text-blue-300 tabular-nums">
                      {evalResult.computed_trust_score}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                    <div className="text-[10px] text-slate-400 uppercase">Policy Threshold</div>
                    <div className="mt-1 text-lg font-semibold text-slate-200 tabular-nums">
                      {evalResult.required_trust_score}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                    <div className="text-[10px] text-slate-400 uppercase">Risk Penalty</div>
                    <div className="mt-1 text-lg font-semibold text-amber-400 tabular-nums">
                      -{evalResult.behavior_risk_penalty}
                    </div>
                  </div>
                </div>

                <div className="space-y-2">
                  {evalResult.checks.map((chk) => (
                    <div
                      key={chk.check}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-[#090d16] px-3.5 py-2 text-xs"
                    >
                      <div className="flex items-center gap-2">
                        {chk.passed ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <XCircle className="h-3.5 w-3.5 text-rose-400" />
                        )}
                        <span className="font-medium text-slate-200">{chk.check}</span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">{chk.detail}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="text-center py-10 text-xs text-slate-500 space-y-2">
                <ShieldAlert className="h-8 w-8 text-slate-600 mx-auto" />
                <div>
                  Submit an access evaluation request to view live trust score breakdown and enforcement checks.
                </div>
              </div>
            )}
          </div>
        </Panel>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Zero-Trust Policies Table */}
      <Panel>
        <PanelHeader
          title="Enforced Zero-Trust Policies"
          subtitle="Toggle policy enforcement state or inspect required permissions, trust thresholds, and allowed network zones."
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#0b101b] text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-4 py-2.5 font-medium">Policy Name</th>
                <th className="px-4 py-2.5 font-medium">Resource → Action</th>
                <th className="px-4 py-2.5 font-medium">Required Permission</th>
                <th className="px-4 py-2.5 font-medium">Min Trust</th>
                <th className="px-4 py-2.5 font-medium">Allowed Zones</th>
                <th className="px-4 py-2.5 font-medium">MFA</th>
                <th className="px-4 py-2.5 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {policies.map((p) => (
                <tr key={p.policy_id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2.5 font-mono text-blue-300">{p.policy_name}</td>
                  <td className="px-4 py-2.5 text-slate-200">
                    {p.resource_name} → {p.action_name}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">{p.required_permission}</td>
                  <td className="px-4 py-2.5 font-mono tabular-nums">{p.min_trust_score}</td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {p.allowed_zones}
                  </td>
                  <td className="px-4 py-2.5">{p.require_mfa ? "Required" : "Optional"}</td>
                  <td className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleTogglePolicy(p)}
                      className={`px-2.5 py-1 rounded-md border text-[11px] font-mono transition-colors ${
                        p.is_enabled
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                          : "border-slate-700 bg-slate-800 text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      {p.is_enabled ? "ENABLED" : "DISABLED"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Access Decision Audit Log */}
      <Panel>
        <PanelHeader
          title="Zero-Trust Access Decision History"
          subtitle="Every ALLOW, STEP_UP_REQUIRED, and DENY decision recorded in MySQL."
        />
        <div className="overflow-x-auto max-h-64">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#0b101b] text-slate-400 sticky top-0 border-b border-slate-800">
              <tr>
                <th className="px-4 py-2.5 font-medium">Time</th>
                <th className="px-4 py-2.5 font-medium">Operator</th>
                <th className="px-4 py-2.5 font-medium">Resource / Action</th>
                <th className="px-4 py-2.5 font-medium">Zone</th>
                <th className="px-4 py-2.5 font-medium">Trust</th>
                <th className="px-4 py-2.5 font-medium">Decision</th>
                <th className="px-4 py-2.5 font-medium">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {decisions.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
                    No access decisions recorded yet.
                  </td>
                </tr>
              ) : (
                decisions.map((d) => (
                  <tr key={d.decision_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 font-mono text-slate-400 tabular-nums">
                      {new Date(d.evaluated_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 text-slate-200">{d.username || "system"}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {d.resource_name}.{d.action_name}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                      {d.network_zone}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">{d.computed_trust_score}</td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        label={d.decision}
                        variant={
                          d.decision === "ALLOW"
                            ? "emerald"
                            : d.decision === "STEP_UP_REQUIRED"
                            ? "amber"
                            : "rose"
                        }
                      />
                    </td>
                    <td className="px-4 py-2.5 text-slate-400 max-w-md truncate">{d.reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
