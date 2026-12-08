"use client";

import React, { useEffect, useState } from "react";
import { CheckCircle2, Lock, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { apiRequest } from "@/lib/api";
import {
  AccessDecisionRecord,
  AccessEvaluationResponse,
  UserProfile,
  ZeroTrustPolicy,
} from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatusBadge,
} from "@/components/ui/Primitives";

interface ZeroTrustSectionProps {
  token: string;
  user: UserProfile;
}

const REQUESTED_ACTIONS = [
  { label: "IT-OT Traffic Inspection", resource: "it_ot_ids_engine", action: "analyze_traffic" },
  { label: "OT Telemetry Monitoring", resource: "ot_telemetry_stream", action: "run_monitoring" },
  { label: "Adaptive Model Update", resource: "adaptive_monitoring_engine", action: "apply_model_update" },
  { label: "User & Account Management", resource: "iam_directory", action: "manage_users" },
  { label: "Security Policy Administration", resource: "zero_trust_pdp", action: "modify_policy" },
  { label: "Audit Trail Review", resource: "security_audit_log", action: "read_audit" },
];

const ZONES = [
  { id: "CORPORATE_IT", label: "IT Office Network" },
  { id: "OT_CONTROL_NET", label: "OT Control Network" },
  { id: "VPN_REMOTE", label: "Remote VPN" },
  { id: "UNTRUSTED_EXTERNAL", label: "Untrusted / External" },
];

const zoneLabel = (zone: string) =>
  ZONES.find((z) => z.id === zone)?.label || zone;

export default function ZeroTrustSection({ token, user }: ZeroTrustSectionProps) {
  const canEvaluate = user.permissions.includes("zero_trust:evaluate");
  const canManagePolicy = user.permissions.includes("zero_trust:manage_policy");

  const [actionIdx, setActionIdx] = useState(0);
  const [networkZone, setNetworkZone] = useState("CORPORATE_IT");
  const [devicePosture, setDevicePosture] = useState(90);
  const [mfaVerified, setMfaVerified] = useState(true);

  const [evalResult, setEvalResult] = useState<AccessEvaluationResponse | null>(null);
  const [policies, setPolicies] = useState<ZeroTrustPolicy[]>([]);
  const [decisions, setDecisions] = useState<AccessDecisionRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadZeroTrustData = async () => {
    try {
      const [pols, decs] = await Promise.all([
        apiRequest<ZeroTrustPolicy[]>("/api/zero-trust/policies", {}, token),
        apiRequest<AccessDecisionRecord[]>("/api/zero-trust/decisions?limit=20", {}, token),
      ]);
      setPolicies(pols);
      setDecisions(decs);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Zero-Trust records.");
    }
  };

  useEffect(() => {
    loadZeroTrustData();
  }, [token]);

  const handleVerifyAccess = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    const pair = REQUESTED_ACTIONS[actionIdx];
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
            recent_anomalies_count: 0,
          }),
        },
        token
      );
      setEvalResult(res);
      await loadZeroTrustData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Access check failed.");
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
      await loadZeroTrustData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update policy status.");
    }
  };

  const decisionDisplay = (dec: string) => {
    if (dec === "ALLOW") {
      return {
        tone: "safe" as const,
        headline: "ALLOW — Access Granted",
        border: "border-[#6BBF8E]/50 bg-[#1B3328]",
        icon: <CheckCircle2 className="h-7 w-7 text-[#6BBF8E]" />,
      };
    }
    if (dec === "STEP_UP_REQUIRED") {
      return {
        tone: "warn" as const,
        headline: "STEP_UP_REQUIRED — Extra Verification Needed",
        border: "border-[#E6A15A]/50 bg-[#2E291F]",
        icon: <ShieldAlert className="h-7 w-7 text-[#E6A15A]" />,
      };
    }
    return {
      tone: "critical" as const,
      headline: "DENY — Access Blocked",
      border: "border-[#D87568]/50 bg-[#332220]",
      icon: <XCircle className="h-7 w-7 text-[#D87568]" />,
    };
  };

  const activeOutcome = evalResult ? decisionDisplay(evalResult.decision) : null;

  return (
    <div className="space-y-6">
      <SectionIntro
        title="Zero-Trust Security"
        description="Verify every IT and OT access request by checking identity, device health, network zone, and multi-factor authentication."
        rightSlot={
          <StatusBadge
            label={`${policies.filter((p) => p.is_enabled).length} of ${policies.length} Policies Active`}
            tone="safe"
          />
        }
      />

      {error && (
        <div className="rounded-xl border border-[#D87568]/50 bg-[#D87568]/15 px-4 py-3 text-xs text-[#F09D92]">
          {error}
        </div>
      )}

      {/* Prominent Access Decision + Verification Form */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {canEvaluate && (
          <Panel className="lg:col-span-5">
            <PanelHeader
              title="Verify IT / OT Access"
              subtitle="Test whether an access request meets Zero-Trust rules."
            />
            <form onSubmit={handleVerifyAccess} className="p-5 space-y-4">
              <div>
                <label className="block text-xs font-medium text-[#A9B5A8] mb-1.5">
                  Requested Operation
                </label>
                <select
                  value={actionIdx}
                  onChange={(e) => setActionIdx(Number(e.target.value))}
                  className="w-full rounded-lg border border-[#2F4A3C] bg-[#1A2C24] px-3 py-2 text-sm text-[#E8E8D8]"
                >
                  {REQUESTED_ACTIONS.map((item, i) => (
                    <option key={item.label} value={i}>
                      {item.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-[#A9B5A8] mb-1.5">
                  Network Location
                </label>
                <select
                  value={networkZone}
                  onChange={(e) => setNetworkZone(e.target.value)}
                  className="w-full rounded-lg border border-[#2F4A3C] bg-[#1A2C24] px-3 py-2 text-sm text-[#E8E8D8]"
                >
                  {ZONES.map((z) => (
                    <option key={z.id} value={z.id}>
                      {z.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <span className="font-medium text-[#A9B5A8]">Device Health Posture</span>
                  <span className="font-semibold tabular-nums text-[#E8E8D8]">
                    {devicePosture}%
                  </span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={100}
                  value={devicePosture}
                  onChange={(e) => setDevicePosture(Number(e.target.value))}
                  className="w-full accent-[#D9A441]"
                />
              </div>

              <label className="flex items-center justify-between rounded-lg border border-[#2F4A3C] bg-[#1A2C24] px-3.5 py-2.5 text-xs text-[#E8E8D8]">
                <span className="flex items-center gap-2">
                  <Lock className="h-3.5 w-3.5 text-[#D9A441]" />
                  Multi-Factor Authentication (MFA) Verified
                </span>
                <input
                  type="checkbox"
                  checked={mfaVerified}
                  onChange={(e) => setMfaVerified(e.target.checked)}
                />
              </label>

              <button
                type="submit"
                disabled={loading}
                className="w-full rounded-lg bg-[#D9A441] hover:bg-[#C69234] disabled:opacity-60 px-4 py-2.5 text-xs font-semibold text-[#14231D] transition-colors"
              >
                {loading ? "Verifying..." : "Evaluate Access Request"}
              </button>
            </form>
          </Panel>
        )}

        {/* Most Prominent Element: Access Decision Result */}
        <Panel className={canEvaluate ? "lg:col-span-7 flex flex-col" : "lg:col-span-12"}>
          <PanelHeader
            title="Access Decision"
            subtitle="Decision outcome, trust evaluation, MFA status, and verification checks."
          />
          <div className="p-5 flex-1 flex flex-col justify-center">
            {evalResult && activeOutcome ? (
              <div className="space-y-4">
                <div className={`rounded-xl border p-5 flex items-start gap-4 ${activeOutcome.border}`}>
                  <div className="shrink-0 mt-0.5">{activeOutcome.icon}</div>
                  <div className="min-w-0">
                    <div className="text-lg font-semibold text-[#E8E8D8]">
                      {activeOutcome.headline}
                    </div>
                    <p className="mt-1 text-sm text-[#E8E8D8]/90">{evalResult.reason}</p>
                    <div className="mt-3 flex flex-wrap gap-2">
                      <StatusBadge
                        label={`Trust Score: ${evalResult.computed_trust_score} / 100`}
                        tone={activeOutcome.tone}
                      />
                      <StatusBadge
                        label={`Device Posture: ${devicePosture}%`}
                        tone={devicePosture >= 75 ? "safe" : "warn"}
                      />
                      <StatusBadge
                        label={mfaVerified ? "MFA Verified" : "MFA Missing"}
                        tone={mfaVerified ? "safe" : "warn"}
                      />
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {evalResult.checks.map((c) => (
                    <div
                      key={c.check}
                      className="rounded-lg border border-[#2F4A3C] bg-[#1A2C24] px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs"
                    >
                      <span className="text-[#E8E8D8] font-medium">{c.check}</span>
                      <StatusBadge
                        label={c.passed ? "Pass" : "Fail"}
                        tone={c.passed ? "safe" : "critical"}
                      />
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-dashed border-[#2F4A3C] bg-[#1A2C24] p-8 text-center">
                <ShieldCheck className="mx-auto h-8 w-8 text-[#A9C6AE]" />
                <div className="mt-2 text-sm font-medium text-[#E8E8D8]">
                  Ready to Verify Access
                </div>
                <p className="mt-1 text-xs text-[#A9B5A8]">
                  {canEvaluate
                    ? "Select an operation, network location, and MFA state to see whether access is allowed or blocked."
                    : "Review active security policies and recent access decisions below."}
                </p>
              </div>
            )}
          </div>
        </Panel>
      </div>

      {/* Security Policy Status */}
      <Panel>
        <PanelHeader
          title="Security Policy Status"
          subtitle="Active Zero-Trust enforcement rules protecting IT and OT resources."
        />
        <div className="divide-y divide-[#2F4A3C]">
          {policies.map((pol) => (
            <div
              key={pol.policy_id}
              className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs"
            >
              <div className="max-w-xl">
                <div className="font-medium text-[#E8E8D8]">{pol.policy_name.replace(/_/g, " ")}</div>
                <div className="mt-0.5 text-[#A9B5A8]">{pol.description}</div>
              </div>
              <div className="flex items-center gap-2.5">
                <StatusBadge
                  label={pol.require_mfa ? "MFA Required" : "MFA Optional"}
                  tone={pol.require_mfa ? "gold" : "muted"}
                />
                <StatusBadge
                  label={pol.is_enabled ? "Enforced" : "Paused"}
                  tone={pol.is_enabled ? "safe" : "warn"}
                />
                {canManagePolicy && (
                  <button
                    type="button"
                    onClick={() => handleTogglePolicy(pol)}
                    className="rounded-lg border border-[#2F4A3C] bg-[#1A2C24] hover:bg-[#2A4034] px-2.5 py-1 text-xs font-medium text-[#E8E8D8] transition-colors"
                  >
                    {pol.is_enabled ? "Pause" : "Enable"}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      {/* Important Access History */}
      <Panel>
        <PanelHeader
          title="Recent Access History"
          subtitle="Latest Zero-Trust access decisions recorded in the audit store."
        />
        <div className="overflow-x-auto max-h-72">
          {decisions.length === 0 ? (
            <div className="p-6 text-center text-sm text-[#A9B5A8]">
              No access evaluations recorded yet.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2F4A3C] bg-[#1A2C24] text-[#A9B5A8]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">User</th>
                  <th className="py-2.5 px-4 font-medium">Operation</th>
                  <th className="py-2.5 px-4 font-medium">Location</th>
                  <th className="py-2.5 px-4 font-medium">Trust Score</th>
                  <th className="py-2.5 px-4 font-medium">Decision</th>
                  <th className="py-2.5 px-4 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2F4A3C]">
                {decisions.slice(0, 12).map((d) => {
                  const tone =
                    d.decision === "ALLOW"
                      ? "safe"
                      : d.decision === "STEP_UP_REQUIRED"
                      ? "warn"
                      : "critical";
                  return (
                    <tr key={d.decision_id} className="hover:bg-[#2A4034]/60">
                      <td className="py-2.5 px-4 font-medium text-[#E8E8D8]">
                        {d.username || "system"}
                      </td>
                      <td className="py-2.5 px-4 text-[#A9B5A8]">{d.action_name.replace(/_/g, " ")}</td>
                      <td className="py-2.5 px-4 text-[#A9B5A8]">{zoneLabel(d.network_zone)}</td>
                      <td className="py-2.5 px-4 tabular-nums text-[#E8E8D8]">
                        {d.computed_trust_score.toFixed(0)} / 100
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusBadge label={d.decision} tone={tone} />
                      </td>
                      <td className="py-2.5 px-4 text-[#A9B5A8] max-w-xs truncate">{d.reason}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </Panel>
    </div>
  );
}
