"use client";

import React, { useEffect, useState } from "react";
import { Activity, Play, RotateCcw, ShieldCheck } from "lucide-react";
import { apiRequest } from "@/lib/api";
import { AdaptiveUpdateRecord, MonitoringRunResponse, UserProfile } from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatusBadge,
  StatusBanner,
} from "@/components/ui/Primitives";

interface MonitoringSectionProps {
  token: string;
  user: UserProfile;
}

interface MonitoringHistoryPayload {
  monitoring_runs: Array<{
    run_id: number;
    created_at: string;
    run_mode: string;
    domain: string;
    dataset_name: string;
    records_processed: number;
    known_attacks_count: number;
    unknown_anomalies_count: number;
    mean_anomaly_score: number;
    drift_psi: number;
    drift_status: string;
    summary_notes: string;
  }>;
  adaptive_updates: AdaptiveUpdateRecord[];
  active_thresholds: Record<string, { baseline: number; effective: number }>;
  demarcation_notice: string;
}

export default function MonitoringSection({ token, user }: MonitoringSectionProps) {
  const canSimulate = user.permissions.includes("monitoring:simulate");
  const canAdapt = user.permissions.includes("monitoring:update_model");

  const [domain, setDomain] = useState<"IT" | "OT">("IT");
  const [injectDrift, setInjectDrift] = useState(false);
  const [simulatePoison, setSimulatePoison] = useState(false);

  const [latestRun, setLatestRun] = useState<MonitoringRunResponse | null>(null);
  const [history, setHistory] = useState<MonitoringHistoryPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const fetchHistory = async () => {
    try {
      const res = await apiRequest<MonitoringHistoryPayload>("/api/monitoring/history?limit=12", {}, token);
      setHistory(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load monitoring history.");
    }
  };

  useEffect(() => {
    fetchHistory();
  }, [token]);

  const datasetForDomain = domain === "IT" ? "unsw_nb15" : "ton_iot_modbus";

  const handleRunCheck = async () => {
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      const res = await apiRequest<MonitoringRunResponse>(
        "/api/monitoring/simulate-stream",
        {
          method: "POST",
          body: JSON.stringify({
            domain,
            dataset: datasetForDomain,
            batch_size: 200,
            batch_index: (history?.monitoring_runs?.length || 0) % 10,
            inject_synthetic_drift_test: injectDrift,
          }),
        },
        token
      );
      setLatestRun(res);
      setNotice(
        injectDrift
          ? `Drift simulation completed for ${domain}. Result is labelled as a synthetic drift test.`
          : `Behaviour check completed for ${domain} (${res.records_processed} records).`
      );
      await fetchHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Behaviour check failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleAdaptiveCheck = async () => {
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      const res = await apiRequest<AdaptiveUpdateRecord>(
        "/api/monitoring/adaptive-update",
        {
          method: "POST",
          body: JSON.stringify({
            dataset: datasetForDomain,
            candidate_batch_size: 200,
            target_quantile: 95.0,
            simulate_poisoning_attack: simulatePoison,
          }),
        },
        token
      );
      setNotice(res.rationale);
      await fetchHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Adaptive update check failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleRestoreBaseline = async () => {
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      const res = await apiRequest<AdaptiveUpdateRecord>(
        "/api/monitoring/rollback",
        {
          method: "POST",
          body: JSON.stringify({
            dataset: datasetForDomain,
            reason: "Restored verified baseline sensitivity from dashboard.",
          }),
        },
        token
      );
      setNotice(res.rationale);
      await fetchHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Baseline restore failed.");
    } finally {
      setLoading(false);
    }
  };

  const latestRecordedRun = latestRun || history?.monitoring_runs?.[0] || null;
  const latestUpdate = history?.adaptive_updates?.[0] || null;

  const driftStatusInfo = (status?: string) => {
    if (status === "HIGH_DRIFT_ALERT") return { label: "High Behaviour Shift", tone: "critical" as const };
    if (status === "MODERATE_SHIFT") return { label: "Moderate Shift", tone: "warn" as const };
    return { label: "Normal & Stable", tone: "safe" as const };
  };

  const safeguardInfo = (status?: string) => {
    if (status === "REJECTED_POISONING" || status === "REJECTED_REGRESSION") {
      return { label: "Blocked Unsafe Update", tone: "critical" as const };
    }
    if (status === "ROLLED_BACK") return { label: "Baseline Restored", tone: "navy" as const };
    if (status === "APPROVED") return { label: "Safely Adapted", tone: "safe" as const };
    return { label: "Standing By", tone: "muted" as const };
  };

  const bannerState = (() => {
    if (latestRecordedRun?.drift_status === "HIGH_DRIFT_ALERT") {
      return {
        tone: "critical" as const,
        title: "Behaviour Change Detected — Attention Required",
        message: `Recent ${latestRecordedRun.domain} monitoring detected high behaviour drift and ${latestRecordedRun.unknown_anomalies_count} unusual event(s).`,
      };
    }
    if (latestRecordedRun?.drift_status === "MODERATE_SHIFT" || (latestRecordedRun?.unknown_anomalies_count || 0) > 0) {
      return {
        tone: "warn" as const,
        title: "Monitoring Active — Unusual Activity Observed",
        message: `${latestRecordedRun?.unknown_anomalies_count || 0} unusual activity event(s) detected in the latest ${latestRecordedRun?.domain || "IT"} check.`,
      };
    }
    return {
      tone: "safe" as const,
      title: "Adaptive Monitoring Active & Healthy",
      message: "Behavioural baselines are stable and anti-poisoning safeguards are actively protecting updates.",
    };
  })();

  const drift = driftStatusInfo(latestRecordedRun?.drift_status);
  const safeguard = safeguardInfo(latestUpdate?.safeguard_status);

  return (
    <div className="space-y-6">
      <SectionIntro
        title="Adaptive Monitoring"
        description="Track continuous behaviour monitoring, detect shifts or unusual activity, and safeguard adaptive threshold updates."
      />

      {error && (
        <div className="rounded-xl border border-[#D9534F]/40 bg-[#FDF0F0] px-4 py-3 text-xs text-[#B53935]">
          {error}
        </div>
      )}

      {notice && (
        <div className="rounded-xl border border-[#142B4A]/25 bg-[#EAF1F8] px-4 py-3 text-xs text-[#172B43]">
          {notice}
        </div>
      )}

      <StatusBanner
        tone={bannerState.tone}
        title={bannerState.title}
        message={bannerState.message}
      />

      {/* 3 Status Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Panel className="p-5">
          <div className="text-xs font-medium text-[#64748B]">Monitoring Status</div>
          <div className="mt-2 flex items-center justify-between">
            <span className="text-lg font-semibold text-[#172B43]">Active</span>
            <StatusBadge label="IT & OT Ready" tone="safe" />
          </div>
          <p className="mt-2 text-xs text-[#64748B]">
            {history?.monitoring_runs?.length || 0} monitoring check(s) recorded.
          </p>
        </Panel>

        <Panel className="p-5">
          <div className="text-xs font-medium text-[#64748B]">Behaviour Drift</div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <span className="text-lg font-semibold text-[#172B43]">{drift.label}</span>
            <StatusBadge
              label={latestRecordedRun ? `PSI ${Number(latestRecordedRun.drift_psi).toFixed(2)}` : "No Runs"}
              tone={drift.tone}
            />
          </div>
          <p className="mt-2 text-xs text-[#64748B]">
            Unusual anomalies in latest check: {latestRecordedRun?.unknown_anomalies_count ?? 0}.
          </p>
        </Panel>

        <Panel className="p-5">
          <div className="text-xs font-medium text-[#64748B]">Adaptive Learning Guard</div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <span className="text-lg font-semibold text-[#172B43]">{safeguard.label}</span>
            <StatusBadge label="Protected" tone={safeguard.tone} />
          </div>
          <p className="mt-2 text-xs text-[#64748B]">
            Contaminated candidate batches are rejected before model adaptation.
          </p>
        </Panel>
      </div>

      {/* Behaviour Check & Adaptation Controls */}
      {(canSimulate || canAdapt) && (
        <Panel>
          <PanelHeader
            title="Monitoring & Adaptation Controls"
            subtitle="Streams replay frozen IT and OT partitions; synthetic drift and poisoning tests are explicitly labelled."
            action={
              <div className="flex gap-1.5">
                {(["IT", "OT"] as const).map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => setDomain(d)}
                    className={`rounded-lg border px-3 py-1 text-xs font-medium transition-colors ${
                      domain === d
                        ? "border-[#142B4A] bg-[#142B4A] text-[#FFFFFF]"
                        : "border-[#DCE4ED] bg-[#FFFFFF] text-[#64748B] hover:text-[#172B43]"
                    }`}
                  >
                    {d === "IT" ? "IT Network" : "OT Industrial"}
                  </button>
                ))}
              </div>
            }
          />
          <div className="p-5 grid grid-cols-1 md:grid-cols-2 gap-5">
            {canSimulate && (
              <div className="rounded-xl border border-[#DCE4ED] bg-[#F5F7FA] p-4 space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-[#142B4A]">
                  <Activity className="h-4 w-4 text-[#243F60]" />
                  Run Behaviour Check ({domain})
                </div>
                <label className="flex items-center gap-2 text-xs text-[#64748B]">
                  <input
                    type="checkbox"
                    checked={injectDrift}
                    onChange={(e) => setInjectDrift(e.target.checked)}
                  />
                  Include simulated drift test (test mode only)
                </label>
                <button
                  type="button"
                  disabled={loading}
                  onClick={handleRunCheck}
                  className="inline-flex items-center gap-2 rounded-lg bg-[#142B4A] hover:bg-[#243F60] disabled:opacity-60 px-4 py-2 text-xs font-semibold text-[#FFFFFF] transition-colors"
                >
                  <Play className="h-3.5 w-3.5" />
                  {loading ? "Running..." : `Check ${domain} Behaviour`}
                </button>
              </div>
            )}

            {canAdapt && (
              <div className="rounded-xl border border-[#DCE4ED] bg-[#F5F7FA] p-4 space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-[#142B4A]">
                  <ShieldCheck className="h-4 w-4 text-[#243F60]" />
                  Adaptive Learning &amp; Protection ({domain})
                </div>
                <label className="flex items-center gap-2 text-xs text-[#64748B]">
                  <input
                    type="checkbox"
                    checked={simulatePoison}
                    onChange={(e) => setSimulatePoison(e.target.checked)}
                  />
                  Simulate contaminated batch (verify poisoning protection)
                </label>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleAdaptiveCheck}
                    className="rounded-lg border border-[#142B4A] bg-[#FFFFFF] hover:bg-[#EAF1F8] disabled:opacity-60 px-3.5 py-2 text-xs font-semibold text-[#142B4A] transition-colors"
                  >
                    Evaluate Adaptation
                  </button>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleRestoreBaseline}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] hover:bg-[#F5F7FA] disabled:opacity-60 px-3 py-2 text-xs font-medium text-[#64748B] hover:text-[#172B43] transition-colors"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Restore Baseline
                  </button>
                </div>
              </div>
            )}
          </div>
        </Panel>
      )}

      {/* Window Trend Strip */}
      {latestRun && latestRun.timeline_points.length > 0 && (
        <Panel>
          <PanelHeader
            title="Unusual Activity Across Checked Windows"
            subtitle={`${latestRun.domain} stream check · ${latestRun.records_processed} records inspected`}
          />
          <div className="p-5 grid grid-cols-2 sm:grid-cols-5 gap-3">
            {latestRun.timeline_points.slice(0, 5).map((pt) => {
              const rate = Number(pt.anomaly_rate_pct);
              const barColor =
                rate >= 25 ? "bg-[#D9534F]" : rate >= 10 ? "bg-[#D99524]" : "bg-[#24845A]";
              return (
                <div
                  key={pt.window}
                  className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3 space-y-2"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-[#64748B]">{pt.window}</span>
                    <span className="font-semibold tabular-nums text-[#172B43]">
                      {rate.toFixed(1)}%
                    </span>
                  </div>
                  <div className="h-2 rounded-full bg-[#EAF1F8] overflow-hidden">
                    <div
                      className={`h-full rounded-full ${barColor}`}
                      style={{ width: `${Math.min(100, Math.max(8, rate))}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>
      )}

      {/* Monitoring & Adaptation History */}
      <Panel>
        <PanelHeader
          title="Monitoring & Adaptation History"
          subtitle="Recent behaviour checks and adaptive safeguard decisions."
        />
        <div className="divide-y divide-[#DCE4ED]">
          {(history?.monitoring_runs || []).slice(0, 6).map((run) => {
            const dInfo = driftStatusInfo(run.drift_status);
            return (
              <div
                key={run.run_id}
                className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div>
                  <div className="font-medium text-[#172B43]">
                    {run.domain} Behaviour Check ({run.run_mode === "SIMULATED_STREAM" ? "Stream Replay" : "Uploaded Batch"})
                  </div>
                  <div className="mt-0.5 text-[#64748B]">
                    {run.records_processed} records · {run.known_attacks_count} threats · {run.unknown_anomalies_count} unusual anomalies
                  </div>
                </div>
                <div className="flex items-center gap-2.5">
                  <StatusBadge label={dInfo.label} tone={dInfo.tone} />
                  <span className="text-[#64748B] tabular-nums">
                    {new Date(run.created_at).toLocaleTimeString()}
                  </span>
                </div>
              </div>
            );
          })}

          {(history?.adaptive_updates || []).slice(0, 4).map((upd) => {
            const sInfo = safeguardInfo(upd.safeguard_status);
            return (
              <div
                key={`upd-${upd.update_id}`}
                className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs bg-[#F5F7FA]"
              >
                <div className="max-w-xl">
                  <div className="font-medium text-[#172B43]">
                    Adaptive Update Check · {upd.dataset_name}
                  </div>
                  <div className="mt-0.5 text-[#64748B]">{upd.rationale}</div>
                </div>
                <div className="flex items-center gap-2.5">
                  <StatusBadge label={sInfo.label} tone={sInfo.tone} />
                  <span className="text-[#64748B] tabular-nums">
                    {new Date(upd.created_at).toLocaleTimeString()}
                  </span>
                </div>
              </div>
            );
          })}

          {!history?.monitoring_runs?.length && !history?.adaptive_updates?.length && (
            <div className="p-6 text-center text-sm text-[#64748B]">
              No monitoring activity recorded yet.
            </div>
          )}
        </div>
      </Panel>
    </div>
  );
}
