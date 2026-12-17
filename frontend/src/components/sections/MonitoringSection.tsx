"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Activity, Clock, Gauge, Play, RefreshCw, ShieldCheck } from "lucide-react";
import { apiRequest } from "@/lib/api";
import { MonitoringRunResponse, UserProfile } from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatCard,
  StatusBadge,
  StatusBanner,
} from "@/components/ui/Primitives";

interface MonitoringSectionProps {
  token: string;
  user: UserProfile;
  isActive?: boolean;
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
  latest_run_detail: MonitoringRunResponse | null;
  total_runs_count?: number;
  active_thresholds: Record<string, { baseline: number; effective: number }>;
  demarcation_notice: string;
}

export default function MonitoringSection({ token, user, isActive = true }: MonitoringSectionProps) {
  const canSimulate = user.permissions.includes("monitoring:simulate");

  const [domain, setDomain] = useState<"IT" | "OT">("IT");
  const [streamDataset, setStreamDataset] = useState("unsw_nb15");
  const [batchSize, setBatchSize] = useState(200);
  const [batchIndex, setBatchIndex] = useState(0);
  const [injectDrift, setInjectDrift] = useState(false);

  const [history, setHistory] = useState<MonitoringHistoryPayload | null>(null);
  const [latestCompletedRun, setLatestCompletedRun] = useState<MonitoringRunResponse | null>(null);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Load persisted monitoring state ONLY — never auto-runs any simulation
  const fetchHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const res = await apiRequest<MonitoringHistoryPayload>("/api/monitoring/history?limit=25", {}, token);
      setHistory(res);
      if (res.latest_run_detail) {
        setLatestCompletedRun(res.latest_run_detail);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load monitoring history.");
    } finally {
      setLoadingHistory(false);
    }
  }, [token]);

  useEffect(() => {
    if (isActive) {
      void fetchHistory();
    }
  }, [isActive, fetchHistory]);

  const handleDomainSelect = (d: "IT" | "OT") => {
    setDomain(d);
    setStreamDataset(d === "IT" ? "unsw_nb15" : "ton_iot_modbus");
  };

  // Explicit user-triggered stream check; persists results & sub-windows to MySQL
  const handleRunCheck = async () => {
    setError(null);
    setNotice(null);
    setSimulating(true);
    try {
      const res = await apiRequest<MonitoringRunResponse>(
        "/api/monitoring/simulate-stream",
        {
          method: "POST",
          body: JSON.stringify({
            domain,
            dataset: streamDataset,
            batch_size: batchSize,
            batch_index: batchIndex,
            inject_synthetic_drift_test: injectDrift,
          }),
        },
        token
      );
      setLatestCompletedRun(res);
      setNotice(
        `Completed monitoring run #${res.run_id} on ${res.dataset_name} (${res.records_processed} records, PSI=${res.drift_psi}).`
      );
      await fetchHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Monitoring check failed.");
    } finally {
      setSimulating(false);
    }
  };

  const unswThresh = history?.active_thresholds?.unsw_nb15_tau95;
  const modbusThresh = history?.active_thresholds?.ton_iot_modbus_tau95;

  const driftVariant = (status?: string) => {
    if (status === "HIGH_DRIFT_ALERT") return "rose" as const;
    if (status === "MODERATE_SHIFT") return "amber" as const;
    return "emerald" as const;
  };

  const lastCompletedTimestamp = latestCompletedRun
    ? new Date(latestCompletedRun.created_at).toLocaleString()
    : "No completed runs yet";

  const bannerState = (() => {
    if (!latestCompletedRun) {
      return {
        tone: "safe" as const,
        title: "Adaptive Monitoring Ready",
        message: "No monitoring runs executed yet. Run a stream check below to capture drift and sub-window behaviour metrics.",
      };
    }
    if (latestCompletedRun.drift_status === "HIGH_DRIFT_ALERT") {
      return {
        tone: "critical" as const,
        title: `High Behaviour Drift Detected (Run #${latestCompletedRun.run_id})`,
        message: `${latestCompletedRun.domain} (${latestCompletedRun.dataset_name}) recorded PSI=${Number(latestCompletedRun.drift_psi).toFixed(4)} with ${latestCompletedRun.unknown_anomalies_count} anomalous records · Completed ${lastCompletedTimestamp}.`,
      };
    }
    if (latestCompletedRun.drift_status === "MODERATE_SHIFT") {
      return {
        tone: "warn" as const,
        title: `Moderate Distribution Shift Observed (Run #${latestCompletedRun.run_id})`,
        message: `${latestCompletedRun.domain} (${latestCompletedRun.dataset_name}) recorded PSI=${Number(latestCompletedRun.drift_psi).toFixed(4)} · Completed ${lastCompletedTimestamp}.`,
      };
    }
    return {
      tone: "safe" as const,
      title: `Adaptive Monitoring Operational (Run #${latestCompletedRun.run_id})`,
      message: `Latest ${latestCompletedRun.domain} check (${latestCompletedRun.dataset_name}) is stable (PSI=${Number(latestCompletedRun.drift_psi).toFixed(4)}) · Completed ${lastCompletedTimestamp}.`,
    };
  })();

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="Objective 02 · Continuous Drift Tracking"
        title="Adaptive Monitoring"
        description="Inspect persisted monitoring runs, Population Stability Index (PSI) feature drift, and sub-window anomaly behaviour across IT and OT streams."
        rightSlot={
          <button
            type="button"
            onClick={() => void fetchHistory()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090d16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-blue-500/60 hover:text-white transition-colors"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingHistory ? "animate-spin" : ""}`} />
            Refresh
          </button>
        }
      />

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {notice && (
        <div className="rounded-xl border border-blue-500/35 bg-blue-500/10 px-4 py-3 text-xs text-blue-200">
          {notice}
        </div>
      )}

      <StatusBanner
        tone={bannerState.tone}
        title={bannerState.title}
        message={bannerState.message}
        action={
          latestCompletedRun && (
            <StatusBadge
              label={
                latestCompletedRun.run_mode === "SIMULATED_STREAM"
                  ? "Simulated Experiment"
                  : "Observed Batch"
              }
              variant={latestCompletedRun.run_mode === "SIMULATED_STREAM" ? "amber" : "emerald"}
            />
          )
        }
      />

      {/* Persisted Backend KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Total Monitoring Runs"
          value={history?.total_runs_count ?? history?.monitoring_runs?.length ?? 0}
          hint={latestCompletedRun ? `Latest: Run #${latestCompletedRun.run_id}` : "No completed runs"}
          tone="blue"
          icon={<Activity className="h-4 w-4" />}
        />
        <StatCard
          label="Latest Drift Score (PSI)"
          value={latestCompletedRun ? Number(latestCompletedRun.drift_psi).toFixed(4) : "0.0000"}
          hint={latestCompletedRun ? latestCompletedRun.drift_status : "Awaiting run"}
          tone={
            latestCompletedRun?.drift_status === "HIGH_DRIFT_ALERT"
              ? "rose"
              : latestCompletedRun?.drift_status === "MODERATE_SHIFT"
              ? "amber"
              : "emerald"
          }
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        <StatCard
          label="Active τ95 Thresholds"
          value={unswThresh ? unswThresh.effective.toFixed(5) : "—"}
          hint={modbusThresh ? `Modbus: ${modbusThresh.effective.toFixed(5)}` : "Baseline active"}
          tone="teal"
          icon={<Gauge className="h-4 w-4" />}
        />
        <StatCard
          label="Last Completed"
          value={
            latestCompletedRun
              ? new Date(latestCompletedRun.created_at).toLocaleTimeString()
              : "—"
          }
          hint={
            latestCompletedRun
              ? new Date(latestCompletedRun.created_at).toLocaleDateString()
              : "No completed operation"
          }
          tone="neutral"
          icon={<Clock className="h-4 w-4" />}
        />
      </div>

      {/* Explicit Stream Monitoring Check Control */}
      {canSimulate && (
        <Panel>
          <PanelHeader
            title="Run Monitoring Stream Check"
            subtitle="Explicitly executes a stream replay against frozen IT/OT partitions and persists its results to MySQL."
            action={
              <div className="flex gap-1.5">
                {(["IT", "OT"] as const).map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => handleDomainSelect(d)}
                    className={`rounded-lg border px-3 py-1 text-xs font-medium transition-colors ${
                      domain === d
                        ? "border-blue-500 bg-blue-600 text-white"
                        : "border-slate-800 bg-[#090d16] text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {d}
                  </button>
                ))}
              </div>
            }
          />
          <div className="p-5 flex flex-wrap items-end justify-between gap-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs flex-1 min-w-[300px]">
              <div>
                <label className="block text-slate-400 mb-1">Dataset</label>
                <select
                  value={streamDataset}
                  onChange={(e) => setStreamDataset(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-2.5 py-2 text-slate-200"
                >
                  {domain === "IT" ? (
                    <option value="unsw_nb15">UNSW-NB15</option>
                  ) : (
                    <>
                      <option value="ton_iot_modbus">ToN_IoT Modbus</option>
                      <option value="ton_iot_weather">ToN_IoT Weather</option>
                      <option value="ton_iot_fridge">ToN_IoT Fridge</option>
                    </>
                  )}
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Batch Size</label>
                <input
                  type="number"
                  min={50}
                  max={1000}
                  step={50}
                  value={batchSize}
                  onChange={(e) =>
                    setBatchSize(Math.max(50, Math.min(1000, Number(e.target.value) || 200)))
                  }
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-2.5 py-2 text-slate-200 font-mono"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Window Index</label>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={batchIndex}
                  onChange={(e) =>
                    setBatchIndex(Math.max(0, Math.min(100, Number(e.target.value) || 0)))
                  }
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-2.5 py-2 text-slate-200 font-mono"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={injectDrift}
                  onChange={(e) => setInjectDrift(e.target.checked)}
                />
                Simulated drift stress-test
              </label>

              <button
                type="button"
                disabled={simulating}
                onClick={handleRunCheck}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 px-4 py-2 text-xs font-semibold text-white transition-colors"
              >
                <Play className="h-3.5 w-3.5" />
                {simulating ? "Running Stream Check..." : `Run ${domain} Stream Check`}
              </button>
            </div>
          </div>
        </Panel>
      )}

      {/* Persisted Sub-Window Anomaly & Attack Rate + Top Feature Drift PSI */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Panel>
          <PanelHeader
            title="Sub-Window Anomaly & Attack Rate"
            subtitle={
              latestCompletedRun
                ? `Run #${latestCompletedRun.run_id} · ${latestCompletedRun.domain} (${latestCompletedRun.dataset_name}) · ${latestCompletedRun.records_processed} records · ${
                    latestCompletedRun.run_mode === "SIMULATED_STREAM"
                      ? "Simulated Stream Replay"
                      : "Observed Batch"
                  }`
                : "No completed monitoring run available."
            }
            action={
              latestCompletedRun && (
                <StatusBadge
                  label={latestCompletedRun.drift_status}
                  variant={driftVariant(latestCompletedRun.drift_status)}
                />
              )
            }
          />
          <div className="p-5 space-y-3">
            {latestCompletedRun && latestCompletedRun.timeline_points?.length > 0 ? (
              latestCompletedRun.timeline_points.map((pt) => {
                const anomRate = Number(pt.anomaly_rate_pct);
                const atkRate = Number(pt.attack_rate_pct);
                return (
                  <div key={pt.window} className="space-y-1 text-xs">
                    <div className="flex justify-between">
                      <span className="font-mono text-slate-300">{pt.window}</span>
                      <span className="font-mono text-slate-400">
                        Anomaly {anomRate.toFixed(1)}% · Known Attack {atkRate.toFixed(1)}% · Mean MSE{" "}
                        {Number(pt.mean_anomaly_score).toFixed(4)}
                      </span>
                    </div>
                    <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          anomRate >= 25
                            ? "bg-rose-500"
                            : anomRate >= 10
                            ? "bg-amber-500"
                            : "bg-teal-500"
                        }`}
                        style={{ width: `${Math.min(100, anomRate)}%` }}
                      />
                    </div>
                  </div>
                );
              })
            ) : (
              <div className="rounded-lg border border-dashed border-slate-800 bg-[#090d16] p-6 text-center text-xs text-slate-400">
                Sub-window metrics are unavailable until a monitoring stream check completes.
              </div>
            )}
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Top Feature Drift (PSI)"
            subtitle="PSI < 0.10 normal · 0.10–0.25 moderate shift · ≥ 0.25 high drift alert."
          />
          <div className="p-5 space-y-3">
            {latestCompletedRun && latestCompletedRun.feature_drift_top?.length > 0 ? (
              latestCompletedRun.feature_drift_top.map((f) => {
                const psi = Number(f.psi);
                const pct = Math.min(100, (psi / 0.5) * 100);
                return (
                  <div key={f.feature} className="space-y-1 text-xs">
                    <div className="flex justify-between">
                      <span className="font-mono text-slate-200">{f.feature}</span>
                      <span className="font-mono tabular-nums text-slate-300">PSI {psi.toFixed(4)}</span>
                    </div>
                    <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          psi >= 0.25 ? "bg-rose-500" : psi >= 0.10 ? "bg-amber-500" : "bg-blue-500"
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })
            ) : (
              <div className="rounded-lg border border-dashed border-slate-800 bg-[#090d16] p-6 text-center text-xs text-slate-400">
                Feature PSI breakdown will appear after running a monitoring check.
              </div>
            )}
          </div>
        </Panel>
      </div>

      {/* Demarcation Notice */}
      {history?.demarcation_notice && (
        <div className="rounded-xl border border-slate-800 bg-[#0b101b] px-4 py-3 text-xs text-slate-400">
          <strong className="text-slate-300">Scope Notice:</strong> {history.demarcation_notice}
        </div>
      )}

      {/* Persisted Monitoring Run History (full width, clean layout) */}
      <Panel>
        <PanelHeader
          title="Monitoring Run History"
          subtitle="Historical monitoring runs stored in MySQL (monitoring_runs)."
        />
        <div className="divide-y divide-slate-800/70 max-h-80 overflow-y-auto">
          {(history?.monitoring_runs || []).map((run) => (
            <div
              key={run.run_id}
              className="px-5 py-3 flex flex-wrap items-center justify-between gap-2 text-xs"
            >
              <div>
                <div className="font-medium text-slate-200">
                  #{run.run_id} · {run.domain} ({run.dataset_name}) ·{" "}
                  <span className="text-slate-400 font-normal">
                    {run.run_mode === "SIMULATED_STREAM" ? "Simulated Stream" : "Uploaded Batch"}
                  </span>
                </div>
                <div className="text-slate-400">
                  {run.records_processed} rows · {run.known_attacks_count} known ·{" "}
                  {run.unknown_anomalies_count} anomalies · PSI {Number(run.drift_psi).toFixed(4)} ·{" "}
                  {new Date(run.created_at).toLocaleString()}
                </div>
              </div>
              <StatusBadge label={run.drift_status} variant={driftVariant(run.drift_status)} />
            </div>
          ))}
          {!history?.monitoring_runs?.length && (
            <div className="p-6 text-center text-xs text-slate-400">No monitoring runs recorded yet.</div>
          )}
        </div>
      </Panel>
    </div>
  );
}
