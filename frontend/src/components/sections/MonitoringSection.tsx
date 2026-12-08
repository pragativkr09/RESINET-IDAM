"use client";

import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertOctagon,
  CheckCircle2,
  Gauge,
  RotateCcw,
  ShieldCheck,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import { AdaptiveUpdateRecord, MonitoringRunResponse } from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatCard,
  StatusBadge,
} from "@/components/ui/Primitives";

interface MonitoringSectionProps {
  token: string;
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

export default function MonitoringSection({ token }: MonitoringSectionProps) {
  const [domain, setDomain] = useState<"IT" | "OT">("IT");
  const [dataset, setDataset] = useState("unsw_nb15");
  const [batchSize, setBatchSize] = useState(200);
  const [batchIndex, setBatchIndex] = useState(0);
  const [injectDrift, setInjectDrift] = useState(false);

  const [adaptDataset, setAdaptDataset] = useState("unsw_nb15");
  const [simulatePoison, setSimulatePoison] = useState(false);

  const [latestRun, setLatestRun] = useState<MonitoringRunResponse | null>(null);
  const [history, setHistory] = useState<MonitoringHistoryPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchHistory = async () => {
    try {
      const res = await apiRequest<MonitoringHistoryPayload>("/api/monitoring/history", {}, token);
      setHistory(res);
    } catch {
      // handled on user action
    }
  };

  useEffect(() => {
    fetchHistory();
  }, [token]);

  const handleDomainChange = (d: "IT" | "OT") => {
    setDomain(d);
    setDataset(d === "IT" ? "unsw_nb15" : "ton_iot_modbus");
  };

  const handleSimulateStream = async () => {
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<MonitoringRunResponse>(
        "/api/monitoring/simulate-stream",
        {
          method: "POST",
          body: JSON.stringify({
            domain,
            dataset,
            batch_size: batchSize,
            batch_index: batchIndex,
            inject_synthetic_drift_test: injectDrift,
          }),
        },
        token
      );
      setLatestRun(res);
      setBatchIndex((prev) => prev + 1);
      await fetchHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Monitoring stream failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleAdaptiveUpdate = async () => {
    setError(null);
    setLoading(true);
    try {
      await apiRequest<AdaptiveUpdateRecord>(
        "/api/monitoring/adaptive-update",
        {
          method: "POST",
          body: JSON.stringify({
            dataset: adaptDataset,
            candidate_batch_size: 200,
            target_quantile: 95.0,
            simulate_poisoning_attack: simulatePoison,
          }),
        },
        token
      );
      await fetchHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Adaptive update failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleRollback = async () => {
    setError(null);
    setLoading(true);
    try {
      await apiRequest<AdaptiveUpdateRecord>(
        "/api/monitoring/rollback",
        {
          method: "POST",
          body: JSON.stringify({
            dataset: adaptDataset,
            reason: "Analyst rollback to verified baseline threshold",
          }),
        },
        token
      );
      await fetchHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Rollback failed.");
    } finally {
      setLoading(false);
    }
  };

  const unswThresh = history?.active_thresholds?.unsw_nb15_tau95;
  const modbusThresh = history?.active_thresholds?.ton_iot_modbus_tau95;
  const approvedUpdates =
    history?.adaptive_updates.filter((u) => u.safeguard_status === "APPROVED").length ?? 0;
  const blockedUpdates =
    history?.adaptive_updates.filter((u) => u.safeguard_status.startsWith("REJECTED")).length ?? 0;

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="Objective 2 · Behavioral Drift & Model Governance"
        title="Adaptive Monitoring"
        description="Continuously measures Population Stability Index (PSI) drift across IT/OT telemetry windows and enforces anti-poisoning and validation gates before recalibrating detection thresholds."
        rightSlot={
          <StatusBadge
            label="Anti-Poisoning Gate: <=25% Contamination"
            variant="teal"
          />
        }
      />

      {/* Model Health KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <StatCard
          label="UNSW-NB15 Active tau_95"
          value={unswThresh ? unswThresh.effective.toFixed(5) : "—"}
          hint={unswThresh ? `Baseline: ${unswThresh.baseline.toFixed(5)}` : "Loading"}
          tone="blue"
          icon={<Gauge className="h-4 w-4" />}
        />
        <StatCard
          label="Modbus Active tau_95"
          value={modbusThresh ? modbusThresh.effective.toFixed(5) : "—"}
          hint={modbusThresh ? `Baseline: ${modbusThresh.baseline.toFixed(5)}` : "Loading"}
          tone="teal"
          icon={<Gauge className="h-4 w-4" />}
        />
        <StatCard
          label="Monitoring Runs"
          value={history?.monitoring_runs.length ?? 0}
          hint="Simulated batch replays"
          tone="neutral"
          icon={<Activity className="h-4 w-4" />}
        />
        <StatCard
          label="Updates Approved / Blocked"
          value={`${approvedUpdates} / ${blockedUpdates}`}
          hint="Validation & poison gates"
          tone="emerald"
          icon={<ShieldCheck className="h-4 w-4" />}
        />
      </div>

      {history?.demarcation_notice && (
        <div className="rounded-xl border border-blue-500/25 bg-blue-500/5 px-4 py-3 text-xs text-slate-300">
          <span className="font-semibold text-blue-300">Operational Demarcation: </span>
          {history.demarcation_notice}
        </div>
      )}

      {/* Control Panels */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Panel>
          <PanelHeader
            title="Simulated Behavioral Stream Replay"
            subtitle="Evaluate sequential flow windows and quantify distribution shift via PSI."
            action={<StatusBadge label={`Window #${batchIndex}`} variant="slate" />}
          />
          <div className="p-5 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Infrastructure Domain
                </label>
                <select
                  value={domain}
                  onChange={(e) => handleDomainChange(e.target.value as "IT" | "OT")}
                  className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                >
                  <option value="IT">IT Enterprise Network</option>
                  <option value="OT">OT Industrial Telemetry</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Telemetry Source
                </label>
                <select
                  value={dataset}
                  onChange={(e) => setDataset(e.target.value)}
                  className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                >
                  {domain === "IT" ? (
                    <option value="unsw_nb15">UNSW-NB15 Decontaminated D8</option>
                  ) : (
                    <>
                      <option value="ton_iot_modbus">ToN_IoT Modbus</option>
                      <option value="ton_iot_weather">ToN_IoT Weather</option>
                      <option value="ton_iot_fridge">ToN_IoT Fridge</option>
                    </>
                  )}
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex-1 min-w-[180px]">
                <label className="block text-xs text-slate-300 mb-1.5">
                  Batch Size ({batchSize} records)
                </label>
                <input
                  type="range"
                  min={50}
                  max={600}
                  step={50}
                  value={batchSize}
                  onChange={(e) => setBatchSize(Number(e.target.value))}
                  className="w-full accent-blue-500"
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-amber-300 cursor-pointer pt-4">
                <input
                  type="checkbox"
                  checked={injectDrift}
                  onChange={(e) => setInjectDrift(e.target.checked)}
                  className="accent-amber-500"
                />
                Inject Synthetic Drift Stress-Test
              </label>
            </div>

            <button
              type="button"
              onClick={handleSimulateStream}
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white transition-colors"
            >
              <Activity className="h-3.5 w-3.5" />
              {loading ? "Evaluating Stream..." : "Execute Monitoring Window"}
            </button>
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Controlled Adaptive Threshold Governance"
            subtitle="3-stage safeguard: outlier filter, 25% poisoning burst block, and clean holdout regression gate."
            action={<StatusBadge label="Safeguards Armed" variant="emerald" />}
          />
          <div className="p-5 space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Target Autoencoder Model
              </label>
              <select
                value={adaptDataset}
                onChange={(e) => setAdaptDataset(e.target.value)}
                className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              >
                <option value="unsw_nb15">UNSW-NB15 Zero-Day Autoencoder</option>
                <option value="ton_iot_modbus">ToN_IoT Modbus Autoencoder</option>
              </select>
            </div>

            <label className="flex items-center gap-2.5 rounded-lg border border-slate-800 bg-[#0b101b] px-3.5 py-2.5 text-xs text-rose-300 cursor-pointer">
              <input
                type="checkbox"
                checked={simulatePoison}
                onChange={(e) => setSimulatePoison(e.target.checked)}
                className="accent-rose-500"
              />
              Simulate Adversarial Poisoning Batch (injects high-anomaly attack burst)
            </label>

            <div className="flex flex-wrap gap-2.5">
              <button
                type="button"
                onClick={handleAdaptiveUpdate}
                disabled={loading}
                className="inline-flex items-center gap-2 rounded-lg bg-teal-600 hover:bg-teal-500 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white transition-colors"
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                Evaluate &amp; Apply Safe Update
              </button>
              <button
                type="button"
                onClick={handleRollback}
                disabled={loading}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 hover:border-amber-500/50 bg-[#090d16] px-3.5 py-2 text-xs text-slate-300 hover:text-amber-300 transition-colors"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Rollback to Baseline
              </button>
            </div>
          </div>
        </Panel>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Drift & Timeline Visualization */}
      {latestRun && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <Panel className="xl:col-span-2">
            <PanelHeader
              title={`Sub-Window Behavioral Timeline — Run #${latestRun.run_id}`}
              subtitle={latestRun.summary_notes}
              action={
                <StatusBadge
                  label={`PSI ${latestRun.drift_psi.toFixed(4)} · ${latestRun.drift_status}`}
                  variant={
                    latestRun.drift_status === "HIGH_DRIFT_ALERT"
                      ? "rose"
                      : latestRun.drift_status === "MODERATE_SHIFT"
                      ? "amber"
                      : "emerald"
                  }
                />
              }
            />
            <div className="p-5 space-y-4">
              {/* SVG Chart for Anomaly Rate across Windows */}
              <div className="rounded-xl border border-slate-800 bg-[#090d16] p-4">
                <div className="flex items-center justify-between text-[11px] text-slate-400 mb-3">
                  <span>Anomaly Rate (%) across Sequential Sub-Windows</span>
                  <span className="font-mono text-teal-400">
                    Mean Score: {latestRun.mean_anomaly_score.toFixed(5)}
                  </span>
                </div>
                <svg viewBox="0 0 600 160" className="w-full h-40">
                  {[25, 50, 75, 100].map((pct) => {
                    const y = 135 - (pct / 100) * 115;
                    return (
                      <g key={pct}>
                        <line x1="36" y1={y} x2="585" y2={y} stroke="#1e293b" strokeWidth="1" />
                        <text x="6" y={y + 4} fill="#64748b" fontSize="10" fontFamily="monospace">
                          {pct}%
                        </text>
                      </g>
                    );
                  })}
                  {(() => {
                    const pts = latestRun.timeline_points;
                    if (!pts.length) return null;
                    const stepX = pts.length > 1 ? 520 / (pts.length - 1) : 0;
                    const coords = pts.map((p, idx) => {
                      const x = 50 + idx * stepX;
                      const y = 135 - (Math.min(100, p.anomaly_rate_pct) / 100) * 115;
                      return { x, y, ...p };
                    });
                    const polyPoints = coords.map((c) => `${c.x},${c.y}`).join(" ");
                    const areaPoints = `50,135 ${polyPoints} ${coords[coords.length - 1].x},135`;
                    return (
                      <>
                        <polygon points={areaPoints} fill="rgba(59, 130, 246, 0.14)" />
                        <polyline
                          fill="none"
                          stroke="#3b82f6"
                          strokeWidth="2.2"
                          points={polyPoints}
                        />
                        {coords.map((c) => (
                          <g key={c.window}>
                            <circle cx={c.x} cy={c.y} r="4" fill="#14b8a6" stroke="#090d16" strokeWidth="1.5" />
                            <text
                              x={c.x}
                              y="152"
                              textAnchor="middle"
                              fill="#94a3b8"
                              fontSize="10"
                              fontFamily="monospace"
                            >
                              {c.window}
                            </text>
                          </g>
                        ))}
                      </>
                    );
                  })()}
                </svg>
              </div>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title="Top Feature Drift (PSI)"
              subtitle="Threshold: >=0.10 moderate, >=0.25 high shift."
            />
            <div className="p-5 space-y-3">
              {latestRun.feature_drift_top.map((fd) => {
                const high = fd.psi >= 0.25;
                const mod = fd.psi >= 0.1 && fd.psi < 0.25;
                return (
                  <div key={fd.feature} className="space-y-1">
                    <div className="flex justify-between text-xs font-mono">
                      <span className="text-slate-300 truncate">{fd.feature}</span>
                      <span
                        className={
                          high ? "text-rose-400" : mod ? "text-amber-400" : "text-teal-400"
                        }
                      >
                        {fd.psi.toFixed(4)}
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          high ? "bg-rose-500" : mod ? "bg-amber-500" : "bg-teal-400"
                        }`}
                        style={{ width: `${Math.min(100, fd.psi * 120)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </Panel>
        </div>
      )}

      {/* Adaptive Governance Ledger */}
      <Panel>
        <PanelHeader
          title="Adaptive Model Update & Anti-Poisoning Ledger"
          subtitle="Immutable record of approved recalibrations, blocked poisoning bursts, and rollbacks."
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#0b101b] text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-4 py-2.5 font-medium">Model &amp; Operation</th>
                <th className="px-4 py-2.5 font-medium">Safeguard Outcome</th>
                <th className="px-4 py-2.5 font-medium">Accepted / Rejected</th>
                <th className="px-4 py-2.5 font-medium">Threshold Delta</th>
                <th className="px-4 py-2.5 font-medium">Rationale</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {!history || history.adaptive_updates.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                    No adaptive governance events recorded yet.
                  </td>
                </tr>
              ) : (
                history.adaptive_updates.map((u) => (
                  <tr key={u.update_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5">
                      <div className="font-medium text-slate-200">{u.model_name}</div>
                      <div className="text-[11px] text-slate-500">{u.update_type}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        label={u.safeguard_status}
                        variant={
                          u.safeguard_status === "APPROVED"
                            ? "emerald"
                            : u.safeguard_status === "ROLLED_BACK"
                            ? "amber"
                            : "rose"
                        }
                      />
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">
                      {u.accepted_samples} /{" "}
                      <span className="text-rose-400">{u.rejected_poison_samples}</span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300 tabular-nums">
                      {u.threshold_before.toFixed(5)} → {u.threshold_after.toFixed(5)}
                    </td>
                    <td className="px-4 py-2.5 text-slate-400 max-w-md">{u.rationale}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Monitoring History */}
      <Panel>
        <PanelHeader title="Monitoring Run History" subtitle="Persisted window telemetry snapshots." />
        <div className="overflow-x-auto max-h-64">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#0b101b] text-slate-400 sticky top-0 border-b border-slate-800">
              <tr>
                <th className="px-4 py-2.5 font-medium">Timestamp</th>
                <th className="px-4 py-2.5 font-medium">Mode / Domain</th>
                <th className="px-4 py-2.5 font-medium">Dataset</th>
                <th className="px-4 py-2.5 font-medium">Known / Unknown</th>
                <th className="px-4 py-2.5 font-medium">PSI Drift</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {!history || history.monitoring_runs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                    No monitoring runs recorded yet.
                  </td>
                </tr>
              ) : (
                history.monitoring_runs.map((r) => (
                  <tr key={r.run_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 font-mono text-slate-400 tabular-nums">
                      {new Date(r.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 text-slate-300">
                      {r.run_mode} ({r.domain})
                    </td>
                    <td className="px-4 py-2.5 font-mono text-blue-300">{r.dataset_name}</td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">
                      {r.known_attacks_count} / {r.unknown_anomalies_count}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">{r.drift_psi.toFixed(4)}</td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        label={r.drift_status}
                        variant={
                          r.drift_status === "HIGH_DRIFT_ALERT"
                            ? "rose"
                            : r.drift_status === "MODERATE_SHIFT"
                            ? "amber"
                            : "emerald"
                        }
                      />
                    </td>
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
