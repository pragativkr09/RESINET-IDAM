"use client";

import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FileUp,
  Network,
  Play,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import { AlertRecord, DetectionBatchResponse } from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatCard,
  StatusBadge,
} from "@/components/ui/Primitives";

interface ProtectionSectionProps {
  token: string;
}

interface BenchmarkRecord {
  benchmark_id: number;
  dataset_name: string;
  dataset_partition: string;
  model_name: string;
  model_family: string;
  is_pretrained_reuse: boolean;
  accuracy: number | null;
  precision_score: number | null;
  recall_score: number | null;
  macro_f1: number | null;
  roc_auc: number | null;
  fpr: number | null;
  fnr: number | null;
  notes: string | null;
}

export default function ProtectionSection({ token }: ProtectionSectionProps) {
  const [dataset, setDataset] = useState("unsw_nb15");
  const [sampleSize, setSampleSize] = useState(50);
  const [thresholdPct, setThresholdPct] = useState("tau_95");
  const [partition, setPartition] = useState("decontaminated_test");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<DetectionBatchResponse | null>(null);

  const [uploadDataset, setUploadDataset] = useState("unsw_nb15");
  const [uploadFile, setUploadFile] = useState<File | null>(null);

  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [stats, setStats] = useState<Record<string, number>>({});
  const [modelStatus, setModelStatus] = useState<Record<string, boolean>>({});
  const [benchmarks, setBenchmarks] = useState<BenchmarkRecord[]>([]);
  const [domainFilter, setDomainFilter] = useState("ALL");

  const loadContextData = async (filter: string = domainFilter) => {
    try {
      const [alertsData, statsData, benchData] = await Promise.all([
        apiRequest<AlertRecord[]>(`/api/detection/alerts?limit=40&domain=${filter}`, {}, token),
        apiRequest<{
          alert_summary: Record<string, number>;
          model_status: Record<string, boolean>;
        }>("/api/detection/stats", {}, token),
        apiRequest<{ database_records: BenchmarkRecord[] }>("/api/detection/benchmarks", {}, token),
      ]);
      setAlerts(alertsData);
      setStats(statsData.alert_summary || {});
      setModelStatus(statsData.model_status || {});
      setBenchmarks(benchData.database_records || []);
    } catch {
      // surfaced via action errors
    }
  };

  useEffect(() => {
    loadContextData();
  }, [token, domainFilter]);

  const handleAnalyze = async () => {
    setError(null);
    setRunning(true);
    try {
      const res = await apiRequest<DetectionBatchResponse>(
        "/api/detection/analyze",
        {
          method: "POST",
          body: JSON.stringify({
            dataset,
            sample_size: sampleSize,
            anomaly_threshold_percentile: thresholdPct,
            partition,
          }),
        },
        token
      );
      setAnalysis(res);
      await loadContextData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed.");
    } finally {
      setRunning(false);
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFile) return;
    setError(null);
    setRunning(true);
    try {
      const fd = new FormData();
      fd.append("file", uploadFile);
      fd.append("dataset_type", uploadDataset);
      fd.append("threshold_percentile", thresholdPct);
      const res = await apiRequest<DetectionBatchResponse>(
        "/api/detection/upload-csv",
        { method: "POST", body: fd },
        token
      );
      setAnalysis(res);
      await loadContextData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "CSV upload analysis failed.");
    } finally {
      setRunning(false);
    }
  };

  const unswBenchmarks = benchmarks.filter((b) => b.dataset_name === "UNSW-NB15");

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="Objective 1 · Hybrid Infrastructure Defense"
        title="IT-OT Hybrid Infrastructure Protection"
        description="Unified threat inspection separating supervised classification of known intrusion signatures from unsupervised detection of potential zero-day anomalies across isolated IT and OT pipelines."
      />

      {/* Executive KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
        <StatCard
          label="Persisted Alerts"
          value={stats.total_alerts ?? 0}
          hint="Recorded in MySQL"
          tone="neutral"
          icon={<Network className="h-4 w-4" />}
        />
        <StatCard
          label="IT / OT Coverage"
          value={`${stats.it_alerts ?? 0} / ${stats.ot_alerts ?? 0}`}
          hint="Domain-isolated alerts"
          tone="blue"
          icon={<Server className="h-4 w-4" />}
        />
        <StatCard
          label="Known Attacks"
          value={stats.known_attacks ?? 0}
          hint="ResNet · RF · HGB"
          tone="amber"
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <StatCard
          label="Unknown Anomalies"
          value={stats.unknown_anomalies ?? 0}
          hint="Potential zero-day triage"
          tone="teal"
          icon={<AlertTriangle className="h-4 w-4" />}
        />
        <StatCard
          label="Critical Severity"
          value={stats.critical_count ?? 0}
          hint="Immediate escalation"
          tone="rose"
          icon={<Cpu className="h-4 w-4" />}
        />
      </div>

      {/* IT-OT Hybrid Network Topology Visualization */}
      <Panel>
        <PanelHeader
          title="IT-OT Hybrid Infrastructure Topology & Inspection Boundary"
          subtitle="Click a domain zone to filter persisted alerts below; telemetry pipelines remain strictly isolated to avoid schema conflation."
          action={
            <div className="flex items-center gap-2">
              <StatusBadge
                label={modelStatus.unsw_resnet_dl ? "IT ResNet + AE Ready" : "IT Models Pending"}
                variant="blue"
              />
              <StatusBadge
                label={modelStatus.ton_iot_modbus_autoencoder ? "OT Autoencoders Ready" : "OT Pending"}
                variant="teal"
              />
            </div>
          }
        />
        <div className="p-5">
          <div className="grid grid-cols-1 lg:grid-cols-11 gap-4 items-center">
            {/* IT Zone */}
            <button
              type="button"
              onClick={() => setDomainFilter(domainFilter === "IT" ? "ALL" : "IT")}
              className={`lg:col-span-4 text-left rounded-xl border p-4 transition-all ${
                domainFilter === "IT"
                  ? "border-blue-500/60 bg-blue-500/10"
                  : "border-slate-800 bg-[#0b101b] hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-blue-300 uppercase tracking-wider">
                  Enterprise IT Zone
                </span>
                <StatusBadge label={`${stats.it_alerts ?? 0} Alerts`} variant="blue" />
              </div>
              <div className="mt-3 space-y-2 text-xs">
                <div className="flex items-center justify-between rounded-lg bg-[#090d16] px-3 py-2 border border-slate-800/80">
                  <span className="text-slate-300">UNSW-NB15 Flow Stream</span>
                  <span className="font-mono text-[11px] text-slate-400">42 features</span>
                </div>
                <div className="flex items-center justify-between rounded-lg bg-[#090d16] px-3 py-2 border border-slate-800/80">
                  <span className="text-slate-300">CIC-IDS2017 (Pretrained)</span>
                  <span className="font-mono text-[11px] text-slate-400">78 features</span>
                </div>
              </div>
            </button>

            {/* Connector + Dual-Track Core */}
            <div className="lg:col-span-3 flex flex-col items-center">
              <div className="hidden lg:flex w-full items-center justify-center mb-2">
                <svg viewBox="0 0 220 26" className="w-full h-6" aria-hidden="true">
                  <line x1="8" y1="13" x2="92" y2="13" stroke="#3b82f6" strokeWidth="1.5" strokeDasharray="4 3" />
                  <circle cx="110" cy="13" r="5" fill="#14b8a6" />
                  <line x1="128" y1="13" x2="212" y2="13" stroke="#14b8a6" strokeWidth="1.5" strokeDasharray="4 3" />
                </svg>
              </div>
              <div className="w-full rounded-xl border border-slate-700/80 bg-[#141d2f] p-4 text-center">
                <div className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-blue-500/15 text-blue-400 mb-2">
                  <ShieldCheck className="h-4 w-4" />
                </div>
                <div className="text-xs font-semibold text-slate-100">
                  ResiNet Dual-Track Arbitrator
                </div>
                <div className="mt-1 text-[11px] text-slate-400">
                  Track 1: Supervised Classification
                </div>
                <div className="text-[11px] text-teal-400">
                  Track 2: Zero-Day Anomaly Scoring
                </div>
              </div>
            </div>

            {/* OT Zone */}
            <button
              type="button"
              onClick={() => setDomainFilter(domainFilter === "OT" ? "ALL" : "OT")}
              className={`lg:col-span-4 text-left rounded-xl border p-4 transition-all ${
                domainFilter === "OT"
                  ? "border-teal-500/60 bg-teal-500/10"
                  : "border-slate-800 bg-[#0b101b] hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-teal-300 uppercase tracking-wider">
                  Industrial OT / IIoT Zone
                </span>
                <StatusBadge label={`${stats.ot_alerts ?? 0} Alerts`} variant="teal" />
              </div>
              <div className="mt-3 space-y-2 text-xs">
                <div className="flex items-center justify-between rounded-lg bg-[#090d16] px-3 py-2 border border-slate-800/80">
                  <span className="text-slate-300">CERTH/ITI OT-ICS (OpenPLC)</span>
                  <span className="font-mono text-[11px] text-slate-400">2,084 sessions</span>
                </div>
                <div className="flex items-center justify-between rounded-lg bg-[#090d16] px-3 py-2 border border-slate-800/80">
                  <span className="text-slate-300">ToN_IoT 7 Sensor Streams</span>
                  <span className="font-mono text-[11px] text-slate-400">Unsupervised</span>
                </div>
              </div>
            </button>
          </div>
        </div>
      </Panel>

      {/* Traffic Analysis Controls & Batch CSV Upload */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <Panel className="xl:col-span-2">
          <PanelHeader
            title="Traffic & Telemetry Inference Workbench"
            subtitle="Run real-time model inference on verified IT/OT partitions and inspect known vs unknown classifications."
          />
          <div className="p-5 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Dataset Pipeline
                </label>
                <select
                  value={dataset}
                  onChange={(e) => setDataset(e.target.value)}
                  className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                >
                  <optgroup label="IT Domain">
                    <option value="unsw_nb15">UNSW-NB15 (ResNet + Zero-Day AE)</option>
                    <option value="cicids2017_sample">CIC-IDS2017 (Pretrained RF + iForest)</option>
                  </optgroup>
                  <optgroup label="OT Domain">
                    <option value="ot_ics">CERTH/ITI OT-ICS (D1-D4)</option>
                    <option value="ton_iot_modbus">ToN_IoT Modbus (AE + iForest)</option>
                    <option value="ton_iot_weather">ToN_IoT Weather (AE + iForest)</option>
                    <option value="ton_iot_fridge">ToN_IoT Fridge (AE + iForest)</option>
                    <option value="ton_iot_thermostat">ToN_IoT Thermostat (AE + iForest)</option>
                    <option value="ton_iot_gps_tracker">ToN_IoT GPS Tracker (AE + iForest)</option>
                  </optgroup>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Anomaly Threshold
                </label>
                <select
                  value={thresholdPct}
                  onChange={(e) => setThresholdPct(e.target.value)}
                  className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                >
                  <option value="tau_90">tau_90 (High Sensitivity)</option>
                  <option value="tau_95">tau_95 (Balanced Baseline)</option>
                  <option value="tau_99">tau_99 (Low False Positive)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Evaluation Partition
                </label>
                <select
                  value={partition}
                  onChange={(e) => setPartition(e.target.value)}
                  disabled={dataset !== "unsw_nb15"}
                  className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 disabled:opacity-45 focus:border-blue-500 focus:outline-none"
                >
                  <option value="decontaminated_test">Decontaminated D8</option>
                  <option value="original_test">Original D8</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Sample Batch ({sampleSize} flows)
                </label>
                <input
                  type="range"
                  min={10}
                  max={200}
                  step={10}
                  value={sampleSize}
                  onChange={(e) => setSampleSize(Number(e.target.value))}
                  className="w-full accent-blue-500 mt-2.5"
                />
              </div>
            </div>

            <div className="flex items-center justify-between pt-1">
              <span className="text-[11px] text-slate-400">
                Unknown anomalies are surfaced for triage rather than labeled as confirmed zero-day exploits.
              </span>
              <button
                type="button"
                onClick={handleAnalyze}
                disabled={running}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white transition-colors"
              >
                <Play className="h-3.5 w-3.5" />
                {running ? "Executing Inference..." : "Run Hybrid Analysis"}
              </button>
            </div>
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Custom Flow Batch Upload"
            subtitle="Inspect external CSV captures against trained schemas."
          />
          <form onSubmit={handleUpload} className="p-5 space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Target Schema
              </label>
              <select
                value={uploadDataset}
                onChange={(e) => setUploadDataset(e.target.value)}
                className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              >
                <option value="unsw_nb15">UNSW-NB15 Schema (42 features)</option>
                <option value="cicids2017">CIC-IDS2017 Schema (78 features)</option>
              </select>
            </div>
            <input
              type="file"
              accept=".csv"
              onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
              className="block w-full text-xs text-slate-400 file:mr-3 file:rounded-md file:border file:border-slate-700 file:bg-[#141d2f] file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-200 hover:file:bg-slate-800"
            />
            <button
              type="submit"
              disabled={running || !uploadFile}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-teal-500/40 bg-teal-500/10 hover:bg-teal-500/20 disabled:opacity-45 px-4 py-2 text-xs font-medium text-teal-300 transition-colors"
            >
              <FileUp className="h-3.5 w-3.5" />
              Analyze Uploaded CSV
            </button>
          </form>
        </Panel>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Latest Scan Threat Analytics & Results Table */}
      {analysis && (
        <Panel>
          <PanelHeader
            title={`Detection Analysis: ${analysis.dataset_source}`}
            subtitle={analysis.scientific_disclaimer}
            action={
              <div className="flex flex-wrap gap-2">
                <StatusBadge label={`Benign: ${analysis.benign_count}`} variant="emerald" />
                <StatusBadge label={`Known Attacks: ${analysis.known_attack_count}`} variant="amber" />
                <StatusBadge label={`Unknown Anomalies: ${analysis.unknown_anomaly_count}`} variant="teal" />
              </div>
            }
          />
          <div className="p-5 space-y-5">
            {/* Visual Analytics Breakdown */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-4 space-y-2.5">
                <div className="text-xs font-medium text-slate-300">
                  Category Distribution ({analysis.total_flows} flows)
                </div>
                {[
                  { label: "Benign Traffic", count: analysis.benign_count, color: "bg-emerald-500" },
                  { label: "Known Attack Signatures", count: analysis.known_attack_count, color: "bg-amber-500" },
                  { label: "Unknown Behavioral Anomalies", count: analysis.unknown_anomaly_count, color: "bg-teal-400" },
                ].map((item) => {
                  const pct = analysis.total_flows > 0 ? (item.count / analysis.total_flows) * 100 : 0;
                  return (
                    <div key={item.label} className="space-y-1">
                      <div className="flex justify-between text-[11px]">
                        <span className="text-slate-400">{item.label}</span>
                        <span className="font-mono text-slate-200 tabular-nums">
                          {item.count} ({pct.toFixed(1)}%)
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                        <div className={`h-full ${item.color}`} style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-4 space-y-2.5">
                <div className="text-xs font-medium text-slate-300">Severity Breakdown</div>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 pt-1">
                  {Object.entries(analysis.severity_breakdown).map(([sev, cnt]) => (
                    <div
                      key={sev}
                      className="rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2"
                    >
                      <div className="text-[10px] font-mono uppercase text-slate-400">{sev}</div>
                      <div className="mt-0.5 font-mono text-lg font-semibold text-slate-100 tabular-nums">
                        {cnt}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="overflow-x-auto max-h-80 rounded-xl border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0b101b] text-slate-400 sticky top-0 border-b border-slate-800">
                  <tr>
                    <th className="px-3.5 py-2.5 font-medium">Flow ID</th>
                    <th className="px-3.5 py-2.5 font-medium">Detection Category</th>
                    <th className="px-3.5 py-2.5 font-medium">Predicted Class</th>
                    <th className="px-3.5 py-2.5 font-medium">Ground Truth / Meta</th>
                    <th className="px-3.5 py-2.5 font-medium">Confidence</th>
                    <th className="px-3.5 py-2.5 font-medium">Anomaly / Threshold</th>
                    <th className="px-3.5 py-2.5 font-medium">Severity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {analysis.results.slice(0, 60).map((row) => (
                    <tr key={row.flow_id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="px-3.5 py-2.5 font-mono text-slate-300">{row.flow_id}</td>
                      <td className="px-3.5 py-2.5">
                        {row.detection_category === "KNOWN_ATTACK" ? (
                          <span className="inline-flex items-center gap-1.5 text-amber-300 font-medium">
                            <ShieldAlert className="h-3.5 w-3.5" /> Known Attack
                          </span>
                        ) : row.detection_category === "UNKNOWN_ANOMALY" ? (
                          <span className="inline-flex items-center gap-1.5 text-teal-300 font-medium">
                            <AlertTriangle className="h-3.5 w-3.5" /> Unknown Anomaly
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" /> Benign
                          </span>
                        )}
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-200">{row.predicted_class}</td>
                      <td className="px-3.5 py-2.5 text-slate-400">{row.ground_truth_label || "N/A"}</td>
                      <td className="px-3.5 py-2.5 font-mono tabular-nums">
                        {row.confidence_score.toFixed(1)}%
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-slate-300 tabular-nums">
                        {row.anomaly_score.toFixed(4)}{" "}
                        <span className="text-slate-500">/ {row.anomaly_threshold.toFixed(4)}</span>
                      </td>
                      <td className="px-3.5 py-2.5">
                        <StatusBadge
                          label={row.threat_severity}
                          variant={
                            row.threat_severity === "CRITICAL"
                              ? "rose"
                              : row.threat_severity === "HIGH"
                              ? "amber"
                              : row.threat_severity === "MEDIUM"
                              ? "teal"
                              : "emerald"
                          }
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </Panel>
      )}

      {/* Empirical Model Comparison Charts & Benchmark Ledger */}
      <div className="grid grid-cols-1 xl:grid-cols-5 gap-5">
        <Panel className="xl:col-span-2">
          <PanelHeader
            title="UNSW-NB15 Decontaminated D8 Comparison"
            subtitle="Empirical comparison of PyTorch DL models vs ML baselines (73,791 decontaminated flows)."
          />
          <div className="p-5 space-y-4">
            {unswBenchmarks.map((b) => {
              const f1Pct = (b.macro_f1 ?? 0) * 100;
              const aucPct = (b.roc_auc ?? 0) * 100;
              return (
                <div key={b.benchmark_id} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-200 truncate">{b.model_name}</span>
                    <StatusBadge
                      label={b.is_pretrained_reuse ? "ML Baseline" : "PyTorch DL"}
                      variant={b.is_pretrained_reuse ? "slate" : "blue"}
                    />
                  </div>
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 text-[11px]">
                      <span className="w-16 text-slate-400">Macro F1</span>
                      <div className="flex-1 h-2 rounded-full bg-slate-800 overflow-hidden">
                        <div className="h-full bg-blue-500 rounded-full" style={{ width: `${f1Pct}%` }} />
                      </div>
                      <span className="w-14 text-right font-mono text-slate-200 tabular-nums">
                        {f1Pct.toFixed(2)}%
                      </span>
                    </div>
                    <div className="flex items-center gap-2 text-[11px]">
                      <span className="w-16 text-slate-400">ROC-AUC</span>
                      <div className="flex-1 h-2 rounded-full bg-slate-800 overflow-hidden">
                        <div className="h-full bg-teal-400 rounded-full" style={{ width: `${aucPct}%` }} />
                      </div>
                      <span className="w-14 text-right font-mono text-slate-200 tabular-nums">
                        {(b.roc_auc ?? 0).toFixed(4)}
                      </span>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>

        <Panel className="xl:col-span-3">
          <PanelHeader
            title="Verified Model Benchmark Registry"
            subtitle="Clear demarcation between newly executed PyTorch DL experiments and reused Phase B benchmarks."
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0b101b] text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Dataset &amp; Partition</th>
                  <th className="px-4 py-2.5 font-medium">Model</th>
                  <th className="px-4 py-2.5 font-medium">Origin</th>
                  <th className="px-4 py-2.5 font-medium">Accuracy</th>
                  <th className="px-4 py-2.5 font-medium">Macro F1</th>
                  <th className="px-4 py-2.5 font-medium">ROC-AUC</th>
                  <th className="px-4 py-2.5 font-medium">FPR / FNR</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {benchmarks.map((b) => (
                  <tr key={b.benchmark_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5">
                      <div className="font-medium text-slate-200">{b.dataset_name}</div>
                      <div className="text-[11px] text-slate-500">{b.dataset_partition}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-blue-300">{b.model_name}</td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        label={b.is_pretrained_reuse ? "Pretrained Reuse" : "New PyTorch DL"}
                        variant={b.is_pretrained_reuse ? "slate" : "teal"}
                      />
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">
                      {b.accuracy !== null ? `${(b.accuracy * 100).toFixed(2)}%` : "—"}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">
                      {b.macro_f1 !== null ? `${(b.macro_f1 * 100).toFixed(2)}%` : "—"}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">
                      {b.roc_auc !== null ? b.roc_auc.toFixed(4) : "—"}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-400 tabular-nums">
                      {b.fpr !== null ? `${(b.fpr * 100).toFixed(2)}%` : "—"} /{" "}
                      {b.fnr !== null ? `${(b.fnr * 100).toFixed(2)}%` : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      {/* Persistent MySQL Alerts Feed */}
      <Panel>
        <PanelHeader
          title="Recent Intrusion Detection Alerts"
          subtitle="Live relational alert feed persisted in resinet_detection_alerts."
          action={
            <div className="flex gap-1.5">
              {["ALL", "IT", "OT"].map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setDomainFilter(d)}
                  className={`px-3 py-1 rounded-md text-xs font-medium border transition-colors ${
                    domainFilter === d
                      ? "border-blue-500/40 bg-blue-500/15 text-blue-300"
                      : "border-slate-800 bg-[#090d16] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {d}
                </button>
              ))}
            </div>
          }
        />
        <div className="overflow-x-auto max-h-64">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#0b101b] text-slate-400 sticky top-0 border-b border-slate-800">
              <tr>
                <th className="px-4 py-2.5 font-medium">Timestamp</th>
                <th className="px-4 py-2.5 font-medium">Domain</th>
                <th className="px-4 py-2.5 font-medium">Dataset</th>
                <th className="px-4 py-2.5 font-medium">Category</th>
                <th className="px-4 py-2.5 font-medium">Classification</th>
                <th className="px-4 py-2.5 font-medium">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                    No alerts persisted for this filter yet.
                  </td>
                </tr>
              ) : (
                alerts.map((a) => (
                  <tr key={a.alert_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 font-mono text-slate-400 tabular-nums">
                      {new Date(a.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge label={a.domain} variant={a.domain === "IT" ? "blue" : "teal"} />
                    </td>
                    <td className="px-4 py-2.5 text-slate-300">{a.dataset_source}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">{a.detection_category}</td>
                    <td className="px-4 py-2.5 text-slate-200">{a.predicted_class}</td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        label={a.threat_severity}
                        variant={
                          a.threat_severity === "CRITICAL"
                            ? "rose"
                            : a.threat_severity === "HIGH"
                            ? "amber"
                            : "teal"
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
