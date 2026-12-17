"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Factory,
  FileSpreadsheet,
  FileUp,
  Monitor,
  Play,
  Search,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import {
  AlertRecord,
  DetectionBatchResponse,
  FlowPredictionItem,
  UserProfile,
} from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatusBadge,
  StatusBanner,
} from "@/components/ui/Primitives";

interface ProtectionSectionProps {
  token: string;
  user: UserProfile;
}

interface UploadHistoryItem {
  id: string;
  report_id?: string | null;
  filename: string;
  uploadedAt: string;
  status: "COMPLETED" | "FAILED";
  domain?: string;
  totalAnalyzed?: number;
  suspiciousCount?: number;
  errorMessage?: string;
  result?: DetectionBatchResponse;
}

const DATASET_TYPE_OPTIONS = [
  { value: "auto", label: "Auto-Detect Dataset Format" },
  { value: "unsw_nb15", label: "IT — UNSW-NB15 Flow Features" },
  { value: "cicids2017", label: "IT — CIC-IDS2017 Flow Features" },
  { value: "ot_ics", label: "OT — CERTH/ITI OT-ICS (SCADA/Modbus)" },
  { value: "ton_iot_modbus", label: "OT — ToN_IoT Modbus" },
  { value: "ton_iot_fridge", label: "OT — ToN_IoT Fridge" },
  { value: "ton_iot_thermostat", label: "OT — ToN_IoT Thermostat" },
  { value: "ton_iot_weather", label: "OT — ToN_IoT Weather" },
  { value: "ton_iot_garage_door", label: "OT — ToN_IoT Garage Door" },
  { value: "ton_iot_gps_tracker", label: "OT — ToN_IoT GPS Tracker" },
  { value: "ton_iot_motion_light", label: "OT — ToN_IoT Motion Light" },
];

const RECORDS_PER_PAGE = 50;

const formatBytes = (bytes?: number | null) => {
  if (bytes === null || bytes === undefined) return "N/A";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
};

const detectionMethodLabel = (method?: string | null) => {
  if (method === "LABELLED_CLASSIFICATION") return "Supervised Classification";
  if (method === "UNSUPERVISED_ANOMALY") return "Unsupervised Anomaly Detection";
  return "Hybrid Dual-Track (Supervised + Anomaly)";
};

const recordStatusLabel = (item: FlowPredictionItem, method?: string | null) => {
  if (item.detection_category === "BENIGN") return "Normal";
  if (item.detection_category === "KNOWN_ATTACK") return "Supervised Malicious";
  if (method === "UNSUPERVISED_ANOMALY") return "Unsupervised Anomaly";
  return "Suspicious Anomaly";
};

function resolveRecordFeatures(
  item: FlowPredictionItem,
  featureNames?: string[]
): Record<string, string | number | boolean | null> | null {
  if (item.record_features) return item.record_features;
  if (item.record_values && featureNames && featureNames.length === item.record_values.length) {
    const out: Record<string, string | number | boolean | null> = {};
    for (let i = 0; i < featureNames.length; i++) {
      out[featureNames[i]] = item.record_values[i];
    }
    return out;
  }
  return null;
}

export default function ProtectionSection({ token, user }: ProtectionSectionProps) {
  const canAnalyze = user.permissions.includes("ids:analyze");

  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [summary, setSummary] = useState<Record<string, number>>({});
  const [modelStatus, setModelStatus] = useState<Record<string, boolean>>({});
  const [domainFilter, setDomainFilter] = useState<"ALL" | "IT" | "OT">("ALL");

  // Independent benchmark states so IT and OT buttons never interfere with each other
  const [scanningIt, setScanningIt] = useState(false);
  const [scanningOt, setScanningOt] = useState(false);
  const [itBenchmarkResult, setItBenchmarkResult] = useState<DetectionBatchResponse | null>(null);
  const [otBenchmarkResult, setOtBenchmarkResult] = useState<DetectionBatchResponse | null>(null);

  // CSV upload state
  const [uploadingCsv, setUploadingCsv] = useState(false);
  const [selectedDatasetType, setSelectedDatasetType] = useState("auto");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [activeBatch, setActiveBatch] = useState<DetectionBatchResponse | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [needsManualSelection, setNeedsManualSelection] = useState(false);
  const [uploadHistory, setUploadHistory] = useState<UploadHistoryItem[]>([]);
  const [actionError, setActionError] = useState<string | null>(null);
  const [openingReportKey, setOpeningReportKey] = useState<string | null>(null);

  // Interactive Table & Investigation State
  const [showFeaturesTable, setShowFeaturesTable] = useState(false);
  const [recordFilter, setRecordFilter] = useState<
    "ALL" | "FLAGGED" | "KNOWN_ATTACK" | "UNKNOWN_ANOMALY" | "BENIGN"
  >("ALL");
  const [recordSearch, setRecordSearch] = useState("");
  const [sortBy, setSortBy] = useState<"row" | "severity" | "score">("row");
  const [currentPage, setCurrentPage] = useState(1);
  const [selectedRecordIdx, setSelectedRecordIdx] = useState<number | null>(null);
  const [featureSearch, setFeatureSearch] = useState("");
  const reportRef = useRef<HTMLDivElement | null>(null);
  const investigationRef = useRef<HTMLDivElement | null>(null);

  const loadAlerts = async (filter: string = domainFilter) => {
    try {
      const alertsRes = await apiRequest<AlertRecord[]>(
        `/api/detection/alerts?limit=60&domain=${filter}`,
        {},
        token
      );
      setAlerts(alertsRes);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to load security alerts.");
    }
  };

  const loadStats = async () => {
    try {
      const statsRes = await apiRequest<{
        alert_summary: Record<string, number>;
        model_status: Record<string, boolean>;
      }>("/api/detection/stats", {}, token);
      setSummary(statsRes.alert_summary || {});
      setModelStatus(statsRes.model_status || {});
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to load protection statistics.");
    }
  };

  // On initial load / browser refresh, restore persisted results WITHOUT running any new scan
  useEffect(() => {
    let active = true;
    const initLoad = async () => {
      try {
        const [alertsRes, statsRes, latestRes] = await Promise.all([
          apiRequest<AlertRecord[]>(`/api/detection/alerts?limit=60&domain=${domainFilter}`, {}, token),
          apiRequest<{
            alert_summary: Record<string, number>;
            model_status: Record<string, boolean>;
          }>("/api/detection/stats", {}, token),
          apiRequest<{
            latest_upload: DetectionBatchResponse | null;
            latest_it_benchmark: DetectionBatchResponse | null;
            latest_ot_benchmark: DetectionBatchResponse | null;
            active_key: string | null;
            upload_history: UploadHistoryItem[];
          }>("/api/detection/latest?compact=true", {}, token),
        ]);
        if (!active) return;
        setAlerts(alertsRes);
        setSummary(statsRes.alert_summary || {});
        setModelStatus(statsRes.model_status || {});
        if (latestRes.latest_it_benchmark) setItBenchmarkResult(latestRes.latest_it_benchmark);
        if (latestRes.latest_ot_benchmark) setOtBenchmarkResult(latestRes.latest_ot_benchmark);
        if (latestRes.upload_history) setUploadHistory(latestRes.upload_history);

        if (latestRes.active_key === "upload" && latestRes.latest_upload) {
          resetViewForNewBatch(latestRes.latest_upload);
        } else if (latestRes.active_key === "it_benchmark" && latestRes.latest_it_benchmark) {
          resetViewForNewBatch(latestRes.latest_it_benchmark);
        } else if (latestRes.active_key === "ot_benchmark" && latestRes.latest_ot_benchmark) {
          resetViewForNewBatch(latestRes.latest_ot_benchmark);
        } else if (latestRes.latest_upload) {
          resetViewForNewBatch(latestRes.latest_upload);
        }
      } catch (err) {
        if (active) {
          setActionError(err instanceof Error ? err.message : "Unable to load protection status.");
        }
      }
    };
    initLoad();
    return () => {
      active = false;
    };
  }, [token]);

  const handleDomainFilterChange = async (f: "ALL" | "IT" | "OT") => {
    setDomainFilter(f);
    await loadAlerts(f);
  };

  const resetViewForNewBatch = (res: DetectionBatchResponse) => {
    setActiveBatch(res);
    setSelectedRecordIdx(null);
    setRecordFilter("ALL");
    setRecordSearch("");
    setSortBy("row");
    setCurrentPage(1);
    setFeatureSearch("");
    setShowFeaturesTable(false);
  };

  const runItBenchmarkScan = async () => {
    setActionError(null);
    setScanningIt(true);
    try {
      const res = await apiRequest<DetectionBatchResponse>(
        "/api/detection/analyze",
        {
          method: "POST",
          body: JSON.stringify({
            dataset: "unsw_nb15",
            sample_size: 100,
            anomaly_threshold_percentile: "tau_95",
          }),
        },
        token
      );
      setItBenchmarkResult(res);
      resetViewForNewBatch(res);
      await Promise.all([loadStats(), loadAlerts(domainFilter)]);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "IT benchmark scan failed.");
    } finally {
      setScanningIt(false);
    }
  };

  const runOtBenchmarkScan = async () => {
    setActionError(null);
    setScanningOt(true);
    try {
      const res = await apiRequest<DetectionBatchResponse>(
        "/api/detection/analyze",
        {
          method: "POST",
          body: JSON.stringify({
            dataset: "ton_iot_modbus",
            sample_size: 100,
            anomaly_threshold_percentile: "tau_95",
          }),
        },
        token
      );
      setOtBenchmarkResult(res);
      resetViewForNewBatch(res);
      await Promise.all([loadStats(), loadAlerts(domainFilter)]);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "OT benchmark scan failed.");
    } finally {
      setScanningOt(false);
    }
  };

  const handleCsvUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setUploadError("Please select a .csv file before uploading.");
      return;
    }

    const activeFilename = selectedFile.name;
    setUploadError(null);
    setActionError(null);
    setNeedsManualSelection(false);
    setActiveBatch(null);
    setSelectedRecordIdx(null);
    setUploadingCsv(true);

    try {
      const fd = new FormData();
      fd.append("file", selectedFile);
      fd.append("dataset_type", selectedDatasetType);
      fd.append("threshold_percentile", "tau_95");

      const res = await apiRequest<DetectionBatchResponse>(
        "/api/detection/upload-csv",
        { method: "POST", body: fd },
        token
      );

      resetViewForNewBatch(res);
      setUploadHistory((prev) => [
        {
          id: `${Date.now()}-${activeFilename}`,
          report_id: res.report_id,
          filename: res.filename || activeFilename,
          uploadedAt: new Date().toLocaleTimeString(),
          status: "COMPLETED",
          domain: res.domain,
          totalAnalyzed: res.total_flows,
          suspiciousCount: res.known_attack_count + res.unknown_anomaly_count,
          result: res,
        },
        ...prev.slice(0, 7),
      ]);
      setSelectedFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      await Promise.all([loadStats(), loadAlerts(domainFilter)]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "CSV analysis failed.";
      setUploadError(msg);
      if (msg.toLowerCase().includes("ambiguous") || msg.toLowerCase().includes("select")) {
        setNeedsManualSelection(true);
      }
      setUploadHistory((prev) => [
        {
          id: `${Date.now()}-${activeFilename}`,
          filename: activeFilename,
          uploadedAt: new Date().toLocaleTimeString(),
          status: "FAILED",
          errorMessage: msg,
        },
        ...prev.slice(0, 7),
      ]);
    } finally {
      setUploadingCsv(false);
    }
  };

  const scrollToRef = (ref: React.RefObject<HTMLDivElement | null>) => {
    setTimeout(() => {
      ref.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 80);
  };

  const openRecordInvestigation = (indexInResults: number) => {
    setActionError(null);
    setSelectedRecordIdx(indexInResults);
    setFeatureSearch("");
    scrollToRef(investigationRef);
  };

  const inspectBatchScan = async (batch: DetectionBatchResponse | null, label: string) => {
    setActionError(null);
    if (!batch) {
      setActionError(`No individual records are available to inspect for ${label}.`);
      return;
    }
    let targetBatch = batch;
    if ((!targetBatch.results || targetBatch.results.length === 0) && targetBatch.report_id) {
      try {
        targetBatch = await apiRequest<DetectionBatchResponse>(
          `/api/detection/reports/${encodeURIComponent(targetBatch.report_id)}`,
          {},
          token
        );
      } catch (err) {
        setActionError(
          err instanceof Error
            ? err.message
            : `No individual records are available to inspect for ${label}.`
        );
        return;
      }
    }
    if (!targetBatch.results || targetBatch.results.length === 0) {
      setActionError(`No individual records are available to inspect for ${label}.`);
      return;
    }
    resetViewForNewBatch(targetBatch);
    const firstFlaggedIdx = targetBatch.results.findIndex((r) => r.detection_category !== "BENIGN");
    const targetIdx = firstFlaggedIdx >= 0 ? firstFlaggedIdx : 0;
    setSelectedRecordIdx(targetIdx);
    scrollToRef(investigationRef);
  };

  const openAnalysisReport = async (opts: {
    key: string;
    reportId?: string | null;
    fallbackBatch?: DetectionBatchResponse | null;
    label: string;
  }) => {
    setActionError(null);
    setUploadError(null);

    if (opts.reportId) {
      setOpeningReportKey(opts.key);
      try {
        const fetched = await apiRequest<DetectionBatchResponse>(
          `/api/detection/reports/${encodeURIComponent(opts.reportId)}`,
          {},
          token
        );
        resetViewForNewBatch(fetched);
        scrollToRef(reportRef);
        return;
      } catch (err) {
        if (opts.fallbackBatch) {
          resetViewForNewBatch(opts.fallbackBatch);
          scrollToRef(reportRef);
          return;
        }
        setActionError(
          err instanceof Error
            ? err.message
            : `The detailed report for "${opts.label}" is not available.`
        );
        return;
      } finally {
        setOpeningReportKey(null);
      }
    }

    if (opts.fallbackBatch) {
      resetViewForNewBatch(opts.fallbackBatch);
      scrollToRef(reportRef);
      return;
    }

    setActionError(
      `The detailed report for "${opts.label}" is not available in server storage. Re-upload or re-run the scan to view its full report.`
    );
  };

  const criticalCount = summary.critical_count || 0;
  const itOnline = Boolean(modelStatus.unsw_resnet_dl && modelStatus.unsw_zeroday_autoencoder);
  const otOnline = Boolean(modelStatus.ot_ics_rf && modelStatus.ton_iot_modbus_autoencoder);

  const overallBanner = (() => {
    if (activeBatch) {
      const susp = activeBatch.known_attack_count + activeBatch.unknown_anomaly_count;
      const hasCritical = (activeBatch.severity_breakdown?.CRITICAL || 0) > 0;
      if (susp > 0) {
        return {
          tone: (hasCritical ? "critical" : "warn") as "critical" | "warn",
          title: hasCritical
            ? `Critical Threats Detected — ${activeBatch.filename || activeBatch.dataset_source}`
            : `Suspicious Activity Detected — ${activeBatch.filename || activeBatch.dataset_source}`,
          message: `${susp} flagged out of ${activeBatch.total_flows} analysed records (${activeBatch.benign_count} normal).`,
        };
      }
      return {
        tone: "safe" as const,
        title: `Analysis Clean — ${activeBatch.filename || activeBatch.dataset_source}`,
        message: `All ${activeBatch.total_flows} analysed records matched normal behaviour.`,
      };
    }
    if (criticalCount > 0) {
      return {
        tone: "warn" as const,
        title: "IT-OT Protection Active — Historical Critical Alerts Logged",
        message: `${criticalCount} critical alert(s) logged across IT and OT traffic.`,
      };
    }
    return {
      tone: "safe" as const,
      title: "IT-OT Protection Active",
      message: "Both IT and OT intrusion detection pipelines are online.",
    };
  })();

  const severityVariant = (sev: string) => {
    if (sev === "CRITICAL") return "rose" as const;
    if (sev === "HIGH" || sev === "MEDIUM") return "amber" as const;
    if (sev === "LOW") return "blue" as const;
    return "emerald" as const;
  };

  const severityWeight = (sev: string) => {
    if (sev === "CRITICAL") return 4;
    if (sev === "HIGH") return 3;
    if (sev === "MEDIUM") return 2;
    if (sev === "LOW") return 1;
    return 0;
  };

  const categoryLabel = (cat: string) => {
    if (cat === "KNOWN_ATTACK") return "Known Threat";
    if (cat === "UNKNOWN_ANOMALY") return "Unusual Activity";
    return "Normal";
  };

  // Search, Filter, Sort across ALL analysed records (no 40-row or 150-row cap)
  const indexedFilteredRecords = useMemo(() => {
    if (!activeBatch) return [];
    const q = recordSearch.trim().toLowerCase();
    const list = activeBatch.results
      .map((item, idx) => ({ item, idx }))
      .filter(({ item, idx }) => {
        if (recordFilter === "FLAGGED" && item.detection_category === "BENIGN") return false;
        if (recordFilter === "KNOWN_ATTACK" && item.detection_category !== "KNOWN_ATTACK") return false;
        if (recordFilter === "UNKNOWN_ANOMALY" && item.detection_category !== "UNKNOWN_ANOMALY") return false;
        if (recordFilter === "BENIGN" && item.detection_category !== "BENIGN") return false;
        if (!q) return true;
        const rowStr = String(item.row_number ?? idx + 1).toLowerCase();
        return (
          rowStr.includes(q) ||
          item.predicted_class.toLowerCase().includes(q) ||
          (item.explanation || "").toLowerCase().includes(q)
        );
      });

    if (sortBy === "severity") {
      list.sort(
        (a, b) =>
          severityWeight(b.item.threat_severity) - severityWeight(a.item.threat_severity) ||
          (a.item.row_number ?? a.idx) - (b.item.row_number ?? b.idx)
      );
    } else if (sortBy === "score") {
      list.sort((a, b) => b.item.anomaly_score - a.item.anomaly_score);
    }
    return list;
  }, [activeBatch, recordFilter, recordSearch, sortBy]);

  const totalPages = Math.max(1, Math.ceil(indexedFilteredRecords.length / RECORDS_PER_PAGE));
  const safePage = Math.min(currentPage, totalPages);
  const pagedRecords = useMemo(() => {
    const start = (safePage - 1) * RECORDS_PER_PAGE;
    return indexedFilteredRecords.slice(start, start + RECORDS_PER_PAGE);
  }, [indexedFilteredRecords, safePage]);

  const flaggedIndices = useMemo(() => {
    if (!activeBatch) return [];
    return activeBatch.results
      .map((it, idx) => (it.detection_category !== "BENIGN" ? idx : -1))
      .filter((idx) => idx !== -1);
  }, [activeBatch]);

  const selectedRecord =
    activeBatch && selectedRecordIdx !== null
      ? activeBatch.results[selectedRecordIdx] || null
      : null;

  const selectedRecordFeatures = useMemo(() => {
    if (!selectedRecord || !activeBatch) return null;
    return resolveRecordFeatures(selectedRecord, activeBatch.feature_names);
  }, [selectedRecord, activeBatch]);

  const flaggedPos =
    selectedRecordIdx !== null ? flaggedIndices.indexOf(selectedRecordIdx) : -1;

  const profile = activeBatch?.dataset_profile;
  const suspiciousTotal = activeBatch
    ? activeBatch.known_attack_count + activeBatch.unknown_anomaly_count
    : 0;

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="Objective 01 · Hybrid Threat Defense"
        title="IT-OT Protection"
      />

      {actionError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {actionError}
        </div>
      )}

      <StatusBanner
        tone={overallBanner.tone}
        title={overallBanner.title}
        message={overallBanner.message}
      />

      {/* Independent IT vs OT Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <Panel className="p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="h-10 w-10 rounded-lg bg-blue-500/15 border border-blue-500/30 flex items-center justify-center text-blue-400">
                <Monitor className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-slate-100">IT Infrastructure</h3>
                <p className="text-xs text-slate-400">UNSW-NB15 &amp; CIC-IDS2017</p>
              </div>
            </div>
            <StatusBadge label={itOnline ? "Active" : "Loading"} variant={itOnline ? "emerald" : "amber"} />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">IT Alerts</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-100">
                {summary.it_alerts ?? 0}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">IT Critical</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-rose-400">
                {summary.it_critical_count ?? 0}
              </div>
            </div>
          </div>

          {itBenchmarkResult && (
            <div className="rounded-lg border border-blue-500/25 bg-blue-500/5 px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-300">
                Last IT Scan: <strong>{itBenchmarkResult.benign_count}</strong> normal ·{" "}
                <strong className="text-rose-300">
                  {itBenchmarkResult.known_attack_count + itBenchmarkResult.unknown_anomaly_count}
                </strong>{" "}
                flagged ({itBenchmarkResult.total_flows} rows)
              </span>
              <div className="flex items-center gap-3 shrink-0">
                <button
                  type="button"
                  disabled={openingReportKey === "it-benchmark"}
                  onClick={() =>
                    openAnalysisReport({
                      key: "it-benchmark",
                      reportId: itBenchmarkResult.report_id,
                      fallbackBatch: itBenchmarkResult,
                      label: itBenchmarkResult.filename || itBenchmarkResult.dataset_source,
                    })
                  }
                  className="text-slate-200 hover:text-white font-medium disabled:opacity-60"
                >
                  {openingReportKey === "it-benchmark" ? "Opening..." : "Open Report"}
                </button>
                <button
                  type="button"
                  onClick={() => inspectBatchScan(itBenchmarkResult, "Last IT Benchmark Scan")}
                  className="text-blue-400 hover:text-blue-300 font-semibold"
                >
                  Inspect
                </button>
              </div>
            </div>
          )}

          {canAnalyze && (
            <button
              type="button"
              disabled={scanningIt}
              onClick={runItBenchmarkScan}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 px-4 py-2.5 text-xs font-semibold text-white transition-colors"
            >
              <Play className="h-3.5 w-3.5" />
              {scanningIt ? "Scanning IT Benchmark..." : "Scan IT Benchmark Sample"}
            </button>
          )}
        </Panel>

        <Panel className="p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="h-10 w-10 rounded-lg bg-teal-500/15 border border-teal-500/30 flex items-center justify-center text-teal-400">
                <Factory className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-slate-100">OT Infrastructure</h3>
                <p className="text-xs text-slate-400">OT-ICS &amp; ToN_IoT Telemetry</p>
              </div>
            </div>
            <StatusBadge label={otOnline ? "Active" : "Loading"} variant={otOnline ? "emerald" : "amber"} />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">OT Alerts</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-100">
                {summary.ot_alerts ?? 0}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">OT Critical</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-amber-400">
                {summary.ot_critical_count ?? 0}
              </div>
            </div>
          </div>

          {otBenchmarkResult && (
            <div className="rounded-lg border border-teal-500/25 bg-teal-500/5 px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-300">
                Last OT Scan: <strong>{otBenchmarkResult.benign_count}</strong> normal ·{" "}
                <strong className="text-amber-300">
                  {otBenchmarkResult.known_attack_count + otBenchmarkResult.unknown_anomaly_count}
                </strong>{" "}
                flagged ({otBenchmarkResult.total_flows} rows)
              </span>
              <div className="flex items-center gap-3 shrink-0">
                <button
                  type="button"
                  disabled={openingReportKey === "ot-benchmark"}
                  onClick={() =>
                    openAnalysisReport({
                      key: "ot-benchmark",
                      reportId: otBenchmarkResult.report_id,
                      fallbackBatch: otBenchmarkResult,
                      label: otBenchmarkResult.filename || otBenchmarkResult.dataset_source,
                    })
                  }
                  className="text-slate-200 hover:text-white font-medium disabled:opacity-60"
                >
                  {openingReportKey === "ot-benchmark" ? "Opening..." : "Open Report"}
                </button>
                <button
                  type="button"
                  onClick={() => inspectBatchScan(otBenchmarkResult, "Last OT Benchmark Scan")}
                  className="text-teal-400 hover:text-teal-300 font-semibold"
                >
                  Inspect
                </button>
              </div>
            </div>
          )}

          {canAnalyze && (
            <button
              type="button"
              disabled={scanningOt}
              onClick={runOtBenchmarkScan}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-teal-500/40 bg-teal-500/15 hover:bg-teal-500/25 disabled:opacity-60 px-4 py-2.5 text-xs font-semibold text-teal-200 transition-colors"
            >
              <Play className="h-3.5 w-3.5" />
              {scanningOt ? "Scanning OT Benchmark..." : "Scan OT Benchmark Sample"}
            </button>
          )}
        </Panel>
      </div>

      {/* Dynamic CSV Upload Panel */}
      {canAnalyze && (
        <Panel>
          <PanelHeader
            title="Dynamic CSV Upload & Analysis"
            subtitle="All valid rows in the uploaded IT or OT CSV file are processed with batched ML/DL inference."
            action={
              <StatusBadge
                label={uploadingCsv ? "Analysing File..." : "Full-File Inference"}
                variant={uploadingCsv ? "amber" : "blue"}
              />
            }
          />
          <form onSubmit={handleCsvUpload} className="p-5 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
              <div className="md:col-span-5">
                <label htmlFor="csv-file-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                  CSV File
                </label>
                <input
                  id="csv-file-input"
                  ref={fileInputRef}
                  type="file"
                  accept=".csv"
                  onChange={(e) => {
                    setSelectedFile(e.target.files?.[0] || null);
                    setUploadError(null);
                  }}
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-xs text-slate-300 file:mr-3 file:rounded-md file:border-0 file:bg-blue-600 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-white hover:file:bg-blue-500"
                />
              </div>

              <div className="md:col-span-5">
                <label htmlFor="csv-dataset-type" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Dataset Format
                </label>
                <select
                  id="csv-dataset-type"
                  value={selectedDatasetType}
                  onChange={(e) => {
                    setSelectedDatasetType(e.target.value);
                    setNeedsManualSelection(false);
                  }}
                  className={`w-full rounded-lg border bg-[#090d16] px-3 py-2.5 text-xs text-slate-200 ${
                    needsManualSelection ? "border-amber-500" : "border-slate-800"
                  }`}
                >
                  {DATASET_TYPE_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="md:col-span-2">
                <button
                  type="submit"
                  disabled={uploadingCsv || !selectedFile}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 px-4 py-2.5 text-xs font-semibold text-white transition-colors"
                >
                  <FileUp className="h-4 w-4" />
                  {uploadingCsv ? "Analysing..." : "Upload CSV"}
                </button>
              </div>
            </div>

            {selectedFile && !uploadingCsv && (
              <div className="text-xs text-slate-400">
                Selected: <strong className="text-slate-200">{selectedFile.name}</strong> ({formatBytes(selectedFile.size)})
              </div>
            )}

            {uploadingCsv && (
              <div className="rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-2.5 text-xs text-blue-200">
                Validating schema and running batched inference on all records in{" "}
                <strong>{selectedFile?.name}</strong>...
              </div>
            )}

            {uploadError && (
              <div
                role="alert"
                className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-300 space-y-1"
              >
                <div className="font-semibold">Unable to analyse uploaded file</div>
                <p>{uploadError}</p>
              </div>
            )}
          </form>

          {uploadHistory.length > 0 && (
            <div className="border-t border-slate-800/80 px-5 py-3.5 bg-[#0b101b]">
              <div className="text-xs font-semibold text-slate-300 mb-2">Session Upload History</div>
              {actionError && (
                <div className="mb-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                  {actionError}
                </div>
              )}
              <div className="space-y-1.5">
                {uploadHistory.map((item) => (
                  <div
                    key={item.id}
                    className="rounded-lg border border-slate-800 bg-[#0f1624] px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <span className="font-medium text-slate-100">{item.filename}</span>
                      <span className="ml-2 text-slate-400">
                        {item.status === "COMPLETED"
                          ? `${item.domain} · ${item.totalAnalyzed} rows · ${item.suspiciousCount} flagged`
                          : item.errorMessage}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge
                        label={item.status}
                        variant={item.status === "COMPLETED" ? "emerald" : "rose"}
                      />
                      {item.status === "COMPLETED" && (
                        <button
                          type="button"
                          disabled={openingReportKey === item.id}
                          onClick={() =>
                            openAnalysisReport({
                              key: item.id,
                              reportId: item.report_id,
                              fallbackBatch: item.result,
                              label: item.filename,
                            })
                          }
                          className="text-xs font-semibold text-blue-400 hover:text-blue-300 disabled:opacity-60"
                        >
                          {openingReportKey === item.id ? "Opening..." : "Open Report"}
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Panel>
      )}

      {/* =====================================================================
          DETAILED ANALYSIS REPORT (Dataset Overview, Stats, Distribution,
          Record-Level Analysis & Interactive Investigation Details)
          ===================================================================== */}
      {activeBatch && (
        <div ref={reportRef} className="space-y-6">
          {/* Dataset Overview & Overall Detection Results */}
          <Panel>
            <PanelHeader
              title="Dataset Overview & Overall Detection Results"
              subtitle={`${activeBatch.filename || activeBatch.dataset_source} · ${detectionMethodLabel(activeBatch.detection_method)}`}
              action={
                <div className="flex flex-wrap gap-2">
                  <StatusBadge label={`${activeBatch.domain} Domain`} variant="blue" />
                  <StatusBadge label={activeBatch.processing_status || "COMPLETED"} variant="emerald" />
                </div>
              }
            />
            <div className="p-5 space-y-5">
              {activeBatch.skipped_reasons && activeBatch.skipped_reasons.length > 0 && (
                <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 space-y-1">
                  <div className="font-semibold">
                    Skipped {profile?.records_skipped || activeBatch.skipped_reasons.length} invalid record(s):
                  </div>
                  <ul className="list-disc pl-5 space-y-0.5 text-amber-300/90">
                    {activeBatch.skipped_reasons.map((r, idx) => (
                      <li key={idx}>{r}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
                <div className="rounded-xl border border-slate-800 bg-[#090d16] p-4">
                  <div className="text-xs text-slate-400">Records Analysed</div>
                  <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-blue-400">
                    {activeBatch.total_flows}
                  </div>
                </div>
                <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-4">
                  <div className="text-xs text-emerald-300">Normal Records</div>
                  <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-emerald-400">
                    {activeBatch.benign_count}
                  </div>
                </div>
                <div className="rounded-xl border border-rose-500/30 bg-rose-500/5 p-4">
                  <div className="text-xs text-rose-300">Suspicious / Anomalous</div>
                  <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-rose-400">
                    {suspiciousTotal}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-[#090d16] p-4">
                  <div className="text-xs text-slate-400">
                    {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                      ? "Attack Classification"
                      : "Malicious Classifications"}
                  </div>
                  <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-teal-400">
                    {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                      ? "N/A"
                      : activeBatch.known_attack_count}
                  </div>
                </div>
              </div>

              {profile && (
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3 text-xs">
                  {[
                    { label: "Filename", value: profile.filename },
                    { label: "Dataset Type", value: profile.detected_dataset_type },
                    { label: "Domain", value: `${profile.domain} Infrastructure` },
                    { label: "File Size", value: formatBytes(profile.file_size_bytes) },
                    { label: "Rows × Columns", value: `${profile.total_rows_in_file} × ${profile.num_columns}` },
                    { label: "Analysed", value: String(profile.records_analyzed) },
                    { label: "Skipped", value: String(profile.records_skipped) },
                    { label: "Missing Values", value: String(profile.missing_values_total) },
                    { label: "Duplicate Rows", value: String(profile.duplicate_rows) },
                    { label: "Model Used", value: activeBatch.model_used || "N/A" },
                  ].map((meta) => (
                    <div key={meta.label} className="rounded-lg border border-slate-800 bg-[#0b101b] p-3">
                      <div className="text-[11px] text-slate-500">{meta.label}</div>
                      <div className="mt-0.5 font-medium text-slate-200 truncate" title={meta.value}>
                        {meta.value}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {activeBatch.batch_explanation?.summary && (
                <div className="rounded-xl border border-blue-500/20 bg-blue-500/5 px-4 py-3 text-xs text-slate-200 leading-relaxed space-y-1">
                  <div className="font-semibold text-blue-300">Analysis Summary</div>
                  <p>{activeBatch.batch_explanation.summary}</p>
                </div>
              )}
            </div>
          </Panel>

          {/* Dataset Statistics & Threat Distribution */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <Panel>
              <PanelHeader
                title="Dataset Statistics & Feature Profile"
                subtitle={`${profile?.num_columns || 0} columns profiled from this dataset.`}
                action={
                  profile && (
                    <button
                      type="button"
                      onClick={() => setShowFeaturesTable((prev) => !prev)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#090d16] hover:bg-slate-800/70 px-3 py-1.5 text-xs font-medium text-slate-200"
                    >
                      {showFeaturesTable ? "Hide All Features" : "Inspect All Features"}
                      {showFeaturesTable ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                    </button>
                  )
                }
              />
              <div className="p-5 space-y-4">
                {profile && (
                  <>
                    <div className="grid grid-cols-3 gap-3 text-xs">
                      <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                        <div className="text-slate-400">Numeric</div>
                        <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
                          {profile.feature_profiles.filter((f) => f.kind === "numeric").length}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                        <div className="text-slate-400">Categorical</div>
                        <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
                          {profile.feature_profiles.filter((f) => f.kind === "categorical").length}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                        <div className="text-slate-400">Duplicates</div>
                        <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
                          {profile.duplicate_rows}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-2">
                      {profile.feature_profiles.slice(0, 5).map((fp) => (
                        <div
                          key={fp.name}
                          className="rounded-lg border border-slate-800 bg-[#0b101b] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                        >
                          <div>
                            <span className="font-medium text-slate-200">{fp.name}</span>
                            <span className="ml-2 text-slate-500">({fp.data_type})</span>
                          </div>
                          {fp.kind === "numeric" ? (
                            <div className="font-mono text-slate-400 tabular-nums">
                              Min {fp.min ?? "N/A"} · Avg {fp.mean ?? "N/A"} · Max {fp.max ?? "N/A"}
                            </div>
                          ) : (
                            <div className="text-slate-400">
                              {fp.distinct_count} distinct ·{" "}
                              {fp.top_values
                                .slice(0, 2)
                                .map((tv) => `${tv.value} (${tv.pct}%)`)
                                .join(", ")}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            </Panel>

            <Panel>
              <PanelHeader
                title="Threat & Activity Distribution"
                subtitle="Observed classification, anomaly, and severity breakdown."
              />
              <div className="p-5 space-y-4">
                {[
                  {
                    label: "Normal Behaviour",
                    count: activeBatch.benign_count,
                    color: "bg-emerald-500",
                  },
                  ...(activeBatch.detection_method !== "UNSUPERVISED_ANOMALY"
                    ? [
                        {
                          label: "Supervised Malicious Classifications",
                          count: activeBatch.known_attack_count,
                          color: "bg-rose-500",
                        },
                      ]
                    : []),
                  {
                    label:
                      activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                        ? "Unsupervised Anomalies"
                        : "Unknown Anomalies (Unsupervised)",
                    count: activeBatch.unknown_anomaly_count,
                    color: "bg-amber-500",
                  },
                ].map((bar) => {
                  const pct =
                    activeBatch.total_flows > 0
                      ? (bar.count / activeBatch.total_flows) * 100
                      : 0;
                  return (
                    <div key={bar.label} className="space-y-1">
                      <div className="flex justify-between text-xs">
                        <span className="text-slate-200">{bar.label}</span>
                        <span className="font-mono tabular-nums text-slate-400">
                          {bar.count} ({pct.toFixed(1)}%)
                        </span>
                      </div>
                      <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                        <div className={`h-full rounded-full ${bar.color}`} style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}

                <div className="pt-3 border-t border-slate-800 space-y-2">
                  <div className="text-xs font-semibold text-slate-200">Severity Distribution</div>
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(activeBatch.severity_breakdown).map(([sev, cnt]) => (
                      <StatusBadge key={sev} label={`${sev}: ${cnt}`} variant={severityVariant(sev)} />
                    ))}
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 space-y-1.5">
                  <div className="text-xs font-semibold text-slate-200">
                    {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                      ? "Observed Telemetry States"
                      : "Detected Categories"}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(activeBatch.class_breakdown).map(([cls, cnt]) => (
                      <span
                        key={cls}
                        className="rounded-md border border-slate-800 bg-[#090d16] px-2.5 py-1 text-xs text-slate-300"
                      >
                        {cls}: <strong className="text-slate-100">{cnt}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </Panel>
          </div>

          {/* Expandable Full Feature Breakdown Table */}
          {showFeaturesTable && profile && (
            <Panel>
              <PanelHeader
                title="Complete Feature Breakdown"
                subtitle="Numeric columns report min/max/average; categorical and encoded columns report distinct counts and frequencies."
              />
              <div className="overflow-x-auto max-h-80">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-[#090d16] text-slate-400">
                    <tr>
                      <th className="py-2.5 px-4 font-medium">Feature</th>
                      <th className="py-2.5 px-4 font-medium">Type</th>
                      <th className="py-2.5 px-4 font-medium">Missing</th>
                      <th className="py-2.5 px-4 font-medium">Min</th>
                      <th className="py-2.5 px-4 font-medium">Max</th>
                      <th className="py-2.5 px-4 font-medium">Average / Distribution</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {profile.feature_profiles.map((fp) => (
                      <tr key={fp.name} className="hover:bg-slate-800/30">
                        <td className="py-2.5 px-4 font-medium text-slate-200">{fp.name}</td>
                        <td className="py-2.5 px-4 text-slate-400">{fp.data_type}</td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400">{fp.missing_count}</td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400">
                          {fp.kind === "numeric" ? fp.min ?? "—" : "—"}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400">
                          {fp.kind === "numeric" ? fp.max ?? "—" : "—"}
                        </td>
                        <td className="py-2.5 px-4 text-slate-300">
                          {fp.kind === "numeric"
                            ? fp.mean ?? "—"
                            : `${fp.distinct_count} distinct: ${fp.top_values
                                .slice(0, 3)
                                .map((t) => `${t.value} (${t.count})`)
                                .join(", ")}`}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}

          {/* Interactive Investigation Details View */}
          {selectedRecord && (
            <div ref={investigationRef}>
              <Panel className="border-blue-500/50">
                <PanelHeader
                  title={`Investigation Details — Record #${selectedRecord.row_number ?? "?"}`}
                  subtitle={`${selectedRecord.predicted_class} · ${selectedRecord.model_used}`}
                  action={
                    <div className="flex flex-wrap items-center gap-2">
                      {flaggedIndices.length > 1 && flaggedPos !== -1 && (
                        <>
                          <button
                            type="button"
                            disabled={flaggedPos <= 0}
                            onClick={() => openRecordInvestigation(flaggedIndices[flaggedPos - 1])}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#090d16] hover:bg-slate-800 disabled:opacity-40 px-2.5 py-1.5 text-xs font-medium text-slate-200"
                          >
                            <ChevronLeft className="h-3.5 w-3.5" />
                            Prev Flagged
                          </button>
                          <button
                            type="button"
                            disabled={flaggedPos >= flaggedIndices.length - 1}
                            onClick={() => openRecordInvestigation(flaggedIndices[flaggedPos + 1])}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#090d16] hover:bg-slate-800 disabled:opacity-40 px-2.5 py-1.5 text-xs font-medium text-slate-200"
                          >
                            Next Flagged
                            <ChevronRight className="h-3.5 w-3.5" />
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        onClick={() => setSelectedRecordIdx(null)}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 px-3 py-1.5 text-xs font-semibold text-white"
                      >
                        <ArrowLeft className="h-3.5 w-3.5" />
                        Back to Analysis
                      </button>
                    </div>
                  }
                />

                <div className="p-5 space-y-5">
                  <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                    <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                      <div className="text-slate-400">Original CSV Row</div>
                      <div className="mt-1 font-mono text-base font-semibold text-blue-400">
                        Row #{selectedRecord.row_number ?? "N/A"}
                      </div>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                      <div className="text-slate-400">Detection Status</div>
                      <div className="mt-1">
                        <StatusBadge
                          label={recordStatusLabel(selectedRecord, activeBatch.detection_method)}
                          variant={
                            selectedRecord.detection_category === "KNOWN_ATTACK"
                              ? "rose"
                              : selectedRecord.detection_category === "UNKNOWN_ANOMALY"
                              ? "amber"
                              : "emerald"
                          }
                        />
                      </div>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                      <div className="text-slate-400">Severity Level</div>
                      <div className="mt-1">
                        <StatusBadge
                          label={selectedRecord.threat_severity}
                          variant={severityVariant(selectedRecord.threat_severity)}
                        />
                      </div>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                      <div className="text-slate-400">
                        {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                          ? "Anomaly Score / Threshold"
                          : "Confidence & Anomaly Score"}
                      </div>
                      <div className="mt-1 font-mono font-semibold tabular-nums text-slate-200">
                        {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                          ? `${selectedRecord.anomaly_score} (τ=${selectedRecord.anomaly_threshold})`
                          : `${selectedRecord.confidence_score}% conf · score ${selectedRecord.anomaly_score} (τ=${selectedRecord.anomaly_threshold})`}
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <div className="rounded-xl border border-blue-500/25 bg-blue-500/5 p-4 space-y-2">
                      <div className="text-xs font-semibold text-blue-300">
                        Model Output &amp; Record Evidence
                      </div>
                      <p className="text-sm text-slate-200 leading-relaxed">
                        {selectedRecord.explanation || "No narrative explanation returned for this record."}
                      </p>
                      <div className="text-xs text-slate-400 pt-1">
                        Method: <strong className="text-slate-200">{detectionMethodLabel(activeBatch.detection_method)}</strong> · Model:{" "}
                        <strong className="text-slate-200">{selectedRecord.model_used}</strong>
                        {selectedRecord.supervised_prediction && (
                          <>
                            {" "}
                            · Supervised Class:{" "}
                            <strong className="text-slate-200">{selectedRecord.supervised_prediction}</strong>
                          </>
                        )}
                        {selectedRecord.methods_agree !== null &&
                          selectedRecord.methods_agree !== undefined && (
                            <>
                              {" "}
                              · Dual-Track Agreement:{" "}
                              <strong className="text-slate-200">
                                {selectedRecord.methods_agree ? "Yes (Agreed)" : "No (Single Detector)"}
                              </strong>
                            </>
                          )}
                      </div>
                    </div>

                    <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-4 space-y-2">
                      <div className="text-xs font-semibold text-teal-300">
                        Recommended Action
                      </div>
                      <p className="text-sm text-slate-300 leading-relaxed">
                        {selectedRecord.recommended_action || "Monitor record within standard baseline telemetry; no automated remediation required."}
                      </p>
                      {selectedRecord.ground_truth_label && (
                        <div className="text-xs text-slate-400 pt-1">
                          Source File Label / Meta: <strong className="text-slate-200">{selectedRecord.ground_truth_label}</strong>
                        </div>
                      )}
                    </div>
                  </div>

                  {selectedRecord.top_contributing_features &&
                    selectedRecord.top_contributing_features.length > 0 && (
                      <div className="space-y-2.5">
                        <div className="text-xs font-semibold text-slate-200">
                          Important Unusual Feature Values (Row #{selectedRecord.row_number})
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                          {selectedRecord.top_contributing_features.map((feat) => (
                            <div
                              key={feat.feature}
                              className="rounded-lg border border-slate-800 bg-[#090d16] px-3.5 py-2.5 text-xs"
                            >
                              <div className="flex items-center justify-between">
                                <span className="font-semibold text-blue-300">{feat.feature}</span>
                                <span className="font-mono font-semibold text-slate-100">
                                  {String(feat.value)}
                                </span>
                              </div>
                              <div className="mt-1 text-slate-400">{feat.interpretation}</div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                  {selectedRecordFeatures && (
                    <div className="space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-xs font-semibold text-slate-200">
                          Complete Record Features ({Object.keys(selectedRecordFeatures).length} columns)
                        </div>
                        <div className="relative w-64">
                          <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-2" />
                          <input
                            type="text"
                            value={featureSearch}
                            onChange={(e) => setFeatureSearch(e.target.value)}
                            placeholder="Filter feature name..."
                            className="w-full rounded-lg border border-slate-800 bg-[#090d16] pl-8 pr-3 py-1 text-xs text-slate-200"
                          />
                        </div>
                      </div>
                      <div className="max-h-64 overflow-y-auto rounded-lg border border-slate-800 bg-[#090d16] p-3 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2 text-xs">
                        {Object.entries(selectedRecordFeatures)
                          .filter(([k]) =>
                            !featureSearch.trim() ||
                            k.toLowerCase().includes(featureSearch.trim().toLowerCase())
                          )
                          .map(([k, v]) => (
                            <div
                              key={k}
                              className="rounded border border-slate-800/80 bg-[#0f1624] px-2.5 py-1.5"
                            >
                              <div className="text-[11px] text-slate-400 truncate" title={k}>
                                {k}
                              </div>
                              <div className="font-mono text-xs text-slate-100 truncate">
                                {v === null ? "null" : String(v)}
                              </div>
                            </div>
                          ))}
                      </div>
                    </div>
                  )}
                </div>
              </Panel>
            </div>
          )}

          {/* Record-Level Analysis Table (ALL records via pagination, zero 40-row cap) */}
          <Panel>
            <PanelHeader
              title="Record-Level Analysis"
              subtitle={`Showing all ${indexedFilteredRecords.length} matching records (of ${activeBatch.results.length} analysed). Click any row for complete Investigation Details.`}
              action={
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={sortBy}
                    onChange={(e) => {
                      setSortBy(e.target.value as "row" | "severity" | "score");
                      setCurrentPage(1);
                    }}
                    className="rounded-lg border border-slate-800 bg-[#090d16] px-2.5 py-1.5 text-xs text-slate-200"
                    aria-label="Sort records"
                  >
                    <option value="row">Sort: Original Row #</option>
                    <option value="severity">Sort: Severity</option>
                    <option value="score">Sort: Anomaly Score</option>
                  </select>
                  <div className="relative">
                    <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-2" />
                    <input
                      type="text"
                      value={recordSearch}
                      onChange={(e) => {
                        setRecordSearch(e.target.value);
                        setCurrentPage(1);
                      }}
                      placeholder="Row # or category..."
                      className="rounded-lg border border-slate-800 bg-[#090d16] pl-8 pr-3 py-1.5 text-xs text-slate-200 w-44"
                    />
                  </div>
                </div>
              }
            />
            <div className="px-5 py-3 border-b border-slate-800 bg-[#0b101b] flex flex-wrap gap-2">
              {[
                { id: "ALL" as const, label: `All (${activeBatch.results.length})` },
                { id: "FLAGGED" as const, label: `Suspicious / Flagged (${suspiciousTotal})` },
                ...(activeBatch.detection_method !== "UNSUPERVISED_ANOMALY"
                  ? [
                      {
                        id: "KNOWN_ATTACK" as const,
                        label: `Malicious (${activeBatch.known_attack_count})`,
                      },
                    ]
                  : []),
                {
                  id: "UNKNOWN_ANOMALY" as const,
                  label: `Anomalies (${activeBatch.unknown_anomaly_count})`,
                },
                { id: "BENIGN" as const, label: `Normal (${activeBatch.benign_count})` },
              ].map((flt) => (
                <button
                  key={flt.id}
                  type="button"
                  onClick={() => {
                    setRecordFilter(flt.id);
                    setCurrentPage(1);
                  }}
                  className={`rounded-lg border px-3 py-1 text-xs font-medium transition-colors ${
                    recordFilter === flt.id
                      ? "border-blue-500 bg-blue-600 text-white"
                      : "border-slate-800 bg-[#0f1624] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {flt.label}
                </button>
              ))}
            </div>

            <div className="overflow-x-auto max-h-[460px]">
              {pagedRecords.length === 0 ? (
                <div className="p-6 text-center text-sm text-slate-400">
                  No records match the current filter or search query.
                </div>
              ) : (
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-[#090d16] text-slate-400 sticky top-0 z-10">
                    <tr>
                      <th className="py-2.5 px-4 font-medium">Record</th>
                      <th className="py-2.5 px-4 font-medium">Activity / Category</th>
                      <th className="py-2.5 px-4 font-medium">Status</th>
                      <th className="py-2.5 px-4 font-medium">Severity</th>
                      <th className="py-2.5 px-4 font-medium">Detection Method</th>
                      <th className="py-2.5 px-4 font-medium">Explanation</th>
                      <th className="py-2.5 px-4 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {pagedRecords.map(({ item, idx }) => {
                      const isSelected = selectedRecordIdx === idx;
                      const isFlagged = item.detection_category !== "BENIGN";
                      return (
                        <tr
                          key={`${item.flow_id}-${idx}`}
                          onClick={() => openRecordInvestigation(idx)}
                          className={`cursor-pointer transition-colors ${
                            isSelected
                              ? "bg-blue-500/15"
                              : isFlagged
                              ? "bg-amber-500/5 hover:bg-blue-500/10"
                              : "hover:bg-slate-800/35"
                          }`}
                        >
                          <td className="py-2.5 px-4 font-mono font-semibold text-blue-400 whitespace-nowrap">
                            Row #{item.row_number ?? idx + 1}
                          </td>
                          <td className="py-2.5 px-4 font-medium text-slate-200">
                            {item.predicted_class}
                          </td>
                          <td className="py-2.5 px-4">
                            <StatusBadge
                              label={recordStatusLabel(item, activeBatch.detection_method)}
                              variant={
                                item.detection_category === "KNOWN_ATTACK"
                                  ? "rose"
                                  : item.detection_category === "UNKNOWN_ANOMALY"
                                  ? "amber"
                                  : "emerald"
                              }
                            />
                          </td>
                          <td className="py-2.5 px-4">
                            <StatusBadge
                              label={item.threat_severity}
                              variant={severityVariant(item.threat_severity)}
                            />
                          </td>
                          <td className="py-2.5 px-4 text-slate-400">
                            {detectionMethodLabel(activeBatch.detection_method)}
                          </td>
                          <td className="py-2.5 px-4 text-slate-400 max-w-md truncate">
                            {item.explanation}
                          </td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                openRecordInvestigation(idx);
                              }}
                              className={`rounded-md border px-2.5 py-1 text-xs font-semibold transition-colors ${
                                isSelected
                                  ? "border-blue-500 bg-blue-600 text-white"
                                  : "border-blue-500/40 bg-blue-500/10 text-blue-300 hover:bg-blue-500/20"
                              }`}
                            >
                              {isSelected ? "Inspecting" : "Inspect"}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>

            {/* Full Pagination Controls across ALL records */}
            {indexedFilteredRecords.length > RECORDS_PER_PAGE && (
              <div className="px-5 py-3 border-t border-slate-800 bg-[#0b101b] flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
                <div>
                  Showing {(safePage - 1) * RECORDS_PER_PAGE + 1}–
                  {Math.min(safePage * RECORDS_PER_PAGE, indexedFilteredRecords.length)} of{" "}
                  <strong className="text-slate-200">{indexedFilteredRecords.length}</strong> records
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setCurrentPage(1)}
                    className="rounded border border-slate-800 bg-[#0f1624] px-2.5 py-1 text-slate-300 disabled:opacity-40"
                  >
                    First
                  </button>
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                    className="rounded border border-slate-800 bg-[#0f1624] px-2.5 py-1 text-slate-300 disabled:opacity-40"
                  >
                    Prev
                  </button>
                  <span className="font-mono text-slate-200">
                    Page {safePage} / {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                    className="rounded border border-slate-800 bg-[#0f1624] px-2.5 py-1 text-slate-300 disabled:opacity-40"
                  >
                    Next
                  </button>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setCurrentPage(totalPages)}
                    className="rounded border border-slate-800 bg-[#0f1624] px-2.5 py-1 text-slate-300 disabled:opacity-40"
                  >
                    Last
                  </button>
                </div>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* Recent Persisted Security Alerts (ALL displays both IT and OT) */}
      <Panel>
        <PanelHeader
          title="Recent Security Alerts"
          subtitle="Live IT and OT alerts stored in MySQL."
          action={
            <div className="flex gap-1.5">
              {(["ALL", "IT", "OT"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => handleDomainFilterChange(f)}
                  className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors ${
                    domainFilter === f
                      ? "border-blue-500 bg-blue-600 text-white"
                      : "border-slate-800 bg-[#090d16] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {f === "ALL" ? "All (IT + OT)" : `${f} Only`}
                </button>
              ))}
            </div>
          }
        />
        <div className="overflow-x-auto max-h-80">
          {alerts.length === 0 ? (
            <div className="p-6 text-center text-sm text-slate-400">
              No security alerts recorded for {domainFilter === "ALL" ? "IT or OT" : domainFilter} yet.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-[#090d16] text-slate-400 sticky top-0">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Network</th>
                  <th className="py-2.5 px-4 font-medium">Finding</th>
                  <th className="py-2.5 px-4 font-medium">Severity</th>
                  <th className="py-2.5 px-4 font-medium">Source</th>
                  <th className="py-2.5 px-4 font-medium">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {alerts.map((a) => (
                  <tr key={a.alert_id} className="hover:bg-slate-800/35">
                    <td className="py-2.5 px-4">
                      <StatusBadge
                        label={a.domain}
                        variant={a.domain === "OT" ? "teal" : "blue"}
                      />
                    </td>
                    <td className="py-2.5 px-4 text-slate-200">
                      <span className="font-medium">{categoryLabel(a.detection_category)}</span>
                      <span className="text-slate-400"> · {a.predicted_class}</span>
                    </td>
                    <td className="py-2.5 px-4">
                      <StatusBadge label={a.threat_severity} variant={severityVariant(a.threat_severity)} />
                    </td>
                    <td className="py-2.5 px-4 text-slate-400">{a.dataset_source}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-400 tabular-nums">
                      {new Date(a.timestamp).toLocaleTimeString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </Panel>
    </div>
  );
}
