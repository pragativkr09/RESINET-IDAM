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
  { value: "auto", label: "Auto-Detect Dataset Format (Recommended)" },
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

export default function ProtectionSection({ token, user }: ProtectionSectionProps) {
  const canAnalyze = user.permissions.includes("ids:analyze");

  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [summary, setSummary] = useState<Record<string, number>>({});
  const [modelStatus, setModelStatus] = useState<Record<string, boolean>>({});
  const [domainFilter, setDomainFilter] = useState<"ALL" | "IT" | "OT">("ALL");

  const [scanningSample, setScanningSample] = useState(false);
  const [uploadingCsv, setUploadingCsv] = useState(false);
  const [selectedDatasetType, setSelectedDatasetType] = useState("auto");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [activeBatch, setActiveBatch] = useState<DetectionBatchResponse | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [needsManualSelection, setNeedsManualSelection] = useState(false);
  const [uploadHistory, setUploadHistory] = useState<UploadHistoryItem[]>([]);
  const [actionError, setActionError] = useState<string | null>(null);

  // Interactive Dataset Features & Record-Level Investigation State
  const [showFeaturesTable, setShowFeaturesTable] = useState(false);
  const [recordFilter, setRecordFilter] = useState<"ALL" | "FLAGGED" | "KNOWN_ATTACK" | "UNKNOWN_ANOMALY" | "BENIGN">("ALL");
  const [recordSearch, setRecordSearch] = useState("");
  const [selectedRecordIdx, setSelectedRecordIdx] = useState<number | null>(null);
  const [featureSearch, setFeatureSearch] = useState("");
  const investigationRef = useRef<HTMLDivElement | null>(null);

  const loadProtectionData = async (filter: string = domainFilter) => {
    try {
      const [alertsRes, statsRes] = await Promise.all([
        apiRequest<AlertRecord[]>(`/api/detection/alerts?limit=20&domain=${filter}`, {}, token),
        apiRequest<{
          alert_summary: Record<string, number>;
          model_status: Record<string, boolean>;
        }>("/api/detection/stats", {}, token),
      ]);
      setAlerts(alertsRes);
      setSummary(statsRes.alert_summary || {});
      setModelStatus(statsRes.model_status || {});
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to load protection status.");
    }
  };

  useEffect(() => {
    loadProtectionData();
  }, [token, domainFilter]);

  const resetViewForNewBatch = (res: DetectionBatchResponse) => {
    setActiveBatch(res);
    setSelectedRecordIdx(null);
    setRecordFilter("ALL");
    setRecordSearch("");
    setFeatureSearch("");
    setShowFeaturesTable(false);
  };

  const runQuickScan = async (dataset: "unsw_nb15" | "ton_iot_modbus") => {
    setActionError(null);
    setUploadError(null);
    setScanningSample(true);
    try {
      const res = await apiRequest<DetectionBatchResponse>(
        "/api/detection/analyze",
        {
          method: "POST",
          body: JSON.stringify({
            dataset,
            sample_size: 40,
            anomaly_threshold_percentile: "tau_95",
          }),
        },
        token
      );
      resetViewForNewBatch(res);
      await loadProtectionData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Traffic check failed.");
    } finally {
      setScanningSample(false);
    }
  };

  const handleCsvUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setUploadError("Please select a .csv file from your computer before uploading.");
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
      await loadProtectionData();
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

  const openRecordInvestigation = (indexInResults: number) => {
    setSelectedRecordIdx(indexInResults);
    setFeatureSearch("");
    setTimeout(() => {
      investigationRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 50);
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
            ? `Critical Threats Detected in ${activeBatch.filename || activeBatch.dataset_source}`
            : `Suspicious Activity Found in ${activeBatch.filename || activeBatch.dataset_source}`,
          message: `${susp} suspicious or anomalous record(s) found out of ${activeBatch.total_flows} analysed (${activeBatch.benign_count} normal).`,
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
        title: "Infrastructure Protected — Past Critical Alerts Logged",
        message: `${criticalCount} critical alert(s) have been logged across IT and OT traffic.`,
      };
    }
    return {
      tone: "safe" as const,
      title: "IT and OT Infrastructure Protected",
      message: "Upload an IT or OT CSV file below for complete dataset inspection and threat explanations.",
    };
  })();

  const severityTone = (sev: string) => {
    if (sev === "CRITICAL") return "critical";
    if (sev === "HIGH" || sev === "MEDIUM") return "warn";
    if (sev === "LOW") return "navy";
    return "safe";
  };

  const categoryLabel = (cat: string) => {
    if (cat === "KNOWN_ATTACK") return "Known Threat";
    if (cat === "UNKNOWN_ANOMALY") return "Unusual Activity";
    return "Normal";
  };

  // Filtered record indices preserving mapping to activeBatch.results
  const indexedFilteredRecords = useMemo(() => {
    if (!activeBatch) return [];
    const q = recordSearch.trim().toLowerCase();
    return activeBatch.results
      .map((item, idx) => ({ item, idx }))
      .filter(({ item }) => {
        if (recordFilter === "FLAGGED" && item.detection_category === "BENIGN") return false;
        if (recordFilter === "KNOWN_ATTACK" && item.detection_category !== "KNOWN_ATTACK") return false;
        if (recordFilter === "UNKNOWN_ANOMALY" && item.detection_category !== "UNKNOWN_ANOMALY") return false;
        if (recordFilter === "BENIGN" && item.detection_category !== "BENIGN") return false;
        if (!q) return true;
        const rowStr = String(item.row_number ?? "").toLowerCase();
        return (
          rowStr.includes(q) ||
          item.predicted_class.toLowerCase().includes(q) ||
          (item.explanation || "").toLowerCase().includes(q)
        );
      });
  }, [activeBatch, recordFilter, recordSearch]);

  // Flagged indices list for Previous / Next flagged record navigation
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

  const flaggedPos =
    selectedRecordIdx !== null ? flaggedIndices.indexOf(selectedRecordIdx) : -1;

  const profile = activeBatch?.dataset_profile;
  const suspiciousTotal = activeBatch
    ? activeBatch.known_attack_count + activeBatch.unknown_anomaly_count
    : 0;

  return (
    <div className="space-y-6">
      <SectionIntro
        title="Infrastructure Protection"
        description="Monitor IT and OT security status, upload CSV datasets for deep inspection, and investigate why suspicious records were flagged."
      />

      {actionError && (
        <div className="rounded-xl border border-[#D9534F]/40 bg-[#FDF0F0] px-4 py-3 text-xs text-[#B53935]">
          {actionError}
        </div>
      )}

      <StatusBanner
        tone={overallBanner.tone}
        title={overallBanner.title}
        message={overallBanner.message}
      />

      {/* IT vs OT Status Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <Panel className="p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="h-10 w-10 rounded-lg bg-[#EAF1F8] border border-[#DCE4ED] flex items-center justify-center text-[#142B4A]">
                <Monitor className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-[#142B4A]">IT Infrastructure</h3>
                <p className="text-xs text-[#64748B]">Enterprise traffic (UNSW-NB15 &amp; CIC-IDS2017)</p>
              </div>
            </div>
            <StatusBadge label={itOnline ? "Active" : "Loading"} tone={itOnline ? "safe" : "warn"} />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
              <div className="text-xs text-[#64748B]">IT Alerts Logged</div>
              <div className="mt-1 text-2xl font-semibold tabular-nums text-[#172B43]">
                {summary.it_alerts ?? 0}
              </div>
            </div>
            <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
              <div className="text-xs text-[#64748B]">Critical Findings</div>
              <div className="mt-1 text-2xl font-semibold tabular-nums text-[#D9534F]">
                {summary.critical_count ?? 0}
              </div>
            </div>
          </div>

          {canAnalyze && (
            <button
              type="button"
              disabled={scanningSample || uploadingCsv}
              onClick={() => runQuickScan("unsw_nb15")}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-[#142B4A] bg-[#FFFFFF] hover:bg-[#EAF1F8] disabled:opacity-60 px-4 py-2 text-xs font-semibold text-[#142B4A] transition-colors"
            >
              <Play className="h-3.5 w-3.5" />
              {scanningSample ? "Scanning..." : "Scan IT Benchmark Sample"}
            </button>
          )}
        </Panel>

        <Panel className="p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="h-10 w-10 rounded-lg bg-[#142B4A] flex items-center justify-center text-[#FFFFFF]">
                <Factory className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-[#142B4A]">OT Infrastructure</h3>
                <p className="text-xs text-[#64748B]">Industrial SCADA &amp; IoT sensors (OT-ICS &amp; ToN_IoT)</p>
              </div>
            </div>
            <StatusBadge label={otOnline ? "Active" : "Loading"} tone={otOnline ? "safe" : "warn"} />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
              <div className="text-xs text-[#64748B]">OT Alerts Logged</div>
              <div className="mt-1 text-2xl font-semibold tabular-nums text-[#172B43]">
                {summary.ot_alerts ?? 0}
              </div>
            </div>
            <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
              <div className="text-xs text-[#64748B]">Anomalies Flagged</div>
              <div className="mt-1 text-2xl font-semibold tabular-nums text-[#D99524]">
                {summary.unknown_anomalies ?? 0}
              </div>
            </div>
          </div>

          {canAnalyze && (
            <button
              type="button"
              disabled={scanningSample || uploadingCsv}
              onClick={() => runQuickScan("ton_iot_modbus")}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-[#142B4A] bg-[#FFFFFF] hover:bg-[#EAF1F8] disabled:opacity-60 px-4 py-2 text-xs font-semibold text-[#142B4A] transition-colors"
            >
              <Play className="h-3.5 w-3.5" />
              {scanningSample ? "Scanning..." : "Scan OT Benchmark Sample"}
            </button>
          )}
        </Panel>
      </div>

      {/* Dynamic CSV Upload Panel */}
      {canAnalyze && (
        <Panel className="border-[#142B4A]/25">
          <PanelHeader
            title="Upload CSV Dataset for Detailed Analysis"
            subtitle="Supports UNSW-NB15, CIC-IDS2017, OT-ICS, and all 7 ToN_IoT telemetry streams (up to 2,000 rows per upload)."
            action={
              <StatusBadge
                label={uploadingCsv ? "Analysing File..." : "IT & OT CSV Supported"}
                tone={uploadingCsv ? "warn" : "navy"}
              />
            }
          />
          <form onSubmit={handleCsvUpload} className="p-5 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
              <div className="md:col-span-5">
                <label htmlFor="csv-file-input" className="block text-xs font-medium text-[#172B43] mb-1.5">
                  Choose CSV File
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
                  className="w-full rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] px-3 py-2 text-xs text-[#172B43] file:mr-3 file:rounded-md file:border-0 file:bg-[#142B4A] file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-[#FFFFFF] hover:file:bg-[#243F60]"
                />
              </div>

              <div className="md:col-span-5">
                <label htmlFor="csv-dataset-type" className="block text-xs font-medium text-[#172B43] mb-1.5">
                  Dataset Format
                </label>
                <select
                  id="csv-dataset-type"
                  value={selectedDatasetType}
                  onChange={(e) => {
                    setSelectedDatasetType(e.target.value);
                    setNeedsManualSelection(false);
                  }}
                  className={`w-full rounded-lg border bg-[#FFFFFF] px-3 py-2.5 text-xs text-[#172B43] ${
                    needsManualSelection ? "border-[#D99524] ring-2 ring-[#D99524]/20" : "border-[#DCE4ED]"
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
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#142B4A] hover:bg-[#243F60] disabled:opacity-50 px-4 py-2.5 text-xs font-semibold text-[#FFFFFF] transition-colors"
                >
                  <FileUp className="h-4 w-4" />
                  {uploadingCsv ? "Analysing..." : "Upload CSV"}
                </button>
              </div>
            </div>

            {selectedFile && !uploadingCsv && (
              <div className="text-xs text-[#64748B]">
                Selected: <strong className="text-[#172B43]">{selectedFile.name}</strong> ({formatBytes(selectedFile.size)})
              </div>
            )}

            {uploadError && (
              <div
                role="alert"
                className="rounded-xl border border-[#D9534F]/40 bg-[#FDF0F0] p-4 text-xs text-[#B53935] space-y-1"
              >
                <div className="font-semibold">Unable to analyse uploaded file</div>
                <p>{uploadError}</p>
              </div>
            )}
          </form>

          {uploadHistory.length > 0 && (
            <div className="border-t border-[#DCE4ED] px-5 py-3.5 bg-[#F5F7FA]/60">
              <div className="text-xs font-semibold text-[#142B4A] mb-2">Session Upload History</div>
              <div className="space-y-1.5">
                {uploadHistory.map((item) => (
                  <div
                    key={item.id}
                    className="rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <span className="font-medium text-[#172B43]">{item.filename}</span>
                      <span className="ml-2 text-[#64748B]">
                        {item.status === "COMPLETED"
                          ? `${item.domain} · ${item.totalAnalyzed} rows analysed · ${item.suspiciousCount} flagged`
                          : item.errorMessage}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge
                        label={item.status}
                        tone={item.status === "COMPLETED" ? "safe" : "critical"}
                      />
                      {item.status === "COMPLETED" && item.result && (
                        <button
                          type="button"
                          onClick={() => {
                            setUploadError(null);
                            resetViewForNewBatch(item.result!);
                          }}
                          className="text-xs font-semibold text-[#142B4A] hover:underline"
                        >
                          Open Report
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
          8-PART STRUCTURED DATASET ANALYSIS & RECORD INVESTIGATION REPORT
          ===================================================================== */}
      {activeBatch && (
        <div className="space-y-6">
          {/* 1. Dataset Overview & 3. Overall Detection Results */}
          <Panel>
            <PanelHeader
              title="1. Dataset Overview &amp; Overall Detection Results"
              subtitle={`${activeBatch.filename || activeBatch.dataset_source} · ${detectionMethodLabel(activeBatch.detection_method)}`}
              action={
                <div className="flex flex-wrap gap-2">
                  <StatusBadge label={`${activeBatch.domain} Domain`} tone="navy" />
                  <StatusBadge label={activeBatch.processing_status || "COMPLETED"} tone="safe" />
                </div>
              }
            />
            <div className="p-5 space-y-5">
              {/* Partial analysis disclosure when rows > 2000 */}
              {profile && profile.records_skipped > 0 && (
                <div className="rounded-xl border border-[#D99524]/40 bg-[#FDF6E9] px-4 py-3 text-xs text-[#A36D12]">
                  Partial file processing applied: analysed the first <strong>{profile.records_analyzed}</strong> records out of{" "}
                  <strong>{profile.total_rows_in_file}</strong> rows ({profile.records_skipped} skipped due to the 2,000-row per-upload limit).
                </div>
              )}

              {/* Prominent Overall Threat Summary */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
                <div className="rounded-xl border border-[#DCE4ED] bg-[#F5F7FA] p-4">
                  <div className="text-xs text-[#64748B]">Records Analysed</div>
                  <div className="mt-1 text-2xl font-semibold tabular-nums text-[#142B4A]">
                    {activeBatch.total_flows}
                  </div>
                </div>
                <div className="rounded-xl border border-[#24845A]/30 bg-[#EBF7F1] p-4">
                  <div className="text-xs text-[#1D6B49]">Normal Records</div>
                  <div className="mt-1 text-2xl font-semibold tabular-nums text-[#24845A]">
                    {activeBatch.benign_count}
                  </div>
                </div>
                <div className="rounded-xl border border-[#D9534F]/30 bg-[#FDF0F0] p-4">
                  <div className="text-xs text-[#B53935]">Suspicious / Anomalous</div>
                  <div className="mt-1 text-2xl font-semibold tabular-nums text-[#D9534F]">
                    {suspiciousTotal}
                  </div>
                </div>
                <div className="rounded-xl border border-[#DCE4ED] bg-[#EAF1F8] p-4">
                  <div className="text-xs text-[#243F60]">
                    {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                      ? "Attack Classification"
                      : "Malicious Classifications"}
                  </div>
                  <div className="mt-1 text-2xl font-semibold tabular-nums text-[#142B4A]">
                    {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                      ? "N/A"
                      : activeBatch.known_attack_count}
                  </div>
                </div>
              </div>

              {/* Dataset Overview Metadata Grid */}
              {profile && (
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3 pt-1 text-xs">
                  {[
                    { label: "Filename", value: profile.filename },
                    { label: "Detected Dataset", value: profile.detected_dataset_type },
                    { label: "Classification", value: `${profile.domain} Infrastructure` },
                    { label: "File Size", value: formatBytes(profile.file_size_bytes) },
                    { label: "Total Rows / Columns", value: `${profile.total_rows_in_file} rows × ${profile.num_columns} cols` },
                    { label: "Records Analysed", value: String(profile.records_analyzed) },
                    { label: "Records Skipped", value: String(profile.records_skipped) },
                    { label: "Missing Values", value: String(profile.missing_values_total) },
                    { label: "Duplicate Rows", value: String(profile.duplicate_rows) },
                    { label: "Model Used", value: activeBatch.model_used || "N/A" },
                  ].map((meta) => (
                    <div
                      key={meta.label}
                      className="rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] p-3"
                    >
                      <div className="text-[11px] text-[#64748B]">{meta.label}</div>
                      <div className="mt-0.5 font-medium text-[#172B43] truncate" title={meta.value}>
                        {meta.value}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Panel>

          {/* 2. Dataset Statistics & 4. Threat Distribution */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <Panel>
              <PanelHeader
                title="2. Dataset Statistics &amp; Feature Profile"
                subtitle={`${profile?.num_columns || 0} columns inspected from the uploaded dataset.`}
                action={
                  profile && (
                    <button
                      type="button"
                      onClick={() => setShowFeaturesTable((prev) => !prev)}
                      className="inline-flex items-center gap-1 rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] hover:bg-[#EAF1F8] px-3 py-1.5 text-xs font-medium text-[#142B4A]"
                    >
                      {showFeaturesTable ? "Hide Features" : "Inspect All Features"}
                      {showFeaturesTable ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                    </button>
                  )
                }
              />
              <div className="p-5 space-y-4">
                {profile && (
                  <div className="grid grid-cols-3 gap-3 text-xs">
                    <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
                      <div className="text-[#64748B]">Numeric Features</div>
                      <div className="mt-1 text-lg font-semibold text-[#172B43]">
                        {profile.feature_profiles.filter((f) => f.kind === "numeric").length}
                      </div>
                    </div>
                    <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
                      <div className="text-[#64748B]">Categorical / Encoded</div>
                      <div className="mt-1 text-lg font-semibold text-[#172B43]">
                        {profile.feature_profiles.filter((f) => f.kind === "categorical").length}
                      </div>
                    </div>
                    <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
                      <div className="text-[#64748B]">Duplicates</div>
                      <div className="mt-1 text-lg font-semibold text-[#172B43]">
                        {profile.duplicate_rows}
                      </div>
                    </div>
                  </div>
                )}

                {/* Highlight top 4 key feature summaries cleanly */}
                {profile && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-[#142B4A]">
                      Sample Feature Statistics
                    </div>
                    {profile.feature_profiles.slice(0, 4).map((fp) => (
                      <div
                        key={fp.name}
                        className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                      >
                        <div>
                          <span className="font-medium text-[#172B43]">{fp.name}</span>
                          <span className="ml-2 text-[#64748B]">({fp.data_type})</span>
                        </div>
                        {fp.kind === "numeric" ? (
                          <div className="text-[#64748B] tabular-nums">
                            Min {fp.min ?? "N/A"} · Avg {fp.mean ?? "N/A"} · Max {fp.max ?? "N/A"}
                          </div>
                        ) : (
                          <div className="text-[#64748B]">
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
                )}
              </div>
            </Panel>

            {/* 4. Threat Distribution */}
            <Panel>
              <PanelHeader
                title="4. Threat &amp; Activity Distribution"
                subtitle="Breakdown of normal, malicious, anomalous, and severity counts."
              />
              <div className="p-5 space-y-4">
                {[
                  {
                    label: "Normal Behaviour",
                    count: activeBatch.benign_count,
                    color: "bg-[#24845A]",
                  },
                  ...(activeBatch.detection_method !== "UNSUPERVISED_ANOMALY"
                    ? [
                        {
                          label: "Supervised Malicious Classifications",
                          count: activeBatch.known_attack_count,
                          color: "bg-[#D9534F]",
                        },
                      ]
                    : []),
                  {
                    label:
                      activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                        ? "Unsupervised Anomalies"
                        : "Unknown Anomalies (Unsupervised)",
                    count: activeBatch.unknown_anomaly_count,
                    color: "bg-[#D99524]",
                  },
                ].map((bar) => {
                  const pct =
                    activeBatch.total_flows > 0
                      ? (bar.count / activeBatch.total_flows) * 100
                      : 0;
                  return (
                    <div key={bar.label} className="space-y-1">
                      <div className="flex justify-between text-xs">
                        <span className="text-[#172B43]">{bar.label}</span>
                        <span className="font-medium tabular-nums text-[#64748B]">
                          {bar.count} ({pct.toFixed(1)}%)
                        </span>
                      </div>
                      <div className="h-2.5 rounded-full bg-[#EAF1F8] overflow-hidden">
                        <div className={`h-full rounded-full ${bar.color}`} style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}

                <div className="pt-3 border-t border-[#DCE4ED] space-y-2">
                  <div className="text-xs font-semibold text-[#142B4A]">Severity Distribution</div>
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(activeBatch.severity_breakdown).map(([sev, cnt]) => (
                      <StatusBadge key={sev} label={`${sev}: ${cnt}`} tone={severityTone(sev)} />
                    ))}
                  </div>
                </div>

                <div className="pt-2 border-t border-[#DCE4ED] space-y-1.5">
                  <div className="text-xs font-semibold text-[#142B4A]">
                    {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                      ? "Observed States (No Attack Categories)"
                      : "Detected Categories"}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(activeBatch.class_breakdown).map(([cls, cnt]) => (
                      <span
                        key={cls}
                        className="rounded-md border border-[#DCE4ED] bg-[#F5F7FA] px-2.5 py-1 text-xs text-[#172B43]"
                      >
                        {cls}: <strong>{cnt}</strong>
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
                  <thead className="border-b border-[#DCE4ED] bg-[#F5F7FA] text-[#64748B]">
                    <tr>
                      <th className="py-2.5 px-4 font-medium">Feature</th>
                      <th className="py-2.5 px-4 font-medium">Type</th>
                      <th className="py-2.5 px-4 font-medium">Missing</th>
                      <th className="py-2.5 px-4 font-medium">Min</th>
                      <th className="py-2.5 px-4 font-medium">Max</th>
                      <th className="py-2.5 px-4 font-medium">Average / Distribution</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DCE4ED]">
                    {profile.feature_profiles.map((fp) => (
                      <tr key={fp.name} className="hover:bg-[#F5F7FA]">
                        <td className="py-2.5 px-4 font-medium text-[#172B43]">{fp.name}</td>
                        <td className="py-2.5 px-4 text-[#64748B]">{fp.data_type}</td>
                        <td className="py-2.5 px-4 tabular-nums text-[#64748B]">{fp.missing_count}</td>
                        <td className="py-2.5 px-4 tabular-nums text-[#64748B]">
                          {fp.kind === "numeric" ? fp.min ?? "—" : "—"}
                        </td>
                        <td className="py-2.5 px-4 tabular-nums text-[#64748B]">
                          {fp.kind === "numeric" ? fp.max ?? "—" : "—"}
                        </td>
                        <td className="py-2.5 px-4 text-[#172B43]">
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

          {/* 6. Why Was This Activity Flagged? */}
          {activeBatch.batch_explanation && (
            <Panel className="border-[#142B4A]/25">
              <PanelHeader
                title="Why Was This Activity Flagged?"
                subtitle={`Evidence-based explanation using actual ${activeBatch.batch_explanation.model_used} outputs.`}
              />
              <div className="p-5 space-y-4 text-sm text-[#172B43]">
                <p className="leading-relaxed">{activeBatch.batch_explanation.summary}</p>

                {activeBatch.batch_explanation.top_recurring_features.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-[#142B4A]">
                      Most Frequent Unusual Features Across Flagged Records
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {activeBatch.batch_explanation.top_recurring_features.map((rf) => (
                        <StatusBadge
                          key={rf.feature}
                          label={`${rf.feature} (${rf.flagged_records} flagged rows)`}
                          tone="navy"
                        />
                      ))}
                    </div>
                  </div>
                )}

                <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] px-4 py-3 text-xs text-[#64748B]">
                  {activeBatch.batch_explanation.limitation_note}{" "}
                  {activeBatch.scientific_disclaimer}
                </div>
              </div>
            </Panel>
          )}

          {/* 7. Interactive Investigation Details View (opens when a record is selected) */}
          {selectedRecord && (
            <div ref={investigationRef}>
              <Panel className="border-2 border-[#142B4A]">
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
                            className="inline-flex items-center gap-1 rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] hover:bg-[#F5F7FA] disabled:opacity-40 px-2.5 py-1.5 text-xs font-medium text-[#142B4A]"
                          >
                            <ChevronLeft className="h-3.5 w-3.5" />
                            Prev Flagged
                          </button>
                          <button
                            type="button"
                            disabled={flaggedPos >= flaggedIndices.length - 1}
                            onClick={() => openRecordInvestigation(flaggedIndices[flaggedPos + 1])}
                            className="inline-flex items-center gap-1 rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] hover:bg-[#F5F7FA] disabled:opacity-40 px-2.5 py-1.5 text-xs font-medium text-[#142B4A]"
                          >
                            Next Flagged
                            <ChevronRight className="h-3.5 w-3.5" />
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        onClick={() => setSelectedRecordIdx(null)}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-[#142B4A] hover:bg-[#243F60] px-3 py-1.5 text-xs font-semibold text-[#FFFFFF]"
                      >
                        <ArrowLeft className="h-3.5 w-3.5" />
                        Back to Analysis
                      </button>
                    </div>
                  }
                />

                <div className="p-5 space-y-5">
                  {/* Top Summary Pills */}
                  <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                    <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
                      <div className="text-[#64748B]">Original CSV Row</div>
                      <div className="mt-1 text-base font-semibold text-[#142B4A]">
                        Row #{selectedRecord.row_number ?? "N/A"}
                      </div>
                    </div>
                    <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
                      <div className="text-[#64748B]">Detection Status</div>
                      <div className="mt-1">
                        <StatusBadge
                          label={recordStatusLabel(selectedRecord, activeBatch.detection_method)}
                          tone={
                            selectedRecord.detection_category === "KNOWN_ATTACK"
                              ? "critical"
                              : selectedRecord.detection_category === "UNKNOWN_ANOMALY"
                              ? "warn"
                              : "safe"
                          }
                        />
                      </div>
                    </div>
                    <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
                      <div className="text-[#64748B]">Severity Level</div>
                      <div className="mt-1">
                        <StatusBadge
                          label={selectedRecord.threat_severity}
                          tone={severityTone(selectedRecord.threat_severity)}
                        />
                      </div>
                    </div>
                    <div className="rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3">
                      <div className="text-[#64748B]">
                        {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                          ? "Anomaly Score / Threshold"
                          : "Confidence & Anomaly Score"}
                      </div>
                      <div className="mt-1 font-semibold tabular-nums text-[#172B43]">
                        {activeBatch.detection_method === "UNSUPERVISED_ANOMALY"
                          ? `${selectedRecord.anomaly_score} (τ=${selectedRecord.anomaly_threshold})`
                          : `${selectedRecord.confidence_score}% conf · score ${selectedRecord.anomaly_score} (τ=${selectedRecord.anomaly_threshold})`}
                      </div>
                    </div>
                  </div>

                  {/* Detailed Explanation + Recommended Action */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <div className="rounded-xl border border-[#DCE4ED] bg-[#EAF1F8]/60 p-4 space-y-2">
                      <div className="text-xs font-semibold text-[#142B4A]">
                        Why This Record Was Flagged
                      </div>
                      <p className="text-sm text-[#172B43] leading-relaxed">
                        {selectedRecord.explanation}
                      </p>
                      <div className="text-xs text-[#64748B] pt-1">
                        Method: <strong>{detectionMethodLabel(activeBatch.detection_method)}</strong> · Model:{" "}
                        <strong>{selectedRecord.model_used}</strong>
                        {selectedRecord.methods_agree !== null &&
                          selectedRecord.methods_agree !== undefined && (
                            <>
                              {" "}
                              · Dual-Track Agreement:{" "}
                              <strong>{selectedRecord.methods_agree ? "Yes (Agreed)" : "No (Single Detector)"}</strong>
                            </>
                          )}
                      </div>
                    </div>

                    <div className="rounded-xl border border-[#DCE4ED] bg-[#F5F7FA] p-4 space-y-2">
                      <div className="text-xs font-semibold text-[#142B4A]">
                        Recommended Investigation Action
                      </div>
                      <p className="text-sm text-[#172B43] leading-relaxed">
                        {selectedRecord.recommended_action}
                      </p>
                      {selectedRecord.ground_truth_label && (
                        <div className="text-xs text-[#64748B] pt-1">
                          Source File Label / Meta: <strong>{selectedRecord.ground_truth_label}</strong>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Top Unusual / Contributing Feature Values */}
                  {selectedRecord.top_contributing_features &&
                    selectedRecord.top_contributing_features.length > 0 && (
                      <div className="space-y-2.5">
                        <div className="text-xs font-semibold text-[#142B4A]">
                          Important Feature Values for Row #{selectedRecord.row_number}
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                          {selectedRecord.top_contributing_features.map((feat) => (
                            <div
                              key={feat.feature}
                              className="rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-3.5 py-2.5 text-xs"
                            >
                              <div className="flex items-center justify-between">
                                <span className="font-semibold text-[#142B4A]">{feat.feature}</span>
                                <span className="font-mono font-semibold text-[#172B43]">
                                  {String(feat.value)}
                                </span>
                              </div>
                              <div className="mt-1 text-[#64748B]">{feat.interpretation}</div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                  {/* Complete Feature Values of Selected Record */}
                  {selectedRecord.record_features && (
                    <div className="space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-xs font-semibold text-[#142B4A]">
                          Complete Feature Values ({Object.keys(selectedRecord.record_features).length} columns)
                        </div>
                        <div className="relative w-64">
                          <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-2.5 top-2" />
                          <input
                            type="text"
                            value={featureSearch}
                            onChange={(e) => setFeatureSearch(e.target.value)}
                            placeholder="Filter feature name..."
                            className="w-full rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] pl-8 pr-3 py-1 text-xs text-[#172B43]"
                          />
                        </div>
                      </div>
                      <div className="max-h-64 overflow-y-auto rounded-lg border border-[#DCE4ED] bg-[#F5F7FA] p-3 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2 text-xs">
                        {Object.entries(selectedRecord.record_features)
                          .filter(([k]) =>
                            !featureSearch.trim() ||
                            k.toLowerCase().includes(featureSearch.trim().toLowerCase())
                          )
                          .map(([k, v]) => (
                            <div
                              key={k}
                              className="rounded border border-[#DCE4ED] bg-[#FFFFFF] px-2.5 py-1.5"
                            >
                              <div className="text-[11px] text-[#64748B] truncate" title={k}>
                                {k}
                              </div>
                              <div className="font-mono text-xs text-[#172B43] truncate">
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

          {/* 5. Searchable & Filterable Record-Level Results Table */}
          <Panel>
            <PanelHeader
              title="5. Record-Level Analysis"
              subtitle="Click any record below to open its full Investigation Details and exact CSV feature values."
              action={
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative">
                    <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-2.5 top-2" />
                    <input
                      type="text"
                      value={recordSearch}
                      onChange={(e) => setRecordSearch(e.target.value)}
                      placeholder="Row # or category..."
                      className="rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] pl-8 pr-3 py-1.5 text-xs text-[#172B43] w-44"
                    />
                  </div>
                </div>
              }
            />
            <div className="px-5 py-3 border-b border-[#DCE4ED] bg-[#F5F7FA] flex flex-wrap gap-2">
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
                  onClick={() => setRecordFilter(flt.id)}
                  className={`rounded-lg border px-3 py-1 text-xs font-medium transition-colors ${
                    recordFilter === flt.id
                      ? "border-[#142B4A] bg-[#142B4A] text-[#FFFFFF]"
                      : "border-[#DCE4ED] bg-[#FFFFFF] text-[#64748B] hover:text-[#172B43]"
                  }`}
                >
                  {flt.label}
                </button>
              ))}
            </div>

            <div className="overflow-x-auto max-h-96">
              {indexedFilteredRecords.length === 0 ? (
                <div className="p-6 text-center text-sm text-[#64748B]">
                  No records match the current filter or search query.
                </div>
              ) : (
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[#DCE4ED] bg-[#F5F7FA] text-[#64748B] sticky top-0">
                    <tr>
                      <th className="py-2.5 px-4 font-medium">Record</th>
                      <th className="py-2.5 px-4 font-medium">Activity / Category</th>
                      <th className="py-2.5 px-4 font-medium">Status</th>
                      <th className="py-2.5 px-4 font-medium">Severity</th>
                      <th className="py-2.5 px-4 font-medium">Detection Method</th>
                      <th className="py-2.5 px-4 font-medium">Explanation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DCE4ED]">
                    {indexedFilteredRecords.slice(0, 150).map(({ item, idx }) => {
                      const isSelected = selectedRecordIdx === idx;
                      const isFlagged = item.detection_category !== "BENIGN";
                      return (
                        <tr
                          key={`${item.flow_id}-${idx}`}
                          onClick={() => openRecordInvestigation(idx)}
                          className={`cursor-pointer transition-colors ${
                            isSelected
                              ? "bg-[#EAF1F8]"
                              : isFlagged
                              ? "bg-[#FDF6E9]/40 hover:bg-[#EAF1F8]/70"
                              : "hover:bg-[#F5F7FA]"
                          }`}
                        >
                          <td className="py-2.5 px-4 font-semibold text-[#142B4A] whitespace-nowrap">
                            Row #{item.row_number ?? idx + 1}
                          </td>
                          <td className="py-2.5 px-4 font-medium text-[#172B43]">
                            {item.predicted_class}
                          </td>
                          <td className="py-2.5 px-4">
                            <StatusBadge
                              label={recordStatusLabel(item, activeBatch.detection_method)}
                              tone={
                                item.detection_category === "KNOWN_ATTACK"
                                  ? "critical"
                                  : item.detection_category === "UNKNOWN_ANOMALY"
                                  ? "warn"
                                  : "safe"
                              }
                            />
                          </td>
                          <td className="py-2.5 px-4">
                            <StatusBadge
                              label={item.threat_severity}
                              tone={severityTone(item.threat_severity)}
                            />
                          </td>
                          <td className="py-2.5 px-4 text-[#64748B]">
                            {detectionMethodLabel(activeBatch.detection_method)}
                          </td>
                          <td className="py-2.5 px-4 text-[#64748B] max-w-md truncate">
                            {item.explanation}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
            {indexedFilteredRecords.length > 150 && (
              <div className="px-5 py-2.5 border-t border-[#DCE4ED] bg-[#F5F7FA] text-xs text-[#64748B]">
                Showing first 150 matching records. Filter by Suspicious/Flagged or search by Row # to locate specific rows.
              </div>
            )}
          </Panel>

          {/* 8. Recommended Investigation */}
          {activeBatch.recommended_actions && activeBatch.recommended_actions.length > 0 && (
            <Panel>
              <PanelHeader
                title="8. Recommended Investigation"
                subtitle="Next steps grounded strictly in the observed model results."
              />
              <ul className="p-5 space-y-2 text-sm text-[#172B43] list-disc pl-9">
                {activeBatch.recommended_actions.map((act, i) => (
                  <li key={i}>{act}</li>
                ))}
              </ul>
            </Panel>
          )}
        </div>
      )}

      {/* Recent Persisted Security Alerts */}
      <Panel>
        <PanelHeader
          title="Recent Security Alerts"
          subtitle="Latest IT and OT alerts stored in MySQL."
          action={
            <div className="flex gap-1.5">
              {(["ALL", "IT", "OT"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setDomainFilter(f)}
                  className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors ${
                    domainFilter === f
                      ? "border-[#142B4A] bg-[#142B4A] text-[#FFFFFF]"
                      : "border-[#DCE4ED] bg-[#FFFFFF] text-[#64748B] hover:text-[#172B43]"
                  }`}
                >
                  {f === "ALL" ? "All" : `${f} Only`}
                </button>
              ))}
            </div>
          }
        />
        <div className="overflow-x-auto max-h-72">
          {alerts.length === 0 ? (
            <div className="p-6 text-center text-sm text-[#64748B]">
              No security alerts recorded yet.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#DCE4ED] bg-[#F5F7FA] text-[#64748B]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Network</th>
                  <th className="py-2.5 px-4 font-medium">Finding</th>
                  <th className="py-2.5 px-4 font-medium">Severity</th>
                  <th className="py-2.5 px-4 font-medium">Source</th>
                  <th className="py-2.5 px-4 font-medium">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#DCE4ED]">
                {alerts.slice(0, 12).map((a) => (
                  <tr key={a.alert_id} className="hover:bg-[#F5F7FA]">
                    <td className="py-2.5 px-4">
                      <StatusBadge
                        label={a.domain === "OT" ? "OT" : "IT"}
                        tone={a.domain === "OT" ? "navy" : "muted"}
                      />
                    </td>
                    <td className="py-2.5 px-4 text-[#172B43]">
                      <span className="font-medium">{categoryLabel(a.detection_category)}</span>
                      <span className="text-[#64748B]"> · {a.predicted_class}</span>
                    </td>
                    <td className="py-2.5 px-4">
                      <StatusBadge label={a.threat_severity} tone={severityTone(a.threat_severity)} />
                    </td>
                    <td className="py-2.5 px-4 text-[#64748B]">{a.dataset_source}</td>
                    <td className="py-2.5 px-4 text-[#64748B] tabular-nums">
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
