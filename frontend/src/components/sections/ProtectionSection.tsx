"use client";

import React, { useEffect, useState } from "react";
import { Factory, FileUp, Monitor, Play } from "lucide-react";
import { apiRequest } from "@/lib/api";
import { AlertRecord, DetectionBatchResponse, UserProfile } from "@/lib/types";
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

export default function ProtectionSection({ token, user }: ProtectionSectionProps) {
  const canAnalyze = user.permissions.includes("ids:analyze");

  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [summary, setSummary] = useState<Record<string, number>>({});
  const [modelStatus, setModelStatus] = useState<Record<string, boolean>>({});
  const [domainFilter, setDomainFilter] = useState<"ALL" | "IT" | "OT">("ALL");

  const [scanning, setScanning] = useState(false);
  const [lastScan, setLastScan] = useState<DetectionBatchResponse | null>(null);
  const [showCsvUpload, setShowCsvUpload] = useState(false);
  const [uploadDomain, setUploadDomain] = useState<"unsw_nb15" | "ton_iot_modbus">("unsw_nb15");
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadProtectionData = async (filter: string = domainFilter) => {
    try {
      const [alertsRes, statsRes] = await Promise.all([
        apiRequest<AlertRecord[]>(`/api/detection/alerts?limit=25&domain=${filter}`, {}, token),
        apiRequest<{
          alert_summary: Record<string, number>;
          model_status: Record<string, boolean>;
        }>("/api/detection/stats", {}, token),
      ]);
      setAlerts(alertsRes);
      setSummary(statsRes.alert_summary || {});
      setModelStatus(statsRes.model_status || {});
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load protection status.");
    }
  };

  useEffect(() => {
    loadProtectionData();
  }, [token, domainFilter]);

  const runQuickScan = async (dataset: "unsw_nb15" | "ton_iot_modbus") => {
    setError(null);
    setScanning(true);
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
      setLastScan(res);
      await loadProtectionData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Traffic check failed.");
    } finally {
      setScanning(false);
    }
  };

  const handleCsvSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFile) return;
    setError(null);
    setScanning(true);
    try {
      const fd = new FormData();
      fd.append("file", uploadFile);
      fd.append("dataset_type", uploadDomain);
      fd.append("threshold_percentile", "tau_95");
      const res = await apiRequest<DetectionBatchResponse>(
        "/api/detection/upload-csv",
        { method: "POST", body: fd },
        token
      );
      setLastScan(res);
      setUploadFile(null);
      setShowCsvUpload(false);
      await loadProtectionData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "CSV inspection failed.");
    } finally {
      setScanning(false);
    }
  };

  const criticalCount = summary.critical_count || 0;
  const unknownCount = summary.unknown_anomalies || 0;
  const itOnline = Boolean(modelStatus.unsw_resnet_dl && modelStatus.unsw_zeroday_autoencoder);
  const otOnline = Boolean(modelStatus.ot_ics_rf && modelStatus.ton_iot_modbus_autoencoder);

  const overallBanner = (() => {
    if (lastScan && (lastScan.known_attack_count > 0 || lastScan.unknown_anomaly_count > 0)) {
      const hasCritical = (lastScan.severity_breakdown?.CRITICAL || 0) > 0;
      return {
        tone: (hasCritical ? "critical" : "warn") as "critical" | "warn",
        title: hasCritical
          ? "Critical Threats Detected in Latest Inspection"
          : "Suspicious Activity Requires Review",
        message: `${lastScan.domain} check found ${lastScan.known_attack_count} known threat(s) and ${lastScan.unknown_anomaly_count} unusual activity alert(s) out of ${lastScan.total_flows} records.`,
      };
    }
    if (criticalCount > 0) {
      return {
        tone: "warn" as const,
        title: "Infrastructure Protected — Past Critical Alerts Recorded",
        message: `${criticalCount} critical alert(s) and ${unknownCount} unusual activity event(s) are logged for review.`,
      };
    }
    return {
      tone: "safe" as const,
      title: "IT and OT Infrastructure Protected",
      message: "Both IT and OT intrusion detection engines are active and monitoring network activity.",
    };
  })();

  const severityTone = (sev: string) => {
    if (sev === "CRITICAL") return "critical";
    if (sev === "HIGH" || sev === "MEDIUM") return "warn";
    if (sev === "LOW") return "gold";
    return "safe";
  };

  const categoryLabel = (cat: string) => {
    if (cat === "KNOWN_ATTACK") return "Known Threat";
    if (cat === "UNKNOWN_ANOMALY") return "Unusual Activity";
    return "Normal";
  };

  return (
    <div className="space-y-6">
      <SectionIntro
        title="Infrastructure Protection"
        description="See the security condition of your IT and OT networks, inspect traffic, and review active threat alerts."
      />

      {error && (
        <div className="rounded-xl border border-[#D87568]/50 bg-[#D87568]/15 px-4 py-3 text-xs text-[#F09D92]">
          {error}
        </div>
      )}

      {/* Prominent Overall Status */}
      <StatusBanner
        tone={overallBanner.tone}
        title={overallBanner.title}
        message={overallBanner.message}
        action={
          canAnalyze && (
            <button
              type="button"
              onClick={() => setShowCsvUpload((prev) => !prev)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2F4A3C] bg-[#22372D] hover:bg-[#2A4034] px-3 py-1.5 text-xs font-medium text-[#E8E8D8] transition-colors"
            >
              <FileUp className="h-3.5 w-3.5 text-[#D9A441]" />
              {showCsvUpload ? "Close CSV Upload" : "Upload Traffic CSV"}
            </button>
          )
        }
      />

      {/* Optional Compact CSV Upload Drawer */}
      {showCsvUpload && canAnalyze && (
        <Panel>
          <PanelHeader
            title="Inspect Custom Traffic File"
            subtitle="Upload a CSV traffic or telemetry file to check for known threats and unusual activity."
          />
          <form onSubmit={handleCsvSubmit} className="p-5 flex flex-wrap items-end gap-4">
            <div>
              <label className="block text-xs font-medium text-[#A9B5A8] mb-1.5">
                Network Type
              </label>
              <select
                value={uploadDomain}
                onChange={(e) => setUploadDomain(e.target.value as "unsw_nb15" | "ton_iot_modbus")}
                className="rounded-lg border border-[#2F4A3C] bg-[#1A2C24] px-3 py-2 text-sm text-[#E8E8D8]"
              >
                <option value="unsw_nb15">IT Network Traffic</option>
                <option value="ton_iot_modbus">OT Industrial Telemetry</option>
              </select>
            </div>
            <div className="flex-1 min-w-[220px]">
              <label className="block text-xs font-medium text-[#A9B5A8] mb-1.5">
                CSV File
              </label>
              <input
                type="file"
                accept=".csv"
                onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                className="w-full text-xs text-[#A9B5A8] file:mr-3 file:rounded-lg file:border file:border-[#2F4A3C] file:bg-[#2A4034] file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-[#E8E8D8]"
              />
            </div>
            <button
              type="submit"
              disabled={!uploadFile || scanning}
              className="rounded-lg bg-[#D9A441] hover:bg-[#C69234] disabled:opacity-50 px-4 py-2 text-xs font-semibold text-[#14231D] transition-colors"
            >
              {scanning ? "Inspecting..." : "Analyze File"}
            </button>
          </form>
        </Panel>
      )}

      {/* Clear IT vs OT Infrastructure Separation */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {/* IT Network Card */}
        <Panel>
          <div className="p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="h-10 w-10 rounded-lg bg-[#2A4034] border border-[#2F4A3C] flex items-center justify-center text-[#A9C6AE]">
                  <Monitor className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-semibold text-[#E8E8D8]">IT Infrastructure</h3>
                  <p className="text-xs text-[#A9B5A8]">Corporate &amp; enterprise network traffic</p>
                </div>
              </div>
              <StatusBadge
                label={itOnline ? "Protection Active" : "Loading"}
                tone={itOnline ? "safe" : "warn"}
              />
            </div>

            <div className="grid grid-cols-2 gap-3 pt-1">
              <div className="rounded-lg border border-[#2F4A3C] bg-[#1A2C24] p-3">
                <div className="text-xs text-[#A9B5A8]">IT Alerts Logged</div>
                <div className="mt-1 text-2xl font-semibold tabular-nums text-[#E8E8D8]">
                  {summary.it_alerts ?? 0}
                </div>
              </div>
              <div className="rounded-lg border border-[#2F4A3C] bg-[#1A2C24] p-3">
                <div className="text-xs text-[#A9B5A8]">Known Threats (All)</div>
                <div className="mt-1 text-2xl font-semibold tabular-nums text-[#E6A15A]">
                  {summary.known_attacks ?? 0}
                </div>
              </div>
            </div>

            {canAnalyze && (
              <button
                type="button"
                disabled={scanning}
                onClick={() => runQuickScan("unsw_nb15")}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#D9A441] hover:bg-[#C69234] disabled:opacity-60 px-4 py-2.5 text-xs font-semibold text-[#14231D] transition-colors"
              >
                <Play className="h-3.5 w-3.5" />
                {scanning ? "Scanning..." : "Scan IT Network Traffic"}
              </button>
            )}
          </div>
        </Panel>

        {/* OT Network Card */}
        <Panel>
          <div className="p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="h-10 w-10 rounded-lg bg-[#2A4034] border border-[#D9A441]/30 flex items-center justify-center text-[#D9A441]">
                  <Factory className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-semibold text-[#E8E8D8]">OT Infrastructure</h3>
                  <p className="text-xs text-[#A9B5A8]">Industrial control &amp; sensor telemetry</p>
                </div>
              </div>
              <StatusBadge
                label={otOnline ? "Protection Active" : "Loading"}
                tone={otOnline ? "safe" : "warn"}
              />
            </div>

            <div className="grid grid-cols-2 gap-3 pt-1">
              <div className="rounded-lg border border-[#2F4A3C] bg-[#1A2C24] p-3">
                <div className="text-xs text-[#A9B5A8]">OT Alerts Logged</div>
                <div className="mt-1 text-2xl font-semibold tabular-nums text-[#E8E8D8]">
                  {summary.ot_alerts ?? 0}
                </div>
              </div>
              <div className="rounded-lg border border-[#2F4A3C] bg-[#1A2C24] p-3">
                <div className="text-xs text-[#A9B5A8]">Unusual Activity (All)</div>
                <div className="mt-1 text-2xl font-semibold tabular-nums text-[#D87568]">
                  {summary.unknown_anomalies ?? 0}
                </div>
              </div>
            </div>

            {canAnalyze && (
              <button
                type="button"
                disabled={scanning}
                onClick={() => runQuickScan("ton_iot_modbus")}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-[#D9A441]/60 bg-[#2A4034] hover:bg-[#334E40] disabled:opacity-60 px-4 py-2.5 text-xs font-semibold text-[#E8E8D8] transition-colors"
              >
                <Play className="h-3.5 w-3.5 text-[#D9A441]" />
                {scanning ? "Scanning..." : "Scan OT Sensor Telemetry"}
              </button>
            )}
          </div>
        </Panel>
      </div>

      {/* Latest Scan Breakdown (only shown when a scan ran) */}
      {lastScan && (
        <Panel>
          <PanelHeader
            title={`Latest ${lastScan.domain} Inspection Result`}
            subtitle={`Checked ${lastScan.total_flows} records from ${lastScan.dataset_source}.`}
            action={
              <StatusBadge
                label={
                  lastScan.known_attack_count + lastScan.unknown_anomaly_count > 0
                    ? "Threats Found"
                    : "All Clear"
                }
                tone={
                  lastScan.known_attack_count + lastScan.unknown_anomaly_count > 0
                    ? "critical"
                    : "safe"
                }
              />
            }
          />
          <div className="p-5 grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="rounded-lg border border-[#6BBF8E]/30 bg-[#1A2C24] p-4">
              <div className="text-xs text-[#A9B5A8]">Safe / Normal</div>
              <div className="mt-1 text-2xl font-semibold tabular-nums text-[#6BBF8E]">
                {lastScan.benign_count}
              </div>
            </div>
            <div className="rounded-lg border border-[#E6A15A]/35 bg-[#1A2C24] p-4">
              <div className="text-xs text-[#A9B5A8]">Known Threats</div>
              <div className="mt-1 text-2xl font-semibold tabular-nums text-[#E6A15A]">
                {lastScan.known_attack_count}
              </div>
            </div>
            <div className="rounded-lg border border-[#D87568]/40 bg-[#1A2C24] p-4">
              <div className="text-xs text-[#A9B5A8]">Suspicious Unknown Activity</div>
              <div className="mt-1 text-2xl font-semibold tabular-nums text-[#D87568]">
                {lastScan.unknown_anomaly_count}
              </div>
            </div>
          </div>
        </Panel>
      )}

      {/* Important Alerts Feed */}
      <Panel>
        <PanelHeader
          title="Recent Security Alerts"
          subtitle="Latest IT and OT detections recorded by the platform."
          action={
            <div className="flex gap-1.5">
              {(["ALL", "IT", "OT"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setDomainFilter(f)}
                  className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors ${
                    domainFilter === f
                      ? "border-[#D9A441] bg-[#D9A441]/15 text-[#E8E8D8]"
                      : "border-[#2F4A3C] bg-[#1A2C24] text-[#A9B5A8] hover:text-[#E8E8D8]"
                  }`}
                >
                  {f === "ALL" ? "All" : `${f} Only`}
                </button>
              ))}
            </div>
          }
        />
        <div className="overflow-x-auto max-h-80">
          {alerts.length === 0 ? (
            <div className="p-6 text-center text-sm text-[#A9B5A8]">
              No security alerts recorded yet. Run an IT or OT scan above to inspect traffic.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2F4A3C] bg-[#1A2C24] text-[#A9B5A8]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Network</th>
                  <th className="py-2.5 px-4 font-medium">Finding</th>
                  <th className="py-2.5 px-4 font-medium">Severity</th>
                  <th className="py-2.5 px-4 font-medium">Source</th>
                  <th className="py-2.5 px-4 font-medium">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2F4A3C]">
                {alerts.slice(0, 15).map((a) => (
                  <tr key={a.alert_id} className="hover:bg-[#2A4034]/60">
                    <td className="py-2.5 px-4">
                      <StatusBadge
                        label={a.domain === "OT" ? "OT" : "IT"}
                        tone={a.domain === "OT" ? "gold" : "muted"}
                      />
                    </td>
                    <td className="py-2.5 px-4 text-[#E8E8D8]">
                      <span className="font-medium">{categoryLabel(a.detection_category)}</span>
                      <span className="text-[#A9B5A8]"> · {a.predicted_class}</span>
                    </td>
                    <td className="py-2.5 px-4">
                      <StatusBadge label={a.threat_severity} tone={severityTone(a.threat_severity)} />
                    </td>
                    <td className="py-2.5 px-4 text-[#A9B5A8]">{a.dataset_source}</td>
                    <td className="py-2.5 px-4 text-[#A9B5A8] tabular-nums">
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
