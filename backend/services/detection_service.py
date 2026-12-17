"""
RESINET-IDAM: IT-OT Hybrid Intrusion Detection Service
Performs real ML & PyTorch Deep Learning inference across IT and OT pipelines,
processing all valid CSV rows with batched inference and per-record explanations.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple
import uuid
import numpy as np
import pandas as pd
import torch
from fastapi import HTTPException

from backend.core.config import settings
from backend.db.connection import db
from backend.services.iam_service import log_audit_event
from backend.services.ml_registry import ml_registry
from src.config import TON_IOT_DEVICES
from src.data.loaders import UNSWLoader
from src.pipelines.train_ot_ton_iot import DEVICE_ENCODERS, META_COLS


_RUNTIME_CACHE_DIR = settings.runtime_cache_dir
_LATEST_DETECTION_FILE = _RUNTIME_CACHE_DIR / "latest_detection_state.json"
_REPORTS_CACHE_DIR = _RUNTIME_CACHE_DIR / "reports"
_MAX_CACHED_REPORTS = 25
_REPORT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,80}$")


def _read_latest_state_raw() -> Dict[str, Any]:
    if not _LATEST_DETECTION_FILE.exists():
        return {
            "latest_upload": None,
            "latest_it_benchmark": None,
            "latest_ot_benchmark": None,
            "active_key": None,
            "upload_history": [],
        }
    try:
        data = json.loads(_LATEST_DETECTION_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {
                "latest_upload": data.get("latest_upload"),
                "latest_it_benchmark": data.get("latest_it_benchmark"),
                "latest_ot_benchmark": data.get("latest_ot_benchmark"),
                "active_key": data.get("active_key"),
                "upload_history": list(data.get("upload_history") or []),
            }
    except Exception:
        pass
    return {
        "latest_upload": None,
        "latest_it_benchmark": None,
        "latest_ot_benchmark": None,
        "active_key": None,
        "upload_history": [],
    }


def _write_latest_state_raw(state: Dict[str, Any]) -> None:
    try:
        _RUNTIME_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp_path = _LATEST_DETECTION_FILE.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(state), encoding="utf-8")
        tmp_path.replace(_LATEST_DETECTION_FILE)
    except Exception:
        pass


def _write_report_snapshot(report_id: str, result: Dict[str, Any]) -> None:
    try:
        _REPORTS_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        target = _REPORTS_CACHE_DIR / f"{report_id}.json"
        tmp_path = _REPORTS_CACHE_DIR / f"{report_id}.tmp"
        tmp_path.write_text(json.dumps(result), encoding="utf-8")
        tmp_path.replace(target)

        # Keep bounded storage of historical reports
        existing = sorted(_REPORTS_CACHE_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for stale in existing[_MAX_CACHED_REPORTS:]:
            try:
                stale.unlink()
            except Exception:
                pass
    except Exception:
        pass


def get_detection_report_by_id(report_id: str) -> Optional[Dict[str, Any]]:
    if not report_id or not _REPORT_ID_RE.match(report_id):
        return None
    target = _REPORTS_CACHE_DIR / f"{report_id}.json"
    if target.exists():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            return None
    # Fallback: check current active latest slots in case report_id matches in latest state
    state = _read_latest_state_raw()
    for key in ("latest_upload", "latest_it_benchmark", "latest_ot_benchmark"):
        candidate = state.get(key)
        if isinstance(candidate, dict) and candidate.get("report_id") == report_id:
            return candidate
    return None


def save_latest_detection_state(slot: str, result: Dict[str, Any]) -> None:
    state = _read_latest_state_raw()
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    report_id = result.get("report_id") or f"rpt-{slot}-{int(now_dt.timestamp() * 1000)}-{uuid.uuid4().hex[:8]}"
    result["report_id"] = report_id
    _write_report_snapshot(report_id, result)

    if slot == "it_benchmark":
        state["latest_it_benchmark"] = result
        state["active_key"] = "it_benchmark"
    elif slot == "ot_benchmark":
        state["latest_ot_benchmark"] = result
        state["active_key"] = "ot_benchmark"
    elif slot == "upload":
        state["latest_upload"] = result
        state["active_key"] = "upload"
        hist = list(state.get("upload_history") or [])
        hist_entry = {
            "id": f"{now_iso}-{result.get('filename') or 'csv'}",
            "report_id": report_id,
            "filename": result.get("filename") or "uploaded.csv",
            "uploadedAt": now_iso,
            "status": "COMPLETED",
            "domain": result.get("domain"),
            "totalAnalyzed": result.get("total_flows"),
            "suspiciousCount": int(result.get("known_attack_count", 0)) + int(result.get("unknown_anomaly_count", 0)),
        }
        state["upload_history"] = [hist_entry] + hist[:7]
    _write_latest_state_raw(state)


def record_failed_upload_history(filename: str, error_message: str) -> None:
    state = _read_latest_state_raw()
    now_iso = datetime.now(timezone.utc).isoformat()
    hist = list(state.get("upload_history") or [])
    hist_entry = {
        "id": f"{now_iso}-{filename}",
        "filename": filename,
        "uploadedAt": now_iso,
        "status": "FAILED",
        "errorMessage": error_message,
    }
    state["upload_history"] = [hist_entry] + hist[:7]
    _write_latest_state_raw(state)


def _compact_batch_slot(slot_data: Any) -> Any:
    if not isinstance(slot_data, dict):
        return slot_data
    compact = dict(slot_data)
    compact["results"] = []
    return compact


def get_latest_detection_state(compact: bool = False) -> Dict[str, Any]:
    state = _read_latest_state_raw()
    if not compact:
        return state
    active_key = state.get("active_key")
    slot_map = {
        "upload": "latest_upload",
        "it_benchmark": "latest_it_benchmark",
        "ot_benchmark": "latest_ot_benchmark",
    }
    active_field = slot_map.get(active_key or "")
    for field in ("latest_upload", "latest_it_benchmark", "latest_ot_benchmark"):
        if field != active_field and state.get(field) is not None:
            state[field] = _compact_batch_slot(state[field])
    return state


# Runtime-mutable adaptive thresholds (can be updated/rolled back via Adaptive Monitoring)
ADAPTIVE_THRESHOLDS: Dict[str, float] = {}

_INFER_BATCH_SIZE = 2048
_FULL_DICT_ROW_LIMIT = 500

_CATEGORICAL_OR_ENCODED_COLS = {
    "xProt",
    "xServ",
    "xState",
    "is_ftp_login",
    "is_sm_ips_ports",
    "label",
    "attack_cat",
    "Label",
    "malware",
    "meta.direction",
    "temp_condition",
    "door_state",
    "sphone_signal",
    "motion_status",
    "light_status",
    "ac_state",
    "date",
    "time",
    "inferred_scenario_meta",
    "source_file",
    "device_type",
    "global_session_id",
    "ip.session_id",
    "id",
}


def get_effective_threshold(key: str, default_val: float) -> float:
    return ADAPTIVE_THRESHOLDS.get(key, default_val)


def set_effective_threshold(key: str, new_val: float) -> None:
    ADAPTIVE_THRESHOLDS[key] = float(new_val)


def _record_monitoring_psi(
    dataset_key: str,
    domain: str,
    source_label: str,
    X_batch: np.ndarray,
    feature_cols: List[str],
    scores_batch: np.ndarray,
    threshold: float,
    items: List[Dict[str, Any]],
    user_id: Optional[int],
    username: str,
    ip_source: str,
    probs_batch: Optional[np.ndarray] = None,
    is_upload: bool = False,
) -> None:
    try:
        from backend.services.monitoring_service import record_uploaded_batch_monitoring

        known_cnt = sum(1 for x in items if x["detection_category"] == "KNOWN_ATTACK")
        unknown_cnt = sum(1 for x in items if x["detection_category"] == "UNKNOWN_ANOMALY")
        record_uploaded_batch_monitoring(
            dataset_key=dataset_key,
            domain=domain,
            source_label=source_label,
            X_batch=X_batch,
            feature_cols=feature_cols,
            scores_batch=scores_batch,
            threshold=threshold,
            known_attacks=known_cnt,
            unknown_anomalies=unknown_cnt,
            user_id=user_id,
            username=username,
            ip_source=ip_source,
            probs_batch=probs_batch,
            run_mode="UPLOADED_BATCH" if is_upload else "SIMULATED_STREAM",
        )
    except Exception:
        pass


def _safe_json_scalar(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, (np.bool_, bool)):
        return bool(val)
    if isinstance(val, (np.integer, int)):
        return int(val)
    if isinstance(val, (np.floating, float)):
        f = float(val)
        if not np.isfinite(f):
            return None
        return round(f, 6)
    if pd.isna(val):
        return None
    return str(val)


def _serialize_row_dict(row_series: pd.Series) -> Dict[str, Any]:
    return {str(col): _safe_json_scalar(row_series[col]) for col in row_series.index}


def _serialize_row_values(row_series: pd.Series) -> List[Any]:
    return [_safe_json_scalar(row_series[col]) for col in row_series.index]


def _build_dataset_profile(
    df_source: pd.DataFrame,
    detected_type: str,
    domain: str,
    filename: Optional[str],
    file_size_bytes: Optional[int],
    records_analyzed: int,
    processing_status: str,
) -> Dict[str, Any]:
    total_rows = int(len(df_source))
    num_cols = int(len(df_source.columns))
    missing_total = int(df_source.isna().sum().sum())
    duplicate_rows = int(df_source.duplicated().sum())
    records_skipped = max(0, total_rows - int(records_analyzed))

    feature_profiles: List[Dict[str, Any]] = []
    for col in df_source.columns:
        col_str = str(col)
        series = df_source[col]
        missing_count = int(series.isna().sum())
        is_numeric_dtype = pd.api.types.is_numeric_dtype(series)
        is_cat = (col_str in _CATEGORICAL_OR_ENCODED_COLS) or (not is_numeric_dtype)

        if is_cat:
            non_null = series.dropna().astype(str)
            vc = non_null.value_counts().head(5)
            top_values = [
                {
                    "value": str(k),
                    "count": int(v),
                    "pct": round((int(v) / max(1, len(non_null))) * 100.0, 1),
                }
                for k, v in vc.items()
            ]
            feature_profiles.append({
                "name": col_str,
                "data_type": "encoded/categorical" if is_numeric_dtype else "categorical",
                "kind": "categorical",
                "missing_count": missing_count,
                "distinct_count": int(non_null.nunique()),
                "min": None,
                "max": None,
                "mean": None,
                "top_values": top_values,
            })
        else:
            num_series = pd.to_numeric(series, errors="coerce")
            finite_vals = num_series[np.isfinite(num_series)]
            if len(finite_vals) > 0:
                min_v = round(float(finite_vals.min()), 4)
                max_v = round(float(finite_vals.max()), 4)
                mean_v = round(float(finite_vals.mean()), 4)
            else:
                min_v = max_v = mean_v = None
            feature_profiles.append({
                "name": col_str,
                "data_type": str(series.dtype),
                "kind": "numeric",
                "missing_count": missing_count,
                "distinct_count": int(finite_vals.nunique()),
                "min": min_v,
                "max": max_v,
                "mean": mean_v,
                "top_values": [],
            })

    return {
        "filename": filename or "Benchmark Sample",
        "detected_dataset_type": detected_type,
        "domain": domain,
        "file_size_bytes": file_size_bytes,
        "total_rows_in_file": total_rows,
        "num_columns": num_cols,
        "records_analyzed": int(records_analyzed),
        "records_skipped": records_skipped,
        "missing_values_total": missing_total,
        "duplicate_rows": duplicate_rows,
        "processing_status": processing_status,
        "feature_profiles": feature_profiles,
    }


def _persist_alerts(items: List[Dict[str, Any]], user_id: Optional[int]) -> None:
    rows = []
    for item in items:
        if item["detection_category"] == "BENIGN":
            continue
        rows.append((
            item["flow_id"][:64],
            item["domain"],
            item["dataset_source"][:64],
            item["model_used"][:64],
            item["detection_category"],
            item["predicted_class"][:64],
            float(item["confidence_score"]),
            float(item["anomaly_score"]),
            float(item["anomaly_threshold"]),
            bool(item["is_potential_zero_day"]),
            item["threat_severity"],
            "N/A",
            "N/A",
            0,
            user_id,
        ))
    if not rows:
        return
    try:
        db.execute_many(
            """
            INSERT INTO resinet_detection_alerts (
                flow_id, domain, dataset_source, detection_engine, detection_category,
                predicted_class, confidence_score, anomaly_score, anomaly_threshold,
                is_potential_zero_day, threat_severity, source_ip, dest_ip, dest_port, initiated_by
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            rows[:250],
        )
    except Exception:
        pass


def _build_batch_explanation_and_actions(
    domain: str,
    model_used: str,
    detection_method: str,
    items: List[Dict[str, Any]],
) -> tuple[Dict[str, Any], List[str]]:
    flagged = [it for it in items if it["detection_category"] != "BENIGN"]
    known_n = sum(1 for it in items if it["detection_category"] == "KNOWN_ATTACK")
    unknown_n = sum(1 for it in items if it["detection_category"] == "UNKNOWN_ANOMALY")

    feat_freq: Dict[str, int] = {}
    for it in flagged:
        for fc in it.get("top_contributing_features", [])[:3]:
            fname = str(fc.get("feature", ""))
            if fname:
                feat_freq[fname] = feat_freq.get(fname, 0) + 1
    top_batch_features = [
        {"feature": k, "flagged_records": v}
        for k, v in sorted(feat_freq.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    agree_flagged = sum(1 for it in flagged if it.get("methods_agree") is True)
    disagree_flagged = sum(1 for it in flagged if it.get("methods_agree") is False)

    if not flagged:
        summary = f"All {len(items)} analysed records remained within expected normal bounds under {model_used}."
        actions = ["No immediate incident response required."]
    elif detection_method == "UNSUPERVISED_ANOMALY":
        summary = (
            f"{unknown_n} of {len(items)} telemetry records exceeded learned baseline thresholds under {model_used} "
            "(unsupervised statistical deviation; no confirmed attack categories exist in ToN_IoT)."
        )
        actions = ["Inspect flagged telemetry records for sensor shifts or maintenance activity."]
    elif detection_method == "LABELLED_CLASSIFICATION":
        summary = f"Supervised classification ({model_used}) flagged {known_n} OT malware/scan record(s) out of {len(items)}."
        actions = ["Verify flagged SCADA/Modbus sessions against authorised engineering operations."]
    else:
        summary = f"Dual-track detection ({model_used}) flagged {known_n} known attack(s) and {unknown_n} unknown anomaly candidate(s)."
        actions = ["Prioritise flagged flows for packet and host verification."]

    batch_explanation = {
        "summary": summary,
        "model_used": model_used,
        "detection_method": detection_method,
        "flagged_count": len(flagged),
        "known_attack_count": known_n,
        "unknown_anomaly_count": unknown_n,
        "dual_track_agreement_count": agree_flagged,
        "dual_track_disagreement_count": disagree_flagged,
        "top_recurring_features": top_batch_features,
        "limitation_note": "Feature contributions provide investigative evidence rather than causal proof.",
    }
    return batch_explanation, actions


def _summarize_results(
    domain: str,
    dataset_source: str,
    items: List[Dict[str, Any]],
    disclaimer: str,
    model_used: Optional[str] = None,
    detection_method: Optional[str] = None,
    filename: Optional[str] = None,
    rows_in_file: Optional[int] = None,
    processing_status: str = "COMPLETED",
    dataset_profile: Optional[Dict[str, Any]] = None,
    feature_names: Optional[List[str]] = None,
    skipped_reasons: Optional[List[str]] = None,
) -> Dict[str, Any]:
    sev_counts: Dict[str, int] = {}
    cls_counts: Dict[str, int] = {}
    benign_n = 0
    known_n = 0
    unknown_n = 0
    zd_n = 0
    for it in items:
        sev = it["threat_severity"]
        cls = it["predicted_class"]
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        cls_counts[cls] = cls_counts.get(cls, 0) + 1
        if it["detection_category"] == "BENIGN":
            benign_n += 1
        elif it["detection_category"] == "KNOWN_ATTACK":
            known_n += 1
        else:
            unknown_n += 1
        if it["is_potential_zero_day"]:
            zd_n += 1

    resolved_model = model_used or (items[0]["model_used"] if items else "N/A")
    resolved_method = detection_method or "HYBRID_DUAL_TRACK"
    batch_explanation, rec_actions = _build_batch_explanation_and_actions(
        domain=domain,
        model_used=resolved_model,
        detection_method=resolved_method,
        items=items,
    )

    return {
        "domain": domain,
        "dataset_source": dataset_source,
        "filename": filename,
        "rows_in_file": rows_in_file if rows_in_file is not None else len(items),
        "model_used": resolved_model,
        "detection_method": resolved_method,
        "processing_status": processing_status,
        "total_flows": len(items),
        "benign_count": benign_n,
        "known_attack_count": known_n,
        "unknown_anomaly_count": unknown_n,
        "potential_zero_day_count": zd_n,
        "severity_breakdown": sev_counts,
        "class_breakdown": cls_counts,
        "scientific_disclaimer": disclaimer,
        "feature_names": feature_names or [],
        "skipped_reasons": skipped_reasons or [],
        "dataset_profile": dataset_profile,
        "batch_explanation": batch_explanation,
        "recommended_actions": rec_actions,
        "results": items,
    }


def _extract_valid_numeric_rows(
    df_in: pd.DataFrame,
    feature_cols: List[str],
    schema_label: str,
) -> Tuple[np.ndarray, np.ndarray, List[str]]:
    missing = [c for c in feature_cols if c not in df_in.columns]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"CSV is missing {len(missing)} required {schema_label} column(s): {', '.join(missing[:5])}.",
        )

    n_rows = len(df_in)
    valid_mask = np.ones(n_rows, dtype=bool)
    numeric_arrays: List[np.ndarray] = []
    bad_nan_cols: List[str] = []
    bad_inf_cols: List[str] = []

    for col in feature_cols:
        series = pd.to_numeric(df_in[col], errors="coerce")
        arr = series.to_numpy(dtype=np.float64)
        nan_mask = np.isnan(arr)
        inf_mask = (~nan_mask) & (~np.isfinite(arr))
        if nan_mask.any():
            bad_nan_cols.append(col)
        if inf_mask.any():
            bad_inf_cols.append(col)
        valid_mask &= (~nan_mask) & (~inf_mask)
        numeric_arrays.append(arr)

    valid_positions = np.flatnonzero(valid_mask)
    if len(valid_positions) == 0:
        if bad_inf_cols and not bad_nan_cols:
            raise HTTPException(
                status_code=400,
                detail=f"CSV contains infinite (Inf) values in {schema_label} feature column(s): {', '.join(bad_inf_cols[:5])}.",
            )
        raise HTTPException(
            status_code=400,
            detail=f"CSV contains missing or non-numeric values in {schema_label} feature column(s): {', '.join(bad_nan_cols[:5])}.",
        )

    skipped_reasons: List[str] = []
    invalid_positions = np.flatnonzero(~valid_mask)
    for pos in invalid_positions[:15]:
        skipped_reasons.append(
            f"Row #{int(pos) + 1}: skipped due to missing, non-numeric, or infinite value(s)."
        )
    if len(invalid_positions) > 15:
        skipped_reasons.append(f"...and {len(invalid_positions) - 15} additional invalid row(s) skipped.")

    X_mat = np.column_stack([arr[valid_positions] for arr in numeric_arrays])
    return X_mat, valid_positions, skipped_reasons


def _encode_ton_iot_rows(
    df_in: pd.DataFrame,
    device: str,
    feature_cols: List[str],
) -> Tuple[np.ndarray, np.ndarray, List[str]]:
    missing = [c for c in feature_cols if c not in df_in.columns]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"CSV is missing required ToN_IoT ({device}) column(s): {', '.join(missing)}.",
        )

    df_enc = df_in.copy()
    encoders = DEVICE_ENCODERS.get(device, {})
    cat_valid = np.ones(len(df_enc), dtype=bool)
    cat_bad_cols: List[str] = []

    for col, mapping in encoders.items():
        na_mask = df_enc[col].isna().to_numpy()
        raw_vals = df_enc[col].astype(str).str.strip().str.lower()
        numeric_fallback = pd.to_numeric(raw_vals, errors="coerce")
        mapped = raw_vals.map(mapping)
        valid_num = numeric_fallback.isin([0.0, 1.0])
        resolved = mapped.where(mapped.notna(), numeric_fallback.where(valid_num, np.nan))
        col_invalid = na_mask | resolved.isna().to_numpy()
        if col_invalid.any():
            cat_bad_cols.append(col)
        cat_valid &= ~col_invalid
        df_enc[col] = resolved.astype(np.float64)

    if not cat_valid.any():
        col_name = cat_bad_cols[0] if cat_bad_cols else "categorical"
        allowed = ", ".join(encoders.get(col_name, {}).keys())
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported or empty values in column '{col_name}' for ToN_IoT ({device}). Allowed: {allowed} (or 0/1).",
        )

    X_mat, valid_positions, skipped_reasons = _extract_valid_numeric_rows(df_enc, feature_cols, f"ToN_IoT ({device})")
    return X_mat, valid_positions, skipped_reasons


def _ae_baseline_vector(preproc: Any) -> np.ndarray:
    centers = np.asarray(preproc.center_, dtype=np.float64)
    log_mask = np.asarray(preproc.log_mask, dtype=bool)
    return np.where(log_mask, np.expm1(centers), centers)


def _ae_top_features(
    row_raw: pd.Series,
    feature_cols: List[str],
    sq_err_row: np.ndarray,
    baseline_vec: np.ndarray,
    top_k: int = 5,
) -> List[Dict[str, Any]]:
    total_err = float(np.sum(sq_err_row))
    top_indices = np.argsort(sq_err_row)[::-1][:top_k]
    out: List[Dict[str, Any]] = []
    for j in top_indices:
        fname = feature_cols[int(j)]
        err_val = float(sq_err_row[int(j)])
        share = round((err_val / max(total_err, 1e-12)) * 100.0, 1) if total_err > 0 else 0.0
        actual_val = _safe_json_scalar(row_raw[fname])
        base_val = round(float(baseline_vec[int(j)]), 4)
        out.append({
            "feature": fname,
            "value": actual_val,
            "baseline_reference": base_val,
            "contribution_pct": share,
            "metric_label": "Reconstruction Error Share",
            "interpretation": f"Observed {actual_val} vs learned normal median {base_val} ({share}% of reconstruction error).",
        })
    return out


def _weighted_baseline_top_features(
    row_vals: np.ndarray,
    feature_cols: List[str],
    baseline_center: np.ndarray,
    baseline_scale: np.ndarray,
    importances: np.ndarray,
    top_k: int = 5,
) -> List[Dict[str, Any]]:
    safe_scale = np.where(np.abs(baseline_scale) > 1e-6, np.abs(baseline_scale), 1.0)
    z_dev = np.abs(row_vals - baseline_center) / safe_scale
    rank_score = importances * np.log1p(z_dev)
    if float(np.sum(rank_score)) <= 0.0:
        rank_score = z_dev
    top_indices = np.argsort(rank_score)[::-1][:top_k]
    out: List[Dict[str, Any]] = []
    for j in top_indices:
        idx_j = int(j)
        fname = feature_cols[idx_j]
        actual_val = round(float(row_vals[idx_j]), 4)
        base_val = round(float(baseline_center[idx_j]), 4)
        imp_pct = round(float(importances[idx_j]) * 100.0, 2)
        z_val = round(float(z_dev[idx_j]), 2)
        out.append({
            "feature": fname,
            "value": actual_val,
            "baseline_reference": base_val,
            "contribution_pct": imp_pct,
            "deviation_z": z_val,
            "metric_label": "Model Weight / Baseline Shift",
            "interpretation": f"Observed {actual_val} vs baseline {base_val} ({z_val}x baseline spread; model importance {imp_pct}%).",
        })
    return out


def _get_schema_registry() -> Dict[str, Dict[str, Any]]:
    schemas: Dict[str, Dict[str, Any]] = {}

    unsw_resnet = ml_registry.get_unsw_resnet()
    if unsw_resnet is not None:
        _, res_preproc, _ = unsw_resnet
        schemas["unsw_nb15"] = {
            "domain": "IT",
            "label": "UNSW-NB15 (IT Network Flow)",
            "features": list(res_preproc.feature_names),
        }

    cic_df = ml_registry.get_cicids_sample_df()
    if not cic_df.empty:
        schemas["cicids2017"] = {
            "domain": "IT",
            "label": "CIC-IDS2017 (IT Network Flow)",
            "features": [c for c in cic_df.columns if c not in ("source_file", "Label")],
        }

    try:
        ics_df = ml_registry.get_ot_ics_data()
        schemas["ot_ics"] = {
            "domain": "OT",
            "label": "CERTH/ITI OT-ICS (Industrial SCADA/Modbus)",
            "features": [c for c in ics_df.columns if c not in ("ip.session_id", "source_file", "global_session_id", "malware")],
        }
    except Exception:
        pass

    for dev in TON_IOT_DEVICES:
        try:
            dev_df = ml_registry.get_ton_iot_data(dev)
            schemas[f"ton_iot_{dev}"] = {
                "domain": "OT",
                "label": f"ToN_IoT {dev.replace('_', ' ').title()} (OT Telemetry)",
                "features": [c for c in dev_df.columns if c not in META_COLS],
            }
        except Exception:
            pass

    return schemas


def _detect_csv_schema(columns: List[str]) -> str:
    col_set = set(columns)
    schemas = _get_schema_registry()

    exact_matches: List[str] = []
    for key, info in schemas.items():
        req = set(info["features"])
        if req and req.issubset(col_set):
            exact_matches.append(key)

    if len(exact_matches) == 1:
        return exact_matches[0]

    if len(exact_matches) > 1:
        labels = ", ".join(schemas[k]["label"] for k in exact_matches)
        raise HTTPException(
            status_code=422,
            detail=f"Ambiguous CSV schema: columns match multiple supported datasets ({labels}). Please choose the exact IT or OT dataset type manually.",
        )

    best_key = None
    best_ratio = 0.0
    best_missing: List[str] = []
    for key, info in schemas.items():
        req = info["features"]
        overlap = sum(1 for c in req if c in col_set)
        ratio = overlap / max(1, len(req))
        if ratio > best_ratio:
            best_ratio = ratio
            best_key = key
            best_missing = [c for c in req if c not in col_set]

    if best_key and best_ratio >= 0.4:
        raise HTTPException(
            status_code=400,
            detail=(
                f"CSV resembles {schemas[best_key]['label']}, but is missing {len(best_missing)} required column(s) "
                f"(for example: {', '.join(best_missing[:5])})."
            ),
        )

    raise HTTPException(
        status_code=400,
        detail=(
            "Unsupported CSV format: columns do not match any supported IT (UNSW-NB15, CIC-IDS2017) "
            "or OT (OT-ICS, ToN_IoT Modbus/Fridge/Thermostat/Weather/Garage Door/GPS Tracker/Motion Light) dataset. "
            "If your file matches one of these schemas, select the dataset type explicitly."
        ),
    )


def analyze_unsw_sample(
    sample_size: int,
    threshold_key: str,
    partition: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
) -> Dict[str, Any]:
    resnet_bundle = ml_registry.get_unsw_resnet()
    ae_bundle = ml_registry.get_unsw_autoencoder()
    if resnet_bundle is None or ae_bundle is None:
        raise HTTPException(status_code=503, detail="UNSW-NB15 Deep Learning models not yet trained.")

    resnet, res_preproc, _ = resnet_bundle
    ae, ae_preproc, ae_meta = ae_bundle
    _, df_orig, df_dec = ml_registry.get_unsw_data()
    df_src = df_orig if partition == "original_test" else df_dec
    feature_cols = UNSWLoader.get_feature_columns(df_src)

    n_half = max(1, sample_size // 2)
    df_norm = df_src[df_src["label"] == 0]
    df_atk = df_src[df_src["label"] == 1]
    s_norm = df_norm.sample(n=min(n_half, len(df_norm)), random_state=42)
    s_atk = df_atk.sample(n=min(sample_size - len(s_norm), len(df_atk)), random_state=42)
    df_sample = pd.concat([s_norm, s_atk]).sample(frac=1.0, random_state=42).reset_index(drop=True)

    return _run_unsw_inference(
        df_sample,
        feature_cols,
        resnet,
        res_preproc,
        ae,
        ae_preproc,
        ae_meta,
        threshold_key,
        user_id,
        username,
        ip_source,
        filename=None,
        file_size_bytes=None,
    )


def _run_unsw_inference(
    df_in: pd.DataFrame,
    feature_cols: List[str],
    resnet: Any,
    res_preproc: Any,
    ae: Any,
    ae_preproc: Any,
    ae_meta: Dict[str, Any],
    threshold_key: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
    filename: Optional[str] = None,
    file_size_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    X_raw, valid_positions, skipped_reasons = _extract_valid_numeric_rows(df_in, feature_cols, "UNSW-NB15")
    n_valid = len(valid_positions)
    status_label = "COMPLETED" if not skipped_reasons else f"COMPLETED_WITH_{len(df_in) - n_valid}_SKIPPED"
    profile = _build_dataset_profile(df_in, "UNSW-NB15", "IT", filename or "UNSW-NB15 Sample", file_size_bytes, n_valid, status_label)

    # Batched PyTorch inference to avoid memory spikes on large CSVs
    probs_list: List[np.ndarray] = []
    ae_scores_list: List[np.ndarray] = []
    ae_sq_list: List[np.ndarray] = []
    with torch.no_grad():
        for start in range(0, n_valid, _INFER_BATCH_SIZE):
            X_chunk = X_raw[start : start + _INFER_BATCH_SIZE]
            X_res = res_preproc.transform(X_chunk)
            X_ae = ae_preproc.transform(X_chunk)
            probs_list.append(torch.sigmoid(resnet(torch.from_numpy(X_res))).numpy())
            sc, sq = ae.reconstruction_error(torch.from_numpy(X_ae))
            ae_scores_list.append(sc)
            ae_sq_list.append(sq)

    probs = np.concatenate(probs_list)
    ae_scores = np.concatenate(ae_scores_list)
    ae_sq_err = np.vstack(ae_sq_list)

    base_tau = float(ae_meta["calibrated_thresholds"][threshold_key])
    eff_tau = get_effective_threshold(f"unsw_ae:{threshold_key}", base_tau)
    baseline_vec = _ae_baseline_vector(ae_preproc)

    has_label = "label" in df_in.columns
    include_full_dict = n_valid <= _FULL_DICT_ROW_LIMIT
    all_cols = [str(c) for c in df_in.columns]

    items: List[Dict[str, Any]] = []
    for i, orig_pos in enumerate(valid_positions):
        row_series = df_in.iloc[int(orig_pos)]
        row_num = int(orig_pos) + 1
        prob_atk = float(probs[i])
        anom_mse = float(ae_scores[i])
        is_known_atk = prob_atk >= 0.5
        is_anom = anom_mse >= eff_tau
        methods_agree = is_known_atk == is_anom

        top_feats = _ae_top_features(row_series, feature_cols, ae_sq_err[i], baseline_vec, top_k=5)
        lead_feat = top_feats[0] if top_feats else None
        lead_desc = (
            f"Primary deviation in '{lead_feat['feature']}' ({lead_feat['value']} vs normal median {lead_feat['baseline_reference']})."
            if lead_feat
            else ""
        )

        if is_known_atk:
            cat = "KNOWN_ATTACK"
            pred_cls = "Attack (UNSW Known Pattern)"
            conf = round(prob_atk * 100.0, 2)
            sev = "CRITICAL" if prob_atk >= 0.90 else ("HIGH" if prob_atk >= 0.70 else "MEDIUM")
            zd = False
            agree_txt = (
                f"Both ResNetTabular (confidence {conf}%) and the normal-only Autoencoder (MSE {anom_mse:.4f} >= {eff_tau:.4f}) flagged this record."
                if methods_agree
                else f"ResNetTabular classified this flow as a known attack pattern (confidence {conf}%), while Autoencoder MSE ({anom_mse:.4f}) remained below threshold ({eff_tau:.4f})."
            )
            explanation = f"Row #{row_num}: {agree_txt} {lead_desc}".strip()
            rec_action = "Inspect source/destination flow metrics and verify whether this network connection was authorised."
        elif is_anom:
            cat = "UNKNOWN_ANOMALY"
            pred_cls = "Unknown Anomaly (Potential Zero-Day)"
            conf = round((1.0 - prob_atk) * 100.0, 2)
            sev = "HIGH" if anom_mse >= eff_tau * 2.0 else "MEDIUM"
            zd = True
            explanation = (
                f"Row #{row_num}: ResNetTabular did not classify a known attack pattern (normal score {conf}%), "
                f"but the normal-only Autoencoder reconstruction error ({anom_mse:.4f}) exceeded threshold ({eff_tau:.4f}). {lead_desc}"
            ).strip()
            rec_action = "Review this unseen pattern manually to determine if it represents benign new traffic or a potential zero-day threat."
        else:
            cat = "BENIGN"
            pred_cls = "Normal"
            conf = round((1.0 - prob_atk) * 100.0, 2)
            sev = "BENIGN"
            zd = False
            explanation = (
                f"Row #{row_num}: Classified as normal by ResNetTabular ({conf}% benign confidence) with Autoencoder MSE ({anom_mse:.4f}) below threshold ({eff_tau:.4f})."
            )
            rec_action = "No investigation required."

        gt = None
        if has_label:
            try:
                gt = "Attack" if int(row_series["label"]) == 1 else "Normal"
            except (TypeError, ValueError):
                gt = str(row_series["label"])

        flow_id = f"UNSW-{row_series['id']}" if "id" in df_in.columns else f"UNSW-ROW-{row_num}"
        items.append({
            "flow_id": flow_id,
            "row_number": row_num,
            "domain": "IT",
            "dataset_source": "UNSW-NB15",
            "detection_category": cat,
            "predicted_class": pred_cls,
            "ground_truth_label": gt,
            "confidence_score": conf,
            "anomaly_score": round(anom_mse, 6),
            "anomaly_threshold": round(eff_tau, 6),
            "is_potential_zero_day": zd,
            "threat_severity": sev,
            "model_used": "ResNetTabular + ZeroDayAutoencoder",
            "notes": "Autoencoder reconstruction MSE flagged outside normal D5 manifold." if zd else None,
            "methods_agree": methods_agree,
            "supervised_prediction": "Known Attack" if is_known_atk else "Normal",
            "anomaly_detector_flagged": is_anom,
            "explanation": explanation,
            "recommended_action": rec_action,
            "top_contributing_features": top_feats,
            "record_features": _serialize_row_dict(row_series) if include_full_dict else None,
            "record_values": None if include_full_dict else _serialize_row_values(row_series),
        })

    _persist_alerts(items, user_id)
    src_note = f"file={filename}" if filename else "sample_partition"
    log_audit_event("IDS_DETECTION", f"UNSW-NB15 hybrid DL scan ({len(items)} flows)", f"{src_note}, threshold={threshold_key}", "SUCCESS", user_id, username, ip_source)
    _record_monitoring_psi(
        dataset_key="unsw_nb15",
        domain="IT",
        source_label=filename or "UNSW-NB15 Sample",
        X_batch=X_raw,
        feature_cols=feature_cols,
        scores_batch=ae_scores,
        threshold=eff_tau,
        items=items,
        user_id=user_id,
        username=username,
        ip_source=ip_source,
        probs_batch=probs,
        is_upload=bool(filename),
    )

    return _summarize_results(
        domain="IT",
        dataset_source="UNSW-NB15 (Uploaded CSV)" if filename else "UNSW-NB15 (Decontaminated D8 Sample)",
        items=items,
        disclaimer="Known attacks are classified by ResNetTabular; unknown anomalies exceeding the normal-only Autoencoder threshold are flagged as potential zero-day candidates requiring analyst triage, not confirmed zero-day exploits.",
        model_used="ResNetTabular + ZeroDayTabularAutoencoder",
        detection_method="HYBRID_DUAL_TRACK",
        filename=filename,
        rows_in_file=len(df_in),
        processing_status=status_label,
        dataset_profile=profile,
        feature_names=all_cols,
        skipped_reasons=skipped_reasons,
    )


def analyze_cicids_sample(
    df_input: Optional[pd.DataFrame],
    sample_size: int,
    threshold_key: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
    filename: Optional[str] = None,
    file_size_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    arts = ml_registry.get_cicids_artifacts()
    if any(v is None for v in arts.values()):
        raise HTTPException(status_code=503, detail="Pretrained CIC-IDS2017 artifacts missing.")

    ref_df = ml_registry.get_cicids_sample_df()
    if ref_df.empty:
        raise HTTPException(status_code=404, detail="CIC-IDS2017 schema reference unavailable.")

    df_src = df_input if df_input is not None else ref_df
    if df_src.empty:
        raise HTTPException(status_code=400, detail="CIC-IDS2017 dataset contains no rows.")

    if df_input is None and len(df_src) > sample_size:
        df_src = df_src.sample(n=sample_size, random_state=42).reset_index(drop=True)

    feature_cols = [c for c in ref_df.columns if c not in ["source_file", "Label"]]
    X, valid_positions, skipped_reasons = _extract_valid_numeric_rows(df_src, feature_cols, "CIC-IDS2017")
    n_valid = len(valid_positions)
    status_label = "COMPLETED" if not skipped_reasons else f"COMPLETED_WITH_{len(df_src) - n_valid}_SKIPPED"
    profile = _build_dataset_profile(df_src, "CIC-IDS2017", "IT", filename or "CIC-IDS2017 Sample", file_size_bytes, n_valid, status_label)

    preds_list: List[np.ndarray] = []
    probs_list: List[np.ndarray] = []
    iso_list: List[np.ndarray] = []
    for start in range(0, n_valid, _INFER_BATCH_SIZE):
        X_chunk = X[start : start + _INFER_BATCH_SIZE]
        X_cls = arts["scaler"].transform(X_chunk)
        preds_list.append(arts["classifier"].predict(X_cls))
        probs_list.append(np.max(arts["classifier"].predict_proba(X_cls), axis=1))
        iso_list.append(arts["iso_forest"].score_samples(arts["iso_scaler"].transform(X_chunk)))

    preds = np.concatenate(preds_list)
    probs = np.concatenate(probs_list)
    iso_scores = np.concatenate(iso_list)
    tau = float(arts["iso_forest"].thresholds.get(threshold_key, 0.551141))

    rf_importances = np.asarray(arts["classifier"].feature_importances_, dtype=np.float64)
    iso_inner = arts["iso_scaler"].scaler
    iso_center = np.asarray(iso_inner.center_, dtype=np.float64)
    iso_scale = np.asarray(iso_inner.scale_, dtype=np.float64)

    has_label = "Label" in df_src.columns
    include_full_dict = n_valid <= _FULL_DICT_ROW_LIMIT
    all_cols = [str(c) for c in df_src.columns]

    items: List[Dict[str, Any]] = []
    for i, orig_pos in enumerate(valid_positions):
        row_series = df_src.iloc[int(orig_pos)]
        row_num = int(orig_pos) + 1
        pred = str(preds[i])
        conf = round(float(probs[i]) * 100.0, 2)
        ascore = float(iso_scores[i])
        is_known = pred != "BENIGN"
        is_anom = ascore >= tau
        methods_agree = is_known == is_anom

        top_feats = _weighted_baseline_top_features(
            X[i], feature_cols, iso_center, iso_scale, rf_importances, top_k=5
        )
        lead_feat = top_feats[0] if top_feats else None
        lead_desc = (
            f"Notable flow characteristic: '{lead_feat['feature']}' = {lead_feat['value']} (Monday baseline median {lead_feat['baseline_reference']})."
            if lead_feat
            else ""
        )

        if is_known:
            cat = "KNOWN_ATTACK"
            zd = False
            if pred in ["Heartbleed", "Infiltration", "Bot"]:
                sev = "CRITICAL"
            elif pred in ["DoS Hulk", "DDoS", "DoS GoldenEye", "Web Attack - SQL Injection"]:
                sev = "HIGH" if conf >= 80 else "MEDIUM"
            else:
                sev = "MEDIUM"
            agree_txt = (
                f"Both Pretrained RF-100 ('{pred}', confidence {conf}%) and Monday IsolationForest (score {ascore:.4f} >= {tau:.4f}) flagged this flow."
                if methods_agree
                else f"Pretrained RF-100 classified this flow as '{pred}' (confidence {conf}%), while Monday IsolationForest score ({ascore:.4f}) stayed below threshold ({tau:.4f})."
            )
            explanation = f"Row #{row_num}: {agree_txt} {lead_desc}".strip()
            rec_action = f"Review traffic matching '{pred}' characteristics against authorised host activity."
        elif is_anom:
            cat = "UNKNOWN_ANOMALY"
            pred = "Unknown Anomaly (Potential Zero-Day)"
            sev = "HIGH" if ascore >= 0.629093 else "MEDIUM"
            zd = True
            explanation = (
                f"Row #{row_num}: RF-100 predicted BENIGN (confidence {conf}%), but Monday IsolationForest anomaly score ({ascore:.4f}) exceeded threshold ({tau:.4f}). {lead_desc}"
            ).strip()
            rec_action = "Inspect this unusual flow to confirm whether it reflects legitimate burst traffic or an unknown threat pattern."
        else:
            cat = "BENIGN"
            sev = "BENIGN"
            zd = False
            explanation = f"Row #{row_num}: RF-100 predicted BENIGN ({conf}% confidence) and IsolationForest score ({ascore:.4f}) stayed below threshold ({tau:.4f})."
            rec_action = "No investigation required."

        items.append({
            "flow_id": f"CIC-{row_num}",
            "row_number": row_num,
            "domain": "IT",
            "dataset_source": "CIC-IDS2017 (Pretrained)",
            "detection_category": cat,
            "predicted_class": pred,
            "ground_truth_label": str(row_series["Label"]) if has_label else None,
            "confidence_score": conf,
            "anomaly_score": round(ascore, 6),
            "anomaly_threshold": round(tau, 6),
            "is_potential_zero_day": zd,
            "threat_severity": sev,
            "model_used": "Pretrained RF-100 (Track 1) + Monday iForest (Track 2)",
            "notes": "Reused Phase B pretrained CIC-IDS2017 artifacts.",
            "methods_agree": methods_agree,
            "supervised_prediction": str(preds[i]),
            "anomaly_detector_flagged": is_anom,
            "explanation": explanation,
            "recommended_action": rec_action,
            "top_contributing_features": top_feats,
            "record_features": _serialize_row_dict(row_series) if include_full_dict else None,
            "record_values": None if include_full_dict else _serialize_row_values(row_series),
        })

    _persist_alerts(items, user_id)
    src_note = f"file={filename}" if filename else "sample_corpus"
    log_audit_event("IDS_DETECTION", f"CIC-IDS2017 dual-track scan ({len(items)} flows)", f"{src_note}, threshold={threshold_key}", "SUCCESS", user_id, username, ip_source)
    _record_monitoring_psi(
        dataset_key="cicids2017",
        domain="IT",
        source_label=filename or "CIC-IDS2017 Sample",
        X_batch=X,
        feature_cols=feature_cols,
        scores_batch=iso_scores,
        threshold=tau,
        items=items,
        user_id=user_id,
        username=username,
        ip_source=ip_source,
        probs_batch=None,
        is_upload=bool(filename),
    )

    return _summarize_results(
        domain="IT",
        dataset_source="CIC-IDS2017 (Uploaded CSV)" if filename else "CIC-IDS2017 (60-Flow Sample)",
        items=items,
        disclaimer="Uses pretrained CIC-IDS2017 Track 1 (15-class RandomForest) and Track 2 (Monday-baseline IsolationForest flagging potential unknown anomalies).",
        model_used="Pretrained RF-100 + Monday IsolationForest",
        detection_method="HYBRID_DUAL_TRACK",
        filename=filename,
        rows_in_file=len(df_src),
        processing_status=status_label,
        dataset_profile=profile,
        feature_names=all_cols,
        skipped_reasons=skipped_reasons,
    )


def _run_ot_ics_inference(
    df_in: pd.DataFrame,
    feature_cols: List[str],
    user_id: Optional[int],
    username: str,
    ip_source: str,
    filename: Optional[str] = None,
    file_size_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    arts = ml_registry.get_ot_ics_artifacts()
    if arts["rf"] is None or arts["scaler"] is None:
        raise HTTPException(status_code=503, detail="OT-ICS model artifact missing.")

    X, valid_positions, skipped_reasons = _extract_valid_numeric_rows(df_in, feature_cols, "OT-ICS")
    n_valid = len(valid_positions)
    status_label = "COMPLETED" if not skipped_reasons else f"COMPLETED_WITH_{len(df_in) - n_valid}_SKIPPED"
    profile = _build_dataset_profile(df_in, "CERTH/ITI OT-ICS", "OT", filename or "OT-ICS Sample", file_size_bytes, n_valid, status_label)

    preds_list: List[np.ndarray] = []
    probs_list: List[np.ndarray] = []
    for start in range(0, n_valid, _INFER_BATCH_SIZE):
        X_chunk = X[start : start + _INFER_BATCH_SIZE]
        preds_list.append(arts["rf"].predict(X_chunk))
        probs_list.append(arts["rf"].predict_proba(X_chunk)[:, 1])

    preds = np.concatenate(preds_list)
    probs = np.concatenate(probs_list)

    rf_importances = np.asarray(arts["rf"].estimator.feature_importances_, dtype=np.float64)
    scaler_inner = arts["scaler"].scaler
    mean_vec = np.asarray(scaler_inner.mean_, dtype=np.float64)
    scale_vec = np.asarray(scaler_inner.scale_, dtype=np.float64)

    has_session = "global_session_id" in df_in.columns
    has_label = "malware" in df_in.columns
    include_full_dict = n_valid <= _FULL_DICT_ROW_LIMIT
    all_cols = [str(c) for c in df_in.columns]

    items: List[Dict[str, Any]] = []
    for i, orig_pos in enumerate(valid_positions):
        row_series = df_in.iloc[int(orig_pos)]
        row_num = int(orig_pos) + 1
        is_atk = int(preds[i]) == 1
        prob = float(probs[i])
        conf = round((prob if is_atk else 1.0 - prob) * 100.0, 2)
        flow_id = f"OTICS-{row_series['global_session_id']}" if has_session else f"OTICS-ROW-{row_num}"

        top_feats = _weighted_baseline_top_features(
            X[i], feature_cols, mean_vec, scale_vec, rf_importances, top_k=5
        )
        lead_feat = top_feats[0] if top_feats else None
        lead_desc = (
            f"Distinctive session feature: '{lead_feat['feature']}' = {lead_feat['value']} (training mean {lead_feat['baseline_reference']})."
            if lead_feat
            else ""
        )

        if is_atk:
            explanation = (
                f"Row #{row_num}: Supervised OT-ICS RandomForest classified this industrial session as 'OT Malware/Scan Flow' (confidence {conf}% >= 50% decision threshold). {lead_desc}"
            ).strip()
            rec_action = "Verify whether this Modbus/SCADA session matches authorised industrial host polling or maintenance diagnostics."
        else:
            explanation = (
                f"Row #{row_num}: Supervised OT-ICS RandomForest classified this session as 'Benign SCADA/Modbus' (confidence {conf}%)."
            )
            rec_action = "No investigation required."

        gt = None
        if has_label:
            try:
                gt = "Attack" if int(row_series["malware"]) == 1 else "Benign"
            except (TypeError, ValueError):
                gt = str(row_series["malware"])
        items.append({
            "flow_id": flow_id,
            "row_number": row_num,
            "domain": "OT",
            "dataset_source": "CERTH/ITI OT-ICS (D1-D4)",
            "detection_category": "KNOWN_ATTACK" if is_atk else "BENIGN",
            "predicted_class": "OT Malware/Scan Flow" if is_atk else "Benign SCADA/Modbus",
            "ground_truth_label": gt,
            "confidence_score": conf,
            "anomaly_score": round(prob, 6),
            "anomaly_threshold": 0.5,
            "is_potential_zero_day": False,
            "threat_severity": "HIGH" if (is_atk and prob >= 0.85) else ("MEDIUM" if is_atk else "BENIGN"),
            "model_used": "OT-ICS RandomForest (Session-Grouped)",
            "notes": "Supervised binary classification (OT Malware/Scan vs Benign SCADA/Modbus).",
            "methods_agree": None,
            "supervised_prediction": "OT Malware/Scan Flow" if is_atk else "Benign SCADA/Modbus",
            "anomaly_detector_flagged": None,
            "explanation": explanation,
            "recommended_action": rec_action,
            "top_contributing_features": top_feats,
            "record_features": _serialize_row_dict(row_series) if include_full_dict else None,
            "record_values": None if include_full_dict else _serialize_row_values(row_series),
        })

    _persist_alerts(items, user_id)
    src_note = f"file={filename}" if filename else "sample_partition"
    log_audit_event("IDS_DETECTION", f"OT-ICS RandomForest inference ({len(items)} flows)", src_note, "SUCCESS", user_id, username, ip_source)
    _record_monitoring_psi(
        dataset_key="ot_ics",
        domain="OT",
        source_label=filename or "OT-ICS Sample",
        X_batch=X,
        feature_cols=feature_cols,
        scores_batch=probs,
        threshold=0.5,
        items=items,
        user_id=user_id,
        username=username,
        ip_source=ip_source,
        probs_batch=probs,
        is_upload=bool(filename),
    )

    return _summarize_results(
        domain="OT",
        dataset_source="CERTH/ITI OT-ICS (Uploaded CSV)" if filename else "CERTH/ITI OT-ICS (D1-D4 Sample)",
        items=items,
        disclaimer="OT-ICS supervised RandomForest distinguishes benign SCADA/Modbus sessions from malware/scan sessions; this dataset carries a D1-D3 attack vs D4 benign capture boundary.",
        model_used="OT-ICS RandomForest (Session-Grouped)",
        detection_method="LABELLED_CLASSIFICATION",
        filename=filename,
        rows_in_file=len(df_in),
        processing_status=status_label,
        dataset_profile=profile,
        feature_names=all_cols,
        skipped_reasons=skipped_reasons,
    )


def analyze_ot_ics_sample(sample_size: int, user_id: Optional[int], username: str, ip_source: str) -> Dict[str, Any]:
    df = ml_registry.get_ot_ics_data()
    feature_cols = [c for c in df.columns if c not in ["ip.session_id", "source_file", "global_session_id", "malware"]]

    n_half = max(1, sample_size // 2)
    df_0 = df[df["malware"] == 0]
    df_1 = df[df["malware"] == 1]
    s0 = df_0.sample(n=min(n_half, len(df_0)), random_state=42)
    s1 = df_1.sample(n=min(sample_size - len(s0), len(df_1)), random_state=42)
    df_s = pd.concat([s0, s1]).sample(frac=1.0, random_state=42).reset_index(drop=True)

    return _run_ot_ics_inference(df_s, feature_cols, user_id, username, ip_source)


def _run_ton_iot_inference(
    df_in: pd.DataFrame,
    device: str,
    feature_cols: List[str],
    threshold_key: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
    filename: Optional[str] = None,
    file_size_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    models = ml_registry.get_ton_iot_models(device)
    if models["autoencoder_bundle"] is None or models["iso_forest"] is None or models["scaler"] is None:
        raise HTTPException(status_code=503, detail=f"ToN_IoT models for '{device}' unavailable.")

    ae, preproc, meta = models["autoencoder_bundle"]
    iso = models["iso_forest"]
    iso_scaler = models["scaler"]

    X_raw, valid_positions, skipped_reasons = _encode_ton_iot_rows(df_in, device, feature_cols)
    n_valid = len(valid_positions)
    status_label = "COMPLETED" if not skipped_reasons else f"COMPLETED_WITH_{len(df_in) - n_valid}_SKIPPED"
    profile = _build_dataset_profile(
        df_in,
        f"ToN_IoT ({device.replace('_', ' ').title()})",
        "OT",
        filename or f"ToN_IoT {device} Sample",
        file_size_bytes,
        n_valid,
        status_label,
    )

    ae_scores_list: List[np.ndarray] = []
    ae_sq_list: List[np.ndarray] = []
    iso_list: List[np.ndarray] = []
    with torch.no_grad():
        for start in range(0, n_valid, _INFER_BATCH_SIZE):
            X_chunk = X_raw[start : start + _INFER_BATCH_SIZE]
            X_ae = preproc.transform(X_chunk)
            X_iso = iso_scaler.transform(X_chunk)
            sc, sq = ae.reconstruction_error(torch.from_numpy(X_ae))
            ae_scores_list.append(sc)
            ae_sq_list.append(sq)
            iso_list.append(iso.score_samples(X_iso))

    ae_scores = np.concatenate(ae_scores_list)
    ae_sq_err = np.vstack(ae_sq_list)
    iso_scores = np.concatenate(iso_list)

    base_tau = float(meta["calibrated_thresholds"][threshold_key])
    eff_tau = get_effective_threshold(f"ton_iot_{device}_ae:{threshold_key}", base_tau)
    iso_tau = float(iso.thresholds.get(threshold_key, 0.6))
    baseline_vec = _ae_baseline_vector(preproc)

    has_meta = "inferred_scenario_meta" in df_in.columns
    include_full_dict = n_valid <= _FULL_DICT_ROW_LIMIT
    all_cols = [str(c) for c in df_in.columns]

    items: List[Dict[str, Any]] = []
    for i, orig_pos in enumerate(valid_positions):
        row_series = df_in.iloc[int(orig_pos)]
        row_num = int(orig_pos) + 1
        ae_s = float(ae_scores[i])
        iso_s = float(iso_scores[i])
        ae_flagged = ae_s >= eff_tau
        iso_flagged = iso_s >= iso_tau
        is_anom = ae_flagged or iso_flagged
        methods_agree = ae_flagged == iso_flagged

        top_feats = _ae_top_features(row_series, feature_cols, ae_sq_err[i], baseline_vec, top_k=5)
        lead_feat = top_feats[0] if top_feats else None
        lead_desc = (
            f"Largest sensor difference in '{lead_feat['feature']}' ({lead_feat['value']} vs learned normal median {lead_feat['baseline_reference']})."
            if lead_feat
            else ""
        )

        if is_anom:
            agree_desc = (
                f"Both Autoencoder (MSE {ae_s:.4f} >= {eff_tau:.4f}) and IsolationForest (score {iso_s:.4f} >= {iso_tau:.4f}) flagged this reading."
                if methods_agree
                else (
                    f"Autoencoder reconstruction error ({ae_s:.4f}) exceeded threshold ({eff_tau:.4f})"
                    if ae_flagged
                    else f"IsolationForest anomaly score ({iso_s:.4f}) exceeded threshold ({iso_tau:.4f})"
                )
            )
            explanation = (
                f"Row #{row_num}: {agree_desc}. {lead_desc} Unsupervised deviation only—no confirmed attack category exists in ToN_IoT."
            ).strip()
            rec_action = f"Investigate ToN_IoT {device} telemetry readings around row #{row_num} for operational changes, maintenance, or sensor faults."
        else:
            explanation = (
                f"Row #{row_num}: Sensor readings matched the learned normal {device} baseline (Autoencoder MSE {ae_s:.4f} < {eff_tau:.4f}, iForest {iso_s:.4f} < {iso_tau:.4f})."
            )
            rec_action = "No investigation required."

        scen = str(row_series["inferred_scenario_meta"]) if has_meta else "Uploaded Telemetry"
        items.append({
            "flow_id": f"TON-{device.upper()}-{row_num}",
            "row_number": row_num,
            "domain": "OT",
            "dataset_source": f"ToN_IoT ({device})",
            "detection_category": "UNKNOWN_ANOMALY" if is_anom else "BENIGN",
            "predicted_class": "Telemetry Anomaly (Unsupervised)" if is_anom else "Nominal Sensor Baseline",
            "ground_truth_label": f"Scenario meta: {scen} (unlabelled)" if has_meta else None,
            "confidence_score": 0.0,
            "anomaly_score": round(ae_s, 6),
            "anomaly_threshold": round(eff_tau, 6),
            "is_potential_zero_day": is_anom,
            "threat_severity": "HIGH" if (ae_s >= eff_tau * 2.0 and iso_flagged) else ("MEDIUM" if is_anom else "BENIGN"),
            "model_used": f"ToN_IoT {device} Autoencoder + IsolationForest",
            "notes": f"iForest score={iso_s:.4f} (tau={iso_tau:.4f}). Unsupervised anomaly scoring only.",
            "methods_agree": methods_agree,
            "supervised_prediction": None,
            "anomaly_detector_flagged": is_anom,
            "explanation": explanation,
            "recommended_action": rec_action,
            "top_contributing_features": top_feats,
            "record_features": _serialize_row_dict(row_series) if include_full_dict else None,
            "record_values": None if include_full_dict else _serialize_row_values(row_series),
        })

    _persist_alerts(items, user_id)
    src_note = f"file={filename}" if filename else "holdout_partition"
    log_audit_event("IDS_DETECTION", f"ToN_IoT '{device}' unsupervised telemetry scan ({len(items)} rows)", f"{src_note}, threshold={threshold_key}", "SUCCESS", user_id, username, ip_source)
    _record_monitoring_psi(
        dataset_key=f"ton_iot_{device}",
        domain="OT",
        source_label=filename or f"ToN_IoT {device} Sample",
        X_batch=X_raw,
        feature_cols=feature_cols,
        scores_batch=ae_scores,
        threshold=eff_tau,
        items=items,
        user_id=user_id,
        username=username,
        ip_source=ip_source,
        probs_batch=None,
        is_upload=bool(filename),
    )

    return _summarize_results(
        domain="OT",
        dataset_source=f"ToN_IoT {device} Telemetry (Uploaded CSV)" if filename else f"ToN_IoT {device} Telemetry (Unsupervised Holdout)",
        items=items,
        disclaimer="Unsupervised anomaly detection only: ToN_IoT sensor streams lack row-level attack labels, so anomalies represent statistical deviations from normal sensor behaviour rather than confirmed attack categories.",
        model_used=f"ToN_IoT {device} Autoencoder + IsolationForest",
        detection_method="UNSUPERVISED_ANOMALY",
        filename=filename,
        rows_in_file=len(df_in),
        processing_status=status_label,
        dataset_profile=profile,
        feature_names=all_cols,
        skipped_reasons=skipped_reasons,
    )


def analyze_ton_iot_sample(
    device: str,
    sample_size: int,
    threshold_key: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
) -> Dict[str, Any]:
    df = ml_registry.get_ton_iot_data(device)
    n_train = int(len(df) * 0.7)
    df_holdout = df.iloc[n_train:]
    df_s = df_holdout.sample(n=min(sample_size, len(df_holdout)), random_state=42).reset_index(drop=True)
    feature_cols = [c for c in df.columns if c not in META_COLS]
    return _run_ton_iot_inference(df_s, device, feature_cols, threshold_key, user_id, username, ip_source)


def analyze_uploaded_csv(
    df_upload: pd.DataFrame,
    dataset_type: str,
    threshold_key: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
    filename: str = "uploaded.csv",
    file_size_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    if df_upload is None or len(df_upload.columns) == 0 or len(df_upload) == 0:
        raise HTTPException(status_code=400, detail="The uploaded CSV file is empty or contains no data rows.")

    cleaned_cols = [str(c).strip() for c in df_upload.columns]
    if len(set(cleaned_cols)) != len(cleaned_cols):
        raise HTTPException(status_code=400, detail="CSV contains duplicate column headers.")
    df_clean = df_upload.copy().reset_index(drop=True)
    df_clean.columns = cleaned_cols

    resolved_type = dataset_type.strip().lower() if dataset_type else "auto"
    if resolved_type == "auto":
        resolved_type = _detect_csv_schema(cleaned_cols)

    if resolved_type == "cicids2017":
        return analyze_cicids_sample(
            df_clean,
            len(df_clean),
            threshold_key,
            user_id,
            username,
            ip_source,
            filename=filename,
            file_size_bytes=file_size_bytes,
        )

    if resolved_type == "unsw_nb15":
        resnet_bundle = ml_registry.get_unsw_resnet()
        ae_bundle = ml_registry.get_unsw_autoencoder()
        if resnet_bundle is None or ae_bundle is None:
            raise HTTPException(status_code=503, detail="UNSW-NB15 DL models unavailable.")
        resnet, res_preproc, _ = resnet_bundle
        ae, ae_preproc, ae_meta = ae_bundle
        feature_cols = list(res_preproc.feature_names)
        return _run_unsw_inference(
            df_clean,
            feature_cols,
            resnet,
            res_preproc,
            ae,
            ae_preproc,
            ae_meta,
            threshold_key,
            user_id,
            username,
            ip_source,
            filename=filename,
            file_size_bytes=file_size_bytes,
        )

    if resolved_type == "ot_ics":
        ics_df = ml_registry.get_ot_ics_data()
        feature_cols = [c for c in ics_df.columns if c not in ("ip.session_id", "source_file", "global_session_id", "malware")]
        return _run_ot_ics_inference(
            df_clean,
            feature_cols,
            user_id,
            username,
            ip_source,
            filename=filename,
            file_size_bytes=file_size_bytes,
        )

    if resolved_type.startswith("ton_iot_"):
        device = resolved_type.replace("ton_iot_", "", 1)
        if device not in TON_IOT_DEVICES:
            raise HTTPException(status_code=400, detail=f"Unsupported ToN_IoT device '{device}'.")
        ref_df = ml_registry.get_ton_iot_data(device)
        feature_cols = [c for c in ref_df.columns if c not in META_COLS]
        return _run_ton_iot_inference(
            df_clean,
            device,
            feature_cols,
            threshold_key,
            user_id,
            username,
            ip_source,
            filename=filename,
            file_size_bytes=file_size_bytes,
        )

    raise HTTPException(
        status_code=400,
        detail=(
            f"Unsupported dataset_type '{dataset_type}'. Supported values: auto, unsw_nb15, cicids2017, ot_ics, "
            + ", ".join(f"ton_iot_{d}" for d in TON_IOT_DEVICES)
            + "."
        ),
    )
