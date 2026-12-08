"""
RESINET-IDAM: IT-OT Hybrid Intrusion Detection Service
Performs real ML & PyTorch Deep Learning inference across IT and OT pipelines,
distinguishing known attack classification from unknown-pattern anomaly detection.
"""

from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import pandas as pd
import torch
from fastapi import HTTPException

from backend.core.config import settings
from backend.db.connection import db
from backend.services.iam_service import log_audit_event
from backend.services.ml_registry import ml_registry
from src.data.loaders import UNSWLoader
from src.pipelines.train_ot_ton_iot import DEVICE_ENCODERS, META_COLS


# Runtime-mutable adaptive thresholds (can be updated/rolled back via Adaptive Monitoring)
ADAPTIVE_THRESHOLDS: Dict[str, float] = {}


def get_effective_threshold(key: str, default_val: float) -> float:
    return ADAPTIVE_THRESHOLDS.get(key, default_val)


def set_effective_threshold(key: str, new_val: float) -> None:
    ADAPTIVE_THRESHOLDS[key] = float(new_val)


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


def _summarize_results(
    domain: str,
    dataset_source: str,
    items: List[Dict[str, Any]],
    disclaimer: str,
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

    return {
        "domain": domain,
        "dataset_source": dataset_source,
        "total_flows": len(items),
        "benign_count": benign_n,
        "known_attack_count": known_n,
        "unknown_anomaly_count": unknown_n,
        "potential_zero_day_count": zd_n,
        "severity_breakdown": sev_counts,
        "class_breakdown": cls_counts,
        "scientific_disclaimer": disclaimer,
        "results": items,
    }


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

    # Stratified sample of Normal & Attack for realistic demonstration
    n_half = max(1, sample_size // 2)
    df_norm = df_src[df_src["label"] == 0]
    df_atk = df_src[df_src["label"] == 1]
    s_norm = df_norm.sample(n=min(n_half, len(df_norm)), random_state=42)
    s_atk = df_atk.sample(n=min(sample_size - len(s_norm), len(df_atk)), random_state=42)
    df_sample = pd.concat([s_norm, s_atk]).sample(frac=1.0, random_state=42).reset_index(drop=True)

    return _run_unsw_inference(df_sample, feature_cols, resnet, res_preproc, ae, ae_preproc, ae_meta, threshold_key, user_id, username, ip_source)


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
) -> Dict[str, Any]:
    X_raw = df_in[feature_cols].to_numpy(dtype=np.float64)
    X_res = res_preproc.transform(X_raw)
    X_ae = ae_preproc.transform(X_raw)

    with torch.no_grad():
        probs = torch.sigmoid(resnet(torch.from_numpy(X_res))).numpy()
        ae_scores, _ = ae.reconstruction_error(torch.from_numpy(X_ae))

    base_tau = float(ae_meta["calibrated_thresholds"][threshold_key])
    eff_tau = get_effective_threshold(f"unsw_ae:{threshold_key}", base_tau)

    has_label = "label" in df_in.columns
    items: List[Dict[str, Any]] = []
    for idx in range(len(df_in)):
        prob_atk = float(probs[idx])
        anom_mse = float(ae_scores[idx])
        is_known_atk = prob_atk >= 0.5
        is_anom = anom_mse >= eff_tau

        if is_known_atk:
            cat = "KNOWN_ATTACK"
            pred_cls = "Attack (UNSW Known Pattern)"
            conf = round(prob_atk * 100.0, 2)
            sev = "CRITICAL" if prob_atk >= 0.90 else ("HIGH" if prob_atk >= 0.70 else "MEDIUM")
            zd = False
        elif is_anom:
            cat = "UNKNOWN_ANOMALY"
            pred_cls = "Unknown Anomaly (Potential Zero-Day)"
            conf = round((1.0 - prob_atk) * 100.0, 2)
            sev = "HIGH" if anom_mse >= eff_tau * 2.0 else "MEDIUM"
            zd = True
        else:
            cat = "BENIGN"
            pred_cls = "Normal"
            conf = round((1.0 - prob_atk) * 100.0, 2)
            sev = "BENIGN"
            zd = False

        gt = None
        if has_label:
            gt = "Attack" if int(df_in.iloc[idx]["label"]) == 1 else "Normal"

        flow_id = f"UNSW-{df_in.iloc[idx]['id']}" if "id" in df_in.columns else f"UNSW-ROW-{idx+1}"
        items.append({
            "flow_id": flow_id,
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
        })

    _persist_alerts(items, user_id)
    log_audit_event("IDS_DETECTION", f"UNSW-NB15 hybrid DL scan ({len(items)} flows)", f"threshold={threshold_key}", "SUCCESS", user_id, username, ip_source)

    return _summarize_results(
        domain="IT",
        dataset_source="UNSW-NB15 (Decontaminated D8 + ResNetTabular & Normal-Only Autoencoder)",
        items=items,
        disclaimer="Known attacks are classified by ResNetTabular; unknown anomalies exceeding the normal-only Autoencoder threshold are flagged as potential zero-day candidates requiring analyst triage, not confirmed zero-day exploits.",
    )


def analyze_cicids_sample(
    df_input: Optional[pd.DataFrame],
    sample_size: int,
    threshold_key: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
) -> Dict[str, Any]:
    arts = ml_registry.get_cicids_artifacts()
    if any(v is None for v in arts.values()):
        raise HTTPException(status_code=503, detail="Pretrained CIC-IDS2017 artifacts missing.")

    df_src = df_input if df_input is not None else ml_registry.get_cicids_sample_df()
    if df_src.empty:
        raise HTTPException(status_code=404, detail="CIC-IDS2017 sample dataset unavailable.")

    if df_input is None and len(df_src) > sample_size:
        df_src = df_src.sample(n=sample_size, random_state=42).reset_index(drop=True)

    feature_cols = [c for c in ml_registry.get_cicids_sample_df().columns if c not in ["source_file", "Label"]]
    missing = [c for c in feature_cols if c not in df_src.columns]
    if missing:
        raise HTTPException(status_code=400, detail=f"CSV missing {len(missing)} required CIC-IDS2017 columns (e.g. {missing[:4]}).")

    X = df_src[feature_cols].to_numpy(dtype=np.float64)
    preds = arts["classifier"].predict(arts["scaler"].transform(X))
    probs = np.max(arts["classifier"].predict_proba(arts["scaler"].transform(X)), axis=1)
    iso_scores = arts["iso_forest"].score_samples(arts["iso_scaler"].transform(X))
    tau = float(arts["iso_forest"].thresholds.get(threshold_key, 0.551141))

    has_label = "Label" in df_src.columns
    items: List[Dict[str, Any]] = []
    for idx in range(len(df_src)):
        pred = str(preds[idx])
        conf = round(float(probs[idx]) * 100.0, 2)
        ascore = float(iso_scores[idx])
        is_anom = ascore >= tau

        if pred != "BENIGN":
            cat = "KNOWN_ATTACK"
            zd = False
            if pred in ["Heartbleed", "Infiltration", "Bot"]:
                sev = "CRITICAL"
            elif pred in ["DoS Hulk", "DDoS", "DoS GoldenEye", "Web Attack - SQL Injection"]:
                sev = "HIGH" if conf >= 80 else "MEDIUM"
            else:
                sev = "MEDIUM"
        elif is_anom:
            cat = "UNKNOWN_ANOMALY"
            pred = "Unknown Anomaly (Potential Zero-Day)"
            sev = "HIGH" if ascore >= 0.629093 else "MEDIUM"
            zd = True
        else:
            cat = "BENIGN"
            sev = "BENIGN"
            zd = False

        items.append({
            "flow_id": f"CIC-{idx+1}",
            "domain": "IT",
            "dataset_source": "CIC-IDS2017 (Pretrained)",
            "detection_category": cat,
            "predicted_class": pred,
            "ground_truth_label": str(df_src.iloc[idx]["Label"]) if has_label else None,
            "confidence_score": conf,
            "anomaly_score": round(ascore, 6),
            "anomaly_threshold": round(tau, 6),
            "is_potential_zero_day": zd,
            "threat_severity": sev,
            "model_used": "Pretrained RF-100 (Track 1) + Monday iForest (Track 2)",
            "notes": "Reused Phase B pretrained CIC-IDS2017 artifacts.",
        })

    _persist_alerts(items, user_id)
    log_audit_event("IDS_DETECTION", f"CIC-IDS2017 pretrained dual-track scan ({len(items)} flows)", f"threshold={threshold_key}", "SUCCESS", user_id, username, ip_source)

    return _summarize_results(
        domain="IT",
        dataset_source="CIC-IDS2017 (Pretrained Phase B Models + 60-Flow Sample / Upload)",
        items=items,
        disclaimer="Uses reused Phase B pretrained CIC-IDS2017 models (full 2.5M parquet excluded from repository). Track 2 IsolationForest flags benign-predicted flows exceeding Monday baseline thresholds as potential unknown anomalies.",
    )


def analyze_ot_ics_sample(sample_size: int, user_id: Optional[int], username: str, ip_source: str) -> Dict[str, Any]:
    arts = ml_registry.get_ot_ics_artifacts()
    if arts["rf"] is None:
        raise HTTPException(status_code=503, detail="OT-ICS model artifact missing.")

    df = ml_registry.get_ot_ics_data()
    feature_cols = [c for c in df.columns if c not in ["ip.session_id", "source_file", "global_session_id", "malware"]]

    n_half = max(1, sample_size // 2)
    df_0 = df[df["malware"] == 0]
    df_1 = df[df["malware"] == 1]
    s0 = df_0.sample(n=min(n_half, len(df_0)), random_state=42)
    s1 = df_1.sample(n=min(sample_size - len(s0), len(df_1)), random_state=42)
    df_s = pd.concat([s0, s1]).sample(frac=1.0, random_state=42).reset_index(drop=True)

    X = df_s[feature_cols].to_numpy()
    preds = arts["rf"].predict(X)
    probs = arts["rf"].predict_proba(X)[:, 1]

    items: List[Dict[str, Any]] = []
    for idx in range(len(df_s)):
        is_atk = int(preds[idx]) == 1
        prob = float(probs[idx])
        items.append({
            "flow_id": f"OTICS-{df_s.iloc[idx]['global_session_id']}",
            "domain": "OT",
            "dataset_source": "CERTH/ITI OT-ICS (D1-D4)",
            "detection_category": "KNOWN_ATTACK" if is_atk else "BENIGN",
            "predicted_class": "OT Malware/Scan Flow" if is_atk else "Benign SCADA/Modbus",
            "ground_truth_label": "Attack" if int(df_s.iloc[idx]["malware"]) == 1 else "Benign",
            "confidence_score": round((prob if is_atk else 1.0 - prob) * 100.0, 2),
            "anomaly_score": round(prob, 6),
            "anomaly_threshold": 0.5,
            "is_potential_zero_day": False,
            "threat_severity": "HIGH" if (is_atk and prob >= 0.85) else ("MEDIUM" if is_atk else "BENIGN"),
            "model_used": "OT-ICS RandomForest (Session-Grouped)",
            "notes": "Limitation: D1-D3 are 100% attack and D4 is 100% benign; represents protocol/source separation.",
        })

    _persist_alerts(items, user_id)
    log_audit_event("IDS_DETECTION", f"OT-ICS session-grouped inference ({len(items)} flows)", "", "SUCCESS", user_id, username, ip_source)
    return _summarize_results(
        domain="OT",
        dataset_source="CERTH/ITI OT-ICS (D1-D4)",
        items=items,
        disclaimer="OT-ICS dataset limitation: D1-D3 contain 100% attack records and D4 contains 100% benign Modbus records (4,159 rows). High scores reflect Modbus vs malware trace separation, not generalized zero-day detection.",
    )


def analyze_ton_iot_sample(
    device: str,
    sample_size: int,
    threshold_key: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
) -> Dict[str, Any]:
    models = ml_registry.get_ton_iot_models(device)
    if models["autoencoder_bundle"] is None or models["iso_forest"] is None:
        raise HTTPException(status_code=503, detail=f"ToN_IoT models for '{device}' unavailable.")

    ae, preproc, meta = models["autoencoder_bundle"]
    iso = models["iso_forest"]
    iso_scaler = models["scaler"]

    df = ml_registry.get_ton_iot_data(device)
    # Sample from the 30% holdout partition
    n_train = int(len(df) * 0.7)
    df_holdout = df.iloc[n_train:]
    df_s = df_holdout.sample(n=min(sample_size, len(df_holdout)), random_state=42).reset_index(drop=True)

    df_enc = df_s.copy()
    for col, mapping in DEVICE_ENCODERS.get(device, {}).items():
        df_enc[col] = df_enc[col].astype(str).str.strip().str.lower().map(mapping).fillna(0.0)
    feature_cols = [c for c in df.columns if c not in META_COLS]

    X_raw = df_enc[feature_cols].astype(np.float64).to_numpy()
    X_ae = preproc.transform(X_raw)
    X_iso = iso_scaler.transform(X_raw)

    ae_scores, _ = ae.reconstruction_error(torch.from_numpy(X_ae))
    iso_scores = iso.score_samples(X_iso)

    base_tau = float(meta["calibrated_thresholds"][threshold_key])
    eff_tau = get_effective_threshold(f"ton_iot_{device}_ae:{threshold_key}", base_tau)
    iso_tau = float(iso.thresholds.get(threshold_key, 0.6))

    items: List[Dict[str, Any]] = []
    for idx in range(len(df_s)):
        ae_s = float(ae_scores[idx])
        iso_s = float(iso_scores[idx])
        is_anom = (ae_s >= eff_tau) or (iso_s >= iso_tau)
        scen = str(df_s.iloc[idx]["inferred_scenario_meta"])
        items.append({
            "flow_id": f"TON-{device.upper()}-{idx+1}",
            "domain": "OT",
            "dataset_source": f"ToN_IoT ({device})",
            "detection_category": "UNKNOWN_ANOMALY" if is_anom else "BENIGN",
            "predicted_class": "Telemetry Anomaly (Unsupervised)" if is_anom else "Nominal Sensor Baseline",
            "ground_truth_label": f"Scenario meta: {scen} (unlabelled)",
            "confidence_score": round(min(99.9, (ae_s / max(eff_tau, 1e-6)) * 50.0), 2) if is_anom else 95.0,
            "anomaly_score": round(ae_s, 6),
            "anomaly_threshold": round(eff_tau, 6),
            "is_potential_zero_day": is_anom,
            "threat_severity": "HIGH" if (ae_s >= eff_tau * 2.0 and iso_s >= iso_tau) else ("MEDIUM" if is_anom else "BENIGN"),
            "model_used": f"ToN_IoT {device} Autoencoder + IsolationForest",
            "notes": f"iForest score={iso_s:.4f} (tau={iso_tau:.4f}). No row-level ground-truth label exists in ToN_IoT.",
        })

    _persist_alerts(items, user_id)
    log_audit_event("IDS_DETECTION", f"ToN_IoT '{device}' unsupervised telemetry scan ({len(items)} rows)", f"threshold={threshold_key}", "SUCCESS", user_id, username, ip_source)
    return _summarize_results(
        domain="OT",
        dataset_source=f"ToN_IoT {device} Telemetry (Unsupervised Holdout)",
        items=items,
        disclaimer="Forensic constraint: ToN_IoT sensor CSVs lack row-level ground-truth attack labels. Flags indicate statistical deviations from the 70% baseline manifold (unsupervised anomaly detection), not verified attacks.",
    )


def analyze_uploaded_csv(
    df_upload: pd.DataFrame,
    dataset_type: str,
    threshold_key: str,
    user_id: Optional[int],
    username: str,
    ip_source: str,
) -> Dict[str, Any]:
    if len(df_upload) == 0:
        raise HTTPException(status_code=400, detail="Uploaded CSV is empty.")
    if len(df_upload) > 2000:
        df_upload = df_upload.iloc[:2000].copy()

    if dataset_type == "cicids2017":
        return analyze_cicids_sample(df_upload, len(df_upload), threshold_key, user_id, username, ip_source)
    elif dataset_type == "unsw_nb15":
        resnet_bundle = ml_registry.get_unsw_resnet()
        ae_bundle = ml_registry.get_unsw_autoencoder()
        if resnet_bundle is None or ae_bundle is None:
            raise HTTPException(status_code=503, detail="UNSW-NB15 DL models unavailable.")
        resnet, res_preproc, _ = resnet_bundle
        ae, ae_preproc, ae_meta = ae_bundle
        feature_cols = res_preproc.feature_names
        missing = [c for c in feature_cols if c not in df_upload.columns]
        if missing:
            raise HTTPException(status_code=400, detail=f"CSV missing {len(missing)} UNSW-NB15 columns (e.g. {missing[:4]}).")
        return _run_unsw_inference(df_upload, feature_cols, resnet, res_preproc, ae, ae_preproc, ae_meta, threshold_key, user_id, username, ip_source)
    else:
        raise HTTPException(status_code=400, detail="Unsupported upload dataset_type; use 'unsw_nb15' or 'cicids2017'.")
