"""
RESINET-IDAM: Adaptive Monitoring & Anti-Poisoning Governance Service
Implements:
- Simulated sequential stream monitoring vs uploaded batch monitoring (clearly demarcated)
- Population Stability Index (PSI) feature drift & score drift calculation
- Controlled adaptive threshold recalibration with:
  1. Contamination / Outlier Rejection Gate (filters high-anomaly / suspected attack rows)
  2. Poisoning Burst Guard (rejects update if >25% of candidate stream is flagged anomalous)
  3. Validation Gate (evaluates FPR & recall/F1 on frozen holdout validation before committing; rolls back on regression)
"""

from typing import Any, Dict, List, Optional
import json
import numpy as np
import pandas as pd
import torch
from fastapi import HTTPException

from backend.db.connection import db
from backend.services.detection_service import get_effective_threshold, set_effective_threshold
from backend.services.iam_service import log_audit_event
from backend.services.ml_registry import ml_registry
from src.data.loaders import UNSWLoader
from src.pipelines.train_ot_ton_iot import DEVICE_ENCODERS, META_COLS


def _compute_psi(expected: np.ndarray, actual: np.ndarray, bins: int = 10) -> float:
    """Computes Population Stability Index (PSI) between baseline and incoming distributions."""
    eps = 1e-6
    exp = np.asarray(expected, dtype=np.float64)
    act = np.asarray(actual, dtype=np.float64)
    exp = exp[np.isfinite(exp)]
    act = act[np.isfinite(act)]
    if len(exp) == 0 or len(act) == 0:
        return 0.0

    unique_exp = np.unique(exp)
    if len(unique_exp) <= 10:
        categories = np.unique(np.concatenate([unique_exp, np.unique(act)]))
        if len(categories) <= 1:
            return 0.0
        exp_pct = np.array([max(np.mean(exp == c), eps) for c in categories], dtype=np.float64)
        act_pct = np.array([max(np.mean(act == c), eps) for c in categories], dtype=np.float64)
        psi = float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))
        return round(max(0.0, psi), 4)

    quantiles = np.linspace(0, 100, bins + 1)
    edges = np.unique(np.percentile(exp, quantiles))
    if len(edges) < 3:
        min_v, max_v = float(np.min(exp)), float(np.max(exp))
        if min_v == max_v:
            return 0.0 if float(np.min(act)) == min_v and float(np.max(act)) == max_v else round(
                float((1.0 - eps) * np.log(1.0 / eps)), 4
            )
        edges = np.linspace(min_v, max_v, bins + 1)

    bounded_edges = np.concatenate(([-np.inf], edges[1:-1], [np.inf]))
    exp_counts, _ = np.histogram(exp, bins=bounded_edges)
    act_counts, _ = np.histogram(act, bins=bounded_edges)
    exp_pct = np.maximum(exp_counts / len(exp), eps)
    act_pct = np.maximum(act_counts / len(act), eps)
    psi = float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))
    return round(max(0.0, psi), 4)


def _build_timeline_points(
    scores: np.ndarray,
    threshold: float,
    probs: Optional[np.ndarray] = None,
) -> List[Dict[str, Any]]:
    timeline: List[Dict[str, Any]] = []
    n = len(scores)
    if n == 0:
        return timeline
    win = max(1, (n + 9) // 10) if n < 100 else max(10, n // 10)
    for w in range(0, n, win):
        sl = scores[w : w + win]
        if probs is not None:
            pr = probs[w : w + win]
            atk_rate = round(float(np.mean(pr >= 0.5) * 100.0), 2)
        else:
            atk_rate = 0.0
        timeline.append({
            "window": f"W{len(timeline)+1}",
            "mean_anomaly_score": round(float(np.mean(sl)), 5),
            "anomaly_rate_pct": round(float(np.mean(sl >= threshold) * 100.0), 2),
            "attack_rate_pct": atk_rate,
            "threshold": round(float(threshold), 5),
        })
    return timeline


def _get_cached_reference_bundle(
    cache_key: str,
    builder_fn: Any,
) -> tuple[np.ndarray, np.ndarray]:
    cached = ml_registry._cache.get(cache_key)
    if cached is not None:
        return cached
    bundle = builder_fn()
    ml_registry._cache[cache_key] = bundle
    return bundle


def record_uploaded_batch_monitoring(
    dataset_key: str,
    domain: str,
    source_label: str,
    X_batch: np.ndarray,
    feature_cols: List[str],
    scores_batch: np.ndarray,
    threshold: float,
    known_attacks: int,
    unknown_anomalies: int,
    user_id: Optional[int],
    username: str,
    ip_source: str,
    probs_batch: Optional[np.ndarray] = None,
    run_mode: str = "UPLOADED_BATCH",
) -> Optional[Dict[str, Any]]:
    """
    Recalculate genuine feature-level and score-level PSI against the dataset's
    consistent baseline reference distribution and persist to monitoring_runs.
    """
    if X_batch is None or len(X_batch) == 0 or len(scores_batch) == 0:
        return None

    X_ref: Optional[np.ndarray] = None
    scores_ref: Optional[np.ndarray] = None

    if dataset_key == "unsw_nb15":
        def _build_unsw_ref() -> tuple[np.ndarray, np.ndarray]:
            ae_bundle = ml_registry.get_unsw_autoencoder()
            df_d5, _, _ = ml_registry.get_unsw_data()
            df_ref = df_d5[df_d5["label"] == 0].iloc[:5000]
            X_r = df_ref[feature_cols].to_numpy(dtype=np.float64)
            if ae_bundle:
                ae, ae_preproc, _ = ae_bundle
                with torch.no_grad():
                    s_r, _ = ae.reconstruction_error(torch.from_numpy(ae_preproc.transform(X_r)))
            else:
                s_r = np.zeros(len(X_r), dtype=np.float64)
            return X_r, s_r

        X_ref, scores_ref = _get_cached_reference_bundle("mon_ref:unsw_nb15", _build_unsw_ref)

    elif dataset_key == "cicids2017":
        def _build_cic_ref() -> tuple[np.ndarray, np.ndarray]:
            arts = ml_registry.get_cicids_artifacts()
            ref_df = ml_registry.get_cicids_sample_df()
            if ref_df.empty:
                return np.empty((0, len(feature_cols))), np.empty(0)
            df_ben = ref_df[ref_df["Label"] == "BENIGN"] if "Label" in ref_df.columns else ref_df
            if df_ben.empty:
                df_ben = ref_df
            X_r = df_ben[feature_cols].apply(pd.to_numeric, errors="coerce").dropna().to_numpy(dtype=np.float64)
            if len(X_r) > 0 and arts.get("iso_forest") is not None and arts.get("iso_scaler") is not None:
                s_r = arts["iso_forest"].score_samples(arts["iso_scaler"].transform(X_r))
            else:
                s_r = np.zeros(len(X_r), dtype=np.float64)
            return X_r, s_r

        X_ref, scores_ref = _get_cached_reference_bundle("mon_ref:cicids2017", _build_cic_ref)

    elif dataset_key == "ot_ics":
        def _build_otics_ref() -> tuple[np.ndarray, np.ndarray]:
            arts = ml_registry.get_ot_ics_artifacts()
            df_ics = ml_registry.get_ot_ics_data()
            df_ben = df_ics[df_ics["malware"] == 0] if "malware" in df_ics.columns else df_ics
            if df_ben.empty:
                df_ben = df_ics
            df_ben = df_ben.iloc[:2000]
            X_r = df_ben[feature_cols].apply(pd.to_numeric, errors="coerce").dropna().to_numpy(dtype=np.float64)
            if len(X_r) > 0 and arts.get("rf") is not None:
                s_r = arts["rf"].predict_proba(X_r)[:, 1]
            else:
                s_r = np.zeros(len(X_r), dtype=np.float64)
            return X_r, s_r

        X_ref, scores_ref = _get_cached_reference_bundle("mon_ref:ot_ics", _build_otics_ref)

    elif dataset_key.startswith("ton_iot_"):
        device = dataset_key.replace("ton_iot_", "", 1)

        def _build_ton_ref() -> tuple[np.ndarray, np.ndarray]:
            models = ml_registry.get_ton_iot_models(device)
            df = ml_registry.get_ton_iot_data(device)
            n_train = int(len(df) * 0.7)
            df_base = df.iloc[: min(5000, n_train)].copy()
            for col, mapping in DEVICE_ENCODERS.get(device, {}).items():
                if col in df_base.columns:
                    df_base[col] = df_base[col].astype(str).str.strip().str.lower().map(mapping).fillna(0.0)
            X_r = df_base[feature_cols].astype(np.float64).to_numpy()
            if models.get("autoencoder_bundle"):
                ae, preproc, _ = models["autoencoder_bundle"]
                with torch.no_grad():
                    s_r, _ = ae.reconstruction_error(torch.from_numpy(preproc.transform(X_r)))
            else:
                s_r = np.zeros(len(X_r), dtype=np.float64)
            return X_r, s_r

        X_ref, scores_ref = _get_cached_reference_bundle(f"mon_ref:{dataset_key}", _build_ton_ref)

    if X_ref is None or scores_ref is None or len(X_ref) == 0:
        return None

    n_cols = min(len(feature_cols), X_ref.shape[1], X_batch.shape[1])
    feat_drifts = [
        {"feature": feature_cols[i], "psi": _compute_psi(X_ref[:, i], X_batch[:, i])}
        for i in range(n_cols)
    ]
    feat_drifts.sort(key=lambda x: x["psi"], reverse=True)

    score_psi = _compute_psi(scores_ref, scores_batch)
    drift_status = "HIGH_DRIFT_ALERT" if score_psi >= 0.25 else ("MODERATE_SHIFT" if score_psi >= 0.10 else "NORMAL")
    mean_score = float(np.mean(scores_batch))
    timeline = _build_timeline_points(scores_batch, threshold, probs=probs_batch)

    mode_label = "UPLOADED_BATCH" if run_mode == "UPLOADED_BATCH" else "SIMULATED_STREAM"
    notes = f"PSI recalculated from {domain} analysis ({source_label}, {len(X_batch)} records vs {dataset_key} baseline)."
    persisted_payload = json.dumps({
        "note": notes,
        "feature_drift_top": feat_drifts[:6],
        "timeline_points": timeline,
    })

    run_id = db.execute(
        """
        INSERT INTO monitoring_runs
            (run_mode, domain, dataset_name, batch_size, records_processed, known_attacks_count,
             unknown_anomalies_count, mean_anomaly_score, drift_psi, drift_status, summary_notes, executed_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            mode_label,
            domain,
            dataset_key,
            len(X_batch),
            len(X_batch),
            int(known_attacks),
            int(unknown_anomalies),
            round(mean_score, 6),
            score_psi,
            drift_status,
            persisted_payload,
            user_id,
        ),
    )

    log_audit_event(
        "ADAPTIVE_MONITORING",
        f"Updated PSI drift (#{run_id}) for {dataset_key} ({source_label})",
        f"PSI={score_psi}, status={drift_status}, top_feature={feat_drifts[0]['feature'] if feat_drifts else 'N/A'}",
        "WARNING" if drift_status != "NORMAL" else "SUCCESS",
        user_id,
        username,
        ip_source,
    )
    return {
        "run_id": run_id,
        "drift_psi": score_psi,
        "drift_status": drift_status,
        "feature_drift_top": feat_drifts[:6],
    }


def run_simulated_monitoring_stream(
    domain: str,
    dataset: str,
    batch_size: int,
    batch_index: int,
    inject_synthetic_drift_test: bool,
    user_id: Optional[int],
    username: str,
    ip_source: str,
) -> Dict[str, Any]:
    if domain == "IT" and dataset == "unsw_nb15":
        resnet_bundle = ml_registry.get_unsw_resnet()
        ae_bundle = ml_registry.get_unsw_autoencoder()
        if not resnet_bundle or not ae_bundle:
            raise HTTPException(status_code=503, detail="UNSW-NB15 DL models unavailable.")
        resnet, res_preproc, _ = resnet_bundle
        ae, ae_preproc, ae_meta = ae_bundle

        df_d5, _, df_dec = ml_registry.get_unsw_data()
        feature_cols = UNSWLoader.get_feature_columns(df_dec)

        start = (batch_index * batch_size) % max(1, len(df_dec) - batch_size)
        df_batch = df_dec.iloc[start : start + batch_size].copy()

        # Baseline reference: 2,000 normal flows from D5
        df_ref = df_d5[df_d5["label"] == 0].iloc[:2000]
        X_ref_raw = df_ref[feature_cols].to_numpy(dtype=np.float64)
        X_batch_raw = df_batch[feature_cols].to_numpy(dtype=np.float64)

        if inject_synthetic_drift_test:
            # Explicit stress-test perturbation on rate/sbytes/dbytes to validate drift alarm
            X_batch_raw = X_batch_raw.copy()
            X_batch_raw[:, :8] = X_batch_raw[:, :8] * 1.85 + 25.0

        X_res = res_preproc.transform(X_batch_raw)
        X_ae = ae_preproc.transform(X_batch_raw)
        X_ref_ae = ae_preproc.transform(X_ref_raw)

        with torch.no_grad():
            probs = torch.sigmoid(resnet(torch.from_numpy(X_res))).numpy()
            scores_batch, _ = ae.reconstruction_error(torch.from_numpy(X_ae))
            scores_ref, _ = ae.reconstruction_error(torch.from_numpy(X_ref_ae))

        eff_tau = get_effective_threshold("unsw_ae:tau_95", float(ae_meta["calibrated_thresholds"]["tau_95"]))
        known_attacks = int(np.sum(probs >= 0.5))
        unknown_anoms = int(np.sum((probs < 0.5) & (scores_batch >= eff_tau)))
        mean_score = float(np.mean(scores_batch))
        score_psi = _compute_psi(scores_ref, scores_batch)

        feat_drifts = [
            {"feature": feature_cols[i], "psi": _compute_psi(X_ref_raw[:, i], X_batch_raw[:, i])}
            for i in range(len(feature_cols))
        ]
        feat_drifts.sort(key=lambda x: x["psi"], reverse=True)

        timeline = []
        win = max(10, len(scores_batch) // 10)
        for w in range(0, len(scores_batch), win):
            sl = scores_batch[w : w + win]
            pr = probs[w : w + win]
            timeline.append({
                "window": f"W{len(timeline)+1}",
                "mean_anomaly_score": round(float(np.mean(sl)), 5),
                "anomaly_rate_pct": round(float(np.mean(sl >= eff_tau) * 100.0), 2),
                "attack_rate_pct": round(float(np.mean(pr >= 0.5) * 100.0), 2),
                "threshold": round(eff_tau, 5),
            })

    elif domain == "OT" and dataset.startswith("ton_iot_"):
        device = dataset.replace("ton_iot_", "")
        models = ml_registry.get_ton_iot_models(device)
        if not models["autoencoder_bundle"]:
            raise HTTPException(status_code=503, detail=f"ToN_IoT autoencoder for '{device}' unavailable.")
        ae, preproc, meta = models["autoencoder_bundle"]
        df = ml_registry.get_ton_iot_data(device)
        n_train = int(len(df) * 0.7)
        df_base = df.iloc[: min(2000, n_train)]
        df_holdout = df.iloc[n_train:]
        start = (batch_index * batch_size) % max(1, len(df_holdout) - batch_size)
        df_batch = df_holdout.iloc[start : start + batch_size].copy()

        def _encode(dframe: pd.DataFrame) -> np.ndarray:
            d = dframe.copy()
            for col, mapping in DEVICE_ENCODERS.get(device, {}).items():
                d[col] = d[col].astype(str).str.strip().str.lower().map(mapping).fillna(0.0)
            fcols = [c for c in df.columns if c not in META_COLS]
            return d[fcols].astype(np.float64).to_numpy()

        fcols = [c for c in df.columns if c not in META_COLS]
        X_ref_raw = _encode(df_base)
        X_batch_raw = _encode(df_batch)
        if inject_synthetic_drift_test:
            X_batch_raw = X_batch_raw + np.std(X_ref_raw, axis=0) * 2.2 + 1.5

        scores_ref, _ = ae.reconstruction_error(torch.from_numpy(preproc.transform(X_ref_raw)))
        scores_batch, _ = ae.reconstruction_error(torch.from_numpy(preproc.transform(X_batch_raw)))
        eff_tau = get_effective_threshold(f"ton_iot_{device}_ae:tau_95", float(meta["calibrated_thresholds"]["tau_95"]))

        known_attacks = 0
        unknown_anoms = int(np.sum(scores_batch >= eff_tau))
        mean_score = float(np.mean(scores_batch))
        score_psi = _compute_psi(scores_ref, scores_batch)

        feat_drifts = [{"feature": fcols[i], "psi": _compute_psi(X_ref_raw[:, i], X_batch_raw[:, i])} for i in range(len(fcols))]
        feat_drifts.sort(key=lambda x: x["psi"], reverse=True)

        timeline = []
        win = max(10, len(scores_batch) // 10)
        for w in range(0, len(scores_batch), win):
            sl = scores_batch[w : w + win]
            timeline.append({
                "window": f"W{len(timeline)+1}",
                "mean_anomaly_score": round(float(np.mean(sl)), 5),
                "anomaly_rate_pct": round(float(np.mean(sl >= eff_tau) * 100.0), 2),
                "attack_rate_pct": 0.0,
                "threshold": round(eff_tau, 5),
            })
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported domain/dataset combination: {domain}/{dataset}")

    drift_status = "HIGH_DRIFT_ALERT" if score_psi >= 0.25 else ("MODERATE_SHIFT" if score_psi >= 0.10 else "NORMAL")
    notes = (
        f"SIMULATED STREAM (Replay of frozen {dataset} partition, batch_index={batch_index}"
        + (", synthetic drift stress-test ON" if inject_synthetic_drift_test else "")
        + "). Not live NIC packet capture."
    )
    persisted_payload = json.dumps({
        "note": notes,
        "feature_drift_top": feat_drifts[:6],
        "timeline_points": timeline,
    })

    run_id = db.execute(
        """
        INSERT INTO monitoring_runs
            (run_mode, domain, dataset_name, batch_size, records_processed, known_attacks_count,
             unknown_anomalies_count, mean_anomaly_score, drift_psi, drift_status, summary_notes, executed_by)
        VALUES ('SIMULATED_STREAM', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (domain, dataset, batch_size, len(df_batch), known_attacks, unknown_anoms, round(mean_score, 6), score_psi, drift_status, persisted_payload, user_id),
    )

    log_audit_event("ADAPTIVE_MONITORING", f"Simulated stream run #{run_id} on {dataset}", f"PSI={score_psi}, status={drift_status}", "WARNING" if drift_status != "NORMAL" else "SUCCESS", user_id, username, ip_source)

    row = db.fetch_one("SELECT * FROM monitoring_runs WHERE run_id = %s", (run_id,))
    return {
        **row,
        "summary_notes": notes,
        "feature_drift_top": feat_drifts[:6],
        "timeline_points": timeline,
    }


def evaluate_and_apply_adaptive_update(
    dataset: str,
    candidate_batch_size: int,
    target_quantile: float,
    simulate_poisoning_attack: bool,
    user_id: Optional[int],
    username: str,
    ip_source: str,
) -> Dict[str, Any]:
    """
    Controlled Adaptive Threshold & Baseline Calibration with Anti-Poisoning Safeguards:
    - Step 1: Reject high-anomaly outliers from candidate calibration pool (> 1.5x current tau).
    - Step 2: Poisoning Guard: If >25% of candidate samples are rejected as anomalous/poisoned,
              REJECT the entire update to prevent baseline corruption.
    - Step 3: Validation Gate: Measure FPR & Recall/Alarm Stability on frozen clean holdout validation.
              If FPR jumps > +3% or Recall drops > 2%, REJECT update and keep previous state.
    """
    if dataset == "unsw_nb15":
        ae_bundle = ml_registry.get_unsw_autoencoder()
        if not ae_bundle:
            raise HTTPException(status_code=503, detail="UNSW Autoencoder unavailable.")
        ae, preproc, meta = ae_bundle
        df_d5, _, df_dec = ml_registry.get_unsw_data()
        feature_cols = UNSWLoader.get_feature_columns(df_d5)

        thresh_key = "unsw_ae:tau_95"
        base_tau = float(meta["calibrated_thresholds"]["tau_95"])
        tau_before = get_effective_threshold(thresh_key, base_tau)

        # Frozen validation slice from Decontaminated D8 (10,000 rows)
        df_val = df_dec.iloc[:10000]
        X_val = preproc.transform(df_val[feature_cols].to_numpy(dtype=np.float64))
        y_val = df_val["label"].to_numpy()
        val_scores, _ = ae.reconstruction_error(torch.from_numpy(X_val))

        fpr_before = float(np.mean(val_scores[y_val == 0] >= tau_before))
        rec_before = float(np.mean(val_scores[y_val == 1] >= tau_before))

        # Candidate adaptation batch (normally clean D5 normal tail; or poisoned with attacks if simulated)
        if simulate_poisoning_attack:
            df_cand_norm = df_d5[df_d5["label"] == 0].sample(n=int(candidate_batch_size * 0.55), random_state=7)
            df_cand_pois = df_d5[df_d5["label"] == 1].sample(n=candidate_batch_size - len(df_cand_norm), random_state=7)
            df_cand = pd.concat([df_cand_norm, df_cand_pois])
        else:
            df_cand = df_d5[df_d5["label"] == 0].sample(n=min(candidate_batch_size, 5000), random_state=99)

        X_cand = preproc.transform(df_cand[feature_cols].to_numpy(dtype=np.float64))
        cand_scores, _ = ae.reconstruction_error(torch.from_numpy(X_cand))

        # Anti-poisoning outlier gate
        gate_limit = tau_before * 1.5
        clean_mask = cand_scores <= gate_limit
        accepted_n = int(np.sum(clean_mask))
        rejected_n = len(cand_scores) - accepted_n
        poison_ratio = rejected_n / max(len(cand_scores), 1)

        if poison_ratio > 0.25 or accepted_n < 30:
            safeguard_status = "REJECTED_POISONING"
            tau_after = tau_before
            fpr_after = fpr_before
            rec_after = rec_before
            rationale = (
                f"Anti-Poisoning Guard blocked update: {rejected_n}/{len(cand_scores)} samples ({poison_ratio*100:.1f}%) "
                f"exceeded outlier gate ({gate_limit:.4f}), exceeding the 25% contamination ceiling."
            )
        else:
            # Blend validated clean candidate percentile with baseline (conservative EMA alpha=0.25)
            cand_tau = float(np.percentile(cand_scores[clean_mask], target_quantile))
            tau_candidate = 0.75 * tau_before + 0.25 * cand_tau
            fpr_after = float(np.mean(val_scores[y_val == 0] >= tau_candidate))
            rec_after = float(np.mean(val_scores[y_val == 1] >= tau_candidate))

            if (fpr_after - fpr_before) > 0.03 or (rec_before - rec_after) > 0.02:
                safeguard_status = "REJECTED_REGRESSION"
                tau_after = tau_before
                fpr_after = fpr_before
                rec_after = rec_before
                rationale = (
                    f"Validation Gate blocked update: candidate threshold ({tau_candidate:.5f}) degraded holdout "
                    f"Recall ({rec_before:.3f}->{rec_after:.3f}) or FPR ({fpr_before:.3f}->{fpr_after:.3f})."
                )
            else:
                safeguard_status = "APPROVED"
                tau_after = tau_candidate
                set_effective_threshold(thresh_key, tau_after)
                rationale = (
                    f"Controlled EMA threshold adaptation approved ({tau_before:.5f} -> {tau_after:.5f}); "
                    f"filtered {rejected_n} outliers; holdout validation gates passed."
                )

        model_label = "UNSW ZeroDayAutoencoder"
        val_before, val_after = rec_before, rec_after

    elif dataset == "ton_iot_modbus":
        models = ml_registry.get_ton_iot_models("modbus")
        if not models["autoencoder_bundle"]:
            raise HTTPException(status_code=503, detail="ToN_IoT modbus autoencoder unavailable.")
        ae, preproc, meta = models["autoencoder_bundle"]
        df = ml_registry.get_ton_iot_data("modbus")
        n_train = int(len(df) * 0.7)
        fcols = [c for c in df.columns if c not in META_COLS]

        thresh_key = "ton_iot_modbus_ae:tau_95"
        base_tau = float(meta["calibrated_thresholds"]["tau_95"])
        tau_before = get_effective_threshold(thresh_key, base_tau)

        X_val = preproc.transform(df.iloc[n_train : n_train + 5000][fcols].astype(np.float64).to_numpy())
        val_scores, _ = ae.reconstruction_error(torch.from_numpy(X_val))
        alarm_before = float(np.mean(val_scores >= tau_before))

        X_cand = preproc.transform(df.iloc[n_train - candidate_batch_size : n_train][fcols].astype(np.float64).to_numpy())
        if simulate_poisoning_attack:
            X_cand = X_cand.copy()
            X_cand[: int(len(X_cand) * 0.45)] += 4.5
        cand_scores, _ = ae.reconstruction_error(torch.from_numpy(X_cand))

        gate_limit = tau_before * 1.5
        clean_mask = cand_scores <= gate_limit
        accepted_n = int(np.sum(clean_mask))
        rejected_n = len(cand_scores) - accepted_n
        poison_ratio = rejected_n / max(len(cand_scores), 1)

        if poison_ratio > 0.25 or accepted_n < 30:
            safeguard_status = "REJECTED_POISONING"
            tau_after = tau_before
            alarm_after = alarm_before
            rationale = f"Anti-Poisoning Guard blocked ToN_IoT Modbus update ({poison_ratio*100:.1f}% outlier contamination)."
        else:
            cand_tau = float(np.percentile(cand_scores[clean_mask], target_quantile))
            tau_candidate = 0.75 * tau_before + 0.25 * cand_tau
            alarm_after = float(np.mean(val_scores >= tau_candidate))
            if abs(alarm_after - alarm_before) > 0.05:
                safeguard_status = "REJECTED_REGRESSION"
                tau_after = tau_before
                alarm_after = alarm_before
                rationale = f"Stability Gate rejected Modbus threshold shift (alarm rate delta > 5%)."
            else:
                safeguard_status = "APPROVED"
                tau_after = tau_candidate
                set_effective_threshold(thresh_key, tau_after)
                rationale = f"Approved conservative Modbus boundary recalibration ({tau_before:.5f} -> {tau_after:.5f})."

        model_label = "ToN_IoT Modbus Autoencoder"
        fpr_before, fpr_after = alarm_before, alarm_after
        val_before, val_after = 1.0 - alarm_before, 1.0 - alarm_after
    else:
        raise HTTPException(status_code=400, detail="Unsupported dataset for adaptive update.")

    uid = db.execute(
        """
        INSERT INTO adaptive_model_updates (
            model_name, dataset_name, update_type, candidate_samples, accepted_samples, rejected_poison_samples,
            threshold_before, threshold_after, val_metric_before, val_metric_after,
            fpr_before, fpr_after, safeguard_status, rationale, initiated_by
        ) VALUES (%s, %s, 'THRESHOLD_RECALIBRATION', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            model_label,
            dataset,
            candidate_batch_size,
            accepted_n,
            rejected_n,
            round(tau_before, 6),
            round(tau_after, 6),
            round(val_before, 4),
            round(val_after, 4),
            round(fpr_before, 4),
            round(fpr_after, 4),
            safeguard_status,
            rationale,
            user_id,
        ),
    )

    log_audit_event(
        "ADAPTIVE_MODEL_UPDATE",
        f"[{safeguard_status}] {model_label} update #{uid}",
        rationale,
        "SUCCESS" if safeguard_status == "APPROVED" else "WARNING",
        user_id,
        username,
        ip_source,
    )
    return db.fetch_one("SELECT * FROM adaptive_model_updates WHERE update_id = %s", (uid,))


def rollback_adaptive_threshold(dataset: str, reason: str, user_id: Optional[int], username: str, ip_source: str) -> Dict[str, Any]:
    if dataset == "unsw_nb15":
        ae_bundle = ml_registry.get_unsw_autoencoder()
        if not ae_bundle:
            raise HTTPException(status_code=503, detail="UNSW Autoencoder unavailable.")
        _, _, meta = ae_bundle
        key = "unsw_ae:tau_95"
        base_tau = float(meta["calibrated_thresholds"]["tau_95"])
        model_label = "UNSW ZeroDayAutoencoder"
    elif dataset == "ton_iot_modbus":
        models = ml_registry.get_ton_iot_models("modbus")
        if not models["autoencoder_bundle"]:
            raise HTTPException(status_code=503, detail="ToN_IoT Modbus Autoencoder unavailable.")
        _, _, meta = models["autoencoder_bundle"]
        key = "ton_iot_modbus_ae:tau_95"
        base_tau = float(meta["calibrated_thresholds"]["tau_95"])
        model_label = "ToN_IoT Modbus Autoencoder"
    else:
        raise HTTPException(status_code=400, detail="Unsupported dataset.")

    prev_tau = get_effective_threshold(key, base_tau)
    set_effective_threshold(key, base_tau)

    uid = db.execute(
        """
        INSERT INTO adaptive_model_updates (
            model_name, dataset_name, update_type, candidate_samples, accepted_samples, rejected_poison_samples,
            threshold_before, threshold_after, val_metric_before, val_metric_after,
            fpr_before, fpr_after, safeguard_status, rationale, initiated_by
        ) VALUES (%s, %s, 'ROLLBACK', 0, 0, 0, %s, %s, 0.0, 0.0, 0.0, 0.0, 'ROLLED_BACK', %s, %s)
        """,
        (model_label, dataset, round(prev_tau, 6), round(base_tau, 6), reason, user_id),
    )
    log_audit_event("ADAPTIVE_ROLLBACK", f"Rolled back {model_label} to baseline tau_95={base_tau:.6f}", reason, "WARNING", user_id, username, ip_source)
    return db.fetch_one("SELECT * FROM adaptive_model_updates WHERE update_id = %s", (uid,))
