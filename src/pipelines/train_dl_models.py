"""
RESINET-IDAM: Deep Learning Training & Zero-Day Evaluation Pipeline
Trains and empirically evaluates PyTorch models strictly without data leakage:
1. UNSW-NB15 ResNetTabularClassifier (Supervised DL vs RF/HGB/SGD on Orig & Decontam D8)
2. UNSW-NB15 TabularAutoencoder (Zero-Day Holdout: trained strictly on D5 Normal flows)
3. ToN_IoT TabularAutoencoders (Unsupervised OT baseline profiling across 7 devices)
"""

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from torch.utils.data import DataLoader, TensorDataset

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from src.config import BENCHMARKS_DIR, MODELS_DIR, RANDOM_SEED, TON_IOT_DEVICES
from src.data.loaders import ToNIoTLoader, UNSWLoader
from src.evaluation.metrics import compute_metric_difference, evaluate_binary_classification
from src.models.deep_learning import (
    ResNetTabularClassifier,
    TabularAutoencoder,
    TorchTabularPreprocessor,
    save_torch_bundle,
)
from src.pipelines.train_ot_ton_iot import DEVICE_ENCODERS, META_COLS


def set_seeds(seed: int = RANDOM_SEED) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)


def train_unsw_deep_learning() -> Dict[str, Any]:
    set_seeds(RANDOM_SEED)
    print("=" * 80)
    print("TRAINING UNSW-NB15 DEEP LEARNING MODELS (ResNetTabular + Zero-Day Autoencoder)")
    print("=" * 80)

    df_d5, df_d8_orig, df_d8_decontam = UNSWLoader.load()
    feature_cols = UNSWLoader.get_feature_columns(df_d5)

    X_d5 = df_d5[feature_cols].to_numpy(dtype=np.float64)
    y_d5 = df_d5["label"].to_numpy(dtype=np.int64)

    X_d8_orig = df_d8_orig[feature_cols].to_numpy(dtype=np.float64)
    y_d8_orig = df_d8_orig["label"].to_numpy(dtype=np.int64)

    X_d8_dec = df_d8_decontam[feature_cols].to_numpy(dtype=np.float64)
    y_d8_dec = df_d8_decontam["label"].to_numpy(dtype=np.int64)

    # Stratified internal split strictly inside D5 for early stopping (D8 untouched)
    tr_idx, val_idx = train_test_split(
        np.arange(len(X_d5)), test_size=0.15, stratify=y_d5, random_state=RANDOM_SEED
    )
    X_tr_raw, y_tr = X_d5[tr_idx], y_d5[tr_idx]
    X_val_raw, y_val = X_d5[val_idx], y_d5[val_idx]

    preproc = TorchTabularPreprocessor(feature_names=feature_cols, clip_value=10.0)
    X_tr = preproc.fit_transform(X_tr_raw)
    X_val = preproc.transform(X_val_raw)
    X_d8_orig_proc = preproc.transform(X_d8_orig)
    X_d8_dec_proc = preproc.transform(X_d8_dec)

    # ------------------------------------------------------------------
    # 1. Supervised ResNetTabularClassifier
    # ------------------------------------------------------------------
    print("\n[1/2] Training ResNetTabularClassifier on D5...")
    n_pos = float(np.sum(y_tr == 1))
    n_neg = float(np.sum(y_tr == 0))
    pos_weight = torch.tensor([n_neg / max(n_pos, 1.0)], dtype=torch.float32)

    model = ResNetTabularClassifier(in_features=len(feature_cols), hidden_dim=128, dropout=0.2)
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    optimizer = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=20)

    train_loader = DataLoader(
        TensorDataset(torch.from_numpy(X_tr), torch.from_numpy(y_tr.astype(np.float32))),
        batch_size=1024,
        shuffle=True,
    )

    best_val_f1 = -1.0
    best_state = None
    best_epoch = 0
    patience = 5
    no_improve = 0
    t0 = time.time()

    X_val_t = torch.from_numpy(X_val)
    for epoch in range(1, 21):
        model.train()
        total_loss = 0.0
        for bx, by in train_loader:
            optimizer.zero_grad()
            logits = model(bx)
            loss = criterion(logits, by)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            optimizer.step()
            total_loss += float(loss.item()) * len(bx)
        scheduler.step()

        model.eval()
        with torch.no_grad():
            val_probs = torch.sigmoid(model(X_val_t)).numpy()
            val_preds = (val_probs >= 0.5).astype(int)
            val_macro_f1 = float(f1_score(y_val, val_preds, average="macro"))

        if val_macro_f1 > best_val_f1 + 1e-4:
            best_val_f1 = val_macro_f1
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}
            best_epoch = epoch
            no_improve = 0
        else:
            no_improve += 1

        if epoch % 5 == 0 or epoch == 1:
            print(f"  Epoch {epoch:2d} | Loss: {total_loss/len(X_tr):.4f} | D5-Val Macro F1: {val_macro_f1:.4f}")
        if no_improve >= patience:
            print(f"  Early stopping triggered at epoch {epoch} (best epoch: {best_epoch})")
            break

    fit_time = time.time() - t0
    if best_state is not None:
        model.load_state_dict(best_state)
    model.eval()

    with torch.no_grad():
        t_inf = time.time()
        prob_orig = torch.sigmoid(model(torch.from_numpy(X_d8_orig_proc))).numpy()
        pred_orig = (prob_orig >= 0.5).astype(int)
        inf_orig_s = time.time() - t_inf

        t_inf2 = time.time()
        prob_dec = torch.sigmoid(model(torch.from_numpy(X_d8_dec_proc))).numpy()
        pred_dec = (prob_dec >= 0.5).astype(int)
        inf_dec_s = time.time() - t_inf2

    metrics_orig = evaluate_binary_classification(y_d8_orig, pred_orig, prob_orig)
    metrics_orig["inference_time_s"] = round(inf_orig_s, 4)

    metrics_dec = evaluate_binary_classification(y_d8_dec, pred_dec, prob_dec)
    metrics_dec["inference_time_s"] = round(inf_dec_s, 4)
    leakage_delta = compute_metric_difference(metrics_orig, metrics_dec)

    resnet_path = MODELS_DIR / "unsw_nb15_resnet_tabular.pt"
    save_torch_bundle(
        resnet_path,
        model,
        {
            "architecture": "ResNetTabularClassifier",
            "in_features": len(feature_cols),
            "hidden_dim": 128,
            "dropout": 0.2,
            "best_epoch": best_epoch,
            "val_macro_f1": round(best_val_f1, 6),
            "preprocessor": preproc.state_dict(),
        },
    )
    print(
        f"  [ResNetTabular] Decontam D8: Acc={metrics_dec['accuracy']*100:.2f}% | "
        f"Macro F1={metrics_dec['macro_f1']*100:.2f}% | ROC-AUC={metrics_dec['roc_auc']:.4f} | "
        f"PR-AUC={metrics_dec['pr_auc']:.4f}"
    )

    # ------------------------------------------------------------------
    # 2. Unsupervised Zero-Day Holdout Autoencoder (Trained ONLY on Normal D5)
    # ------------------------------------------------------------------
    print("\n[2/2] Training TabularAutoencoder strictly on D5 Normal flows (Zero-Day Holdout)...")
    normal_mask_d5 = y_d5 == 0
    X_norm_d5 = X_d5[normal_mask_d5]
    n_tr_idx, n_val_idx = train_test_split(
        np.arange(len(X_norm_d5)), test_size=0.15, random_state=RANDOM_SEED
    )

    ae_preproc = TorchTabularPreprocessor(feature_names=feature_cols, clip_value=10.0)
    X_ae_tr = ae_preproc.fit_transform(X_norm_d5[n_tr_idx])
    X_ae_val = ae_preproc.transform(X_norm_d5[n_val_idx])
    X_ae_test_dec = ae_preproc.transform(X_d8_dec)

    ae = TabularAutoencoder(in_features=len(feature_cols), latent_dim=12)
    ae_opt = torch.optim.AdamW(ae.parameters(), lr=1e-3, weight_decay=1e-4)
    ae_loss_fn = nn.MSELoss()
    ae_loader = DataLoader(TensorDataset(torch.from_numpy(X_ae_tr)), batch_size=512, shuffle=True)

    best_ae_loss = float("inf")
    best_ae_state = None
    t_ae = time.time()
    X_ae_val_t = torch.from_numpy(X_ae_val)

    for epoch in range(1, 26):
        ae.train()
        for (bx,) in ae_loader:
            ae_opt.zero_grad()
            recon = ae(bx)
            loss = ae_loss_fn(recon, bx)
            loss.backward()
            ae_opt.step()

        ae.eval()
        with torch.no_grad():
            val_recon = ae(X_ae_val_t)
            val_loss = float(ae_loss_fn(val_recon, X_ae_val_t).item())
        if val_loss < best_ae_loss:
            best_ae_loss = val_loss
            best_ae_state = {k: v.cpu().clone() for k, v in ae.state_dict().items()}
        if epoch % 5 == 0 or epoch == 1:
            print(f"  AE Epoch {epoch:2d} | Benign Val MSE: {val_loss:.6f}")

    ae_fit_time = time.time() - t_ae
    if best_ae_state is not None:
        ae.load_state_dict(best_ae_state)
    ae.eval()

    val_mse, _ = ae.reconstruction_error(X_ae_val_t)
    ae_thresholds = {
        "tau_90": float(np.percentile(val_mse, 90)),
        "tau_95": float(np.percentile(val_mse, 95)),
        "tau_99": float(np.percentile(val_mse, 99)),
    }

    test_mse, _ = ae.reconstruction_error(torch.from_numpy(X_ae_test_dec))
    # Normalize anomaly score into [0, 1) monotonic probability proxy for ROC/PR evaluation
    tau_95 = ae_thresholds["tau_95"]
    test_prob_proxy = 1.0 - np.exp(-test_mse / max(tau_95, 1e-6))

    threshold_evals = {}
    for t_key, t_val in ae_thresholds.items():
        preds = (test_mse >= t_val).astype(int)
        threshold_evals[t_key] = evaluate_binary_classification(y_d8_dec, preds, test_prob_proxy)
        threshold_evals[t_key]["threshold"] = round(t_val, 6)

    ae_path = MODELS_DIR / "unsw_nb15_autoencoder_zeroday.pt"
    save_torch_bundle(
        ae_path,
        ae,
        {
            "architecture": "TabularAutoencoder",
            "in_features": len(feature_cols),
            "latent_dim": 12,
            "trained_exclusively_on": "D5_NORMAL_FLOWS_ONLY",
            "normal_train_rows": len(n_tr_idx),
            "normal_val_rows": len(n_val_idx),
            "calibrated_thresholds": ae_thresholds,
            "preprocessor": ae_preproc.state_dict(),
        },
    )
    print(
        f"  [Zero-Day Autoencoder] Decontam D8 ROC-AUC={threshold_evals['tau_95']['roc_auc']:.4f} | "
        f"tau_95 Recall={threshold_evals['tau_95']['recall']*100:.2f}% | "
        f"tau_95 FPR={threshold_evals['tau_95']['fpr']*100:.2f}%"
    )

    report = {
        "pipeline": "UNSW-NB15 Deep Learning Benchmark (ResNetTabular + Zero-Day Autoencoder)",
        "dataset_info": {
            "d5_train_total": len(df_d5),
            "d5_normal_only_for_autoencoder": int(normal_mask_d5.sum()),
            "d8_original_rows": len(df_d8_orig),
            "d8_decontaminated_rows": len(df_d8_decontam),
            "features_count": len(feature_cols),
            "random_seed": RANDOM_SEED,
        },
        "models": {
            "ResNetTabularClassifier": {
                "artifact_file": resnet_path.name,
                "fit_time_seconds": round(fit_time, 2),
                "best_epoch": best_epoch,
                "d5_val_macro_f1": round(best_val_f1, 6),
                "track_1_original_d8": metrics_orig,
                "track_2_decontaminated_d8": metrics_dec,
                "leakage_delta": leakage_delta,
            },
            "ZeroDayTabularAutoencoder": {
                "artifact_file": ae_path.name,
                "fit_time_seconds": round(ae_fit_time, 2),
                "evaluation_protocol": "100% of Attack flows held out during training; trained strictly on D5 Normal flows.",
                "calibrated_thresholds": {k: round(v, 6) for k, v in ae_thresholds.items()},
                "decontaminated_d8_threshold_evaluations": threshold_evals,
                "limitation": (
                    "UNSW-NB15 D5/D8 partitions omit attack_cat sub-labels, so this holdout evaluates unseen binary attack "
                    "detection against a normal-only autoencoder baseline rather than per-family holdout."
                ),
            },
        },
    }

    out_path = BENCHMARKS_DIR / "unsw_nb15_dl_benchmark.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved UNSW DL benchmark to {out_path}")
    return report


def train_ton_iot_deep_autoencoders() -> Dict[str, Any]:
    set_seeds(RANDOM_SEED)
    print("\n" + "=" * 80)
    print("TRAINING ToN_IoT UNSUPERVISED PYTORCH AUTOENCODERS (7 OT Devices)")
    print("=" * 80)

    report: Dict[str, Any] = {
        "pipeline": "ToN_IoT Unsupervised PyTorch Autoencoder Profiling",
        "paradigm": "Unsupervised telemetry reconstruction profiling (NO supervised labels fabricated)",
        "devices": {},
    }

    for dev in TON_IOT_DEVICES:
        df = ToNIoTLoader.load_device(dev, prune_empty=True)
        df_enc = df.copy()
        for col, mapping in DEVICE_ENCODERS.get(dev, {}).items():
            df_enc[col] = df_enc[col].astype(str).str.strip().str.lower().map(mapping).fillna(0.0)
        feature_cols = [c for c in df.columns if c not in META_COLS]

        n_total = len(df_enc)
        n_train = int(n_total * 0.7)
        X_raw = df_enc[feature_cols].astype(np.float64).to_numpy()
        X_tr_raw, X_te_raw = X_raw[:n_train], X_raw[n_train:]

        preproc = TorchTabularPreprocessor(feature_names=feature_cols, clip_value=10.0)
        X_tr = preproc.fit_transform(X_tr_raw)
        X_te = preproc.transform(X_te_raw)

        # Subsample up to 100k rows chronologically spaced for fast CPU epoch fitting on >150k streams
        if len(X_tr) > 100_000:
            idx = np.linspace(0, len(X_tr) - 1, 100_000, dtype=int)
            X_fit = X_tr[idx]
        else:
            X_fit = X_tr

        latent = max(1, min(3, len(feature_cols) - 1)) if len(feature_cols) > 2 else 1
        ae = TabularAutoencoder(in_features=len(feature_cols), latent_dim=latent)
        opt = torch.optim.AdamW(ae.parameters(), lr=1e-3, weight_decay=1e-4)
        loss_fn = nn.MSELoss()
        loader = DataLoader(TensorDataset(torch.from_numpy(X_fit)), batch_size=1024, shuffle=True)

        t0 = time.time()
        for _ in range(10):
            ae.train()
            for (bx,) in loader:
                opt.zero_grad()
                loss = loss_fn(ae(bx), bx)
                loss.backward()
                opt.step()
        fit_time = time.time() - t0
        ae.eval()

        scores_tr, _ = ae.reconstruction_error(torch.from_numpy(X_tr))
        scores_te, _ = ae.reconstruction_error(torch.from_numpy(X_te))
        thresholds = {
            "tau_90": float(np.percentile(scores_tr, 90)),
            "tau_95": float(np.percentile(scores_tr, 95)),
            "tau_99": float(np.percentile(scores_tr, 99)),
        }
        alarm_95 = float(np.mean(scores_te >= thresholds["tau_95"]) * 100.0)
        alarm_99 = float(np.mean(scores_te >= thresholds["tau_99"]) * 100.0)
        ssr = float(np.mean(scores_te) / max(np.mean(scores_tr), 1e-9))

        ae_path = MODELS_DIR / f"ton_iot_{dev}_autoencoder.pt"
        save_torch_bundle(
            ae_path,
            ae,
            {
                "architecture": "TabularAutoencoder",
                "device_type": dev,
                "in_features": len(feature_cols),
                "latent_dim": latent,
                "calibrated_thresholds": thresholds,
                "preprocessor": preproc.state_dict(),
            },
        )

        report["devices"][dev] = {
            "active_records": n_total,
            "baseline_train": n_train,
            "holdout_test": n_total - n_train,
            "features": feature_cols,
            "fit_time_seconds": round(fit_time, 2),
            "calibrated_thresholds": {k: round(v, 6) for k, v in thresholds.items()},
            "holdout_alarm_rate_tau_95_pct": round(alarm_95, 2),
            "holdout_alarm_rate_tau_99_pct": round(alarm_99, 2),
            "score_separation_ratio": round(ssr, 4),
            "artifact_file": ae_path.name,
        }
        print(
            f"  [{dev:12s}] fit={fit_time:.2f}s | tau_95={thresholds['tau_95']:.6f} | "
            f"Holdout Alarm@95={alarm_95:.2f}% | SSR={ssr:.4f}"
        )

    out_path = BENCHMARKS_DIR / "ton_iot_dl_autoencoder_benchmark.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved ToN_IoT DL benchmark to {out_path}")
    return report


if __name__ == "__main__":
    train_unsw_deep_learning()
    train_ton_iot_deep_autoencoders()
