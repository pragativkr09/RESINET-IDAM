"""
RESINET-IDAM: ML & Deep Learning Artifact Registry
Loads and caches pretrained scikit-learn models, PyTorch DL models, preprocessors,
benchmark JSONs, and processed datasets without retraining on startup.
"""

import json
import sys
import warnings
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import joblib
import pandas as pd
import torch

from backend.core.config import PROJECT_ROOT, settings
from backend.core.logging_config import get_logger
from src.data.loaders import OTICSLoader, ToNIoTLoader, UNSWLoader
from src.models.deep_learning import (
    ResNetTabularClassifier,
    TabularAutoencoder,
    TorchTabularPreprocessor,
    load_torch_bundle,
)

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

logger = get_logger(__name__)
warnings.filterwarnings("ignore")


class MLRegistry:
    def __init__(self) -> None:
        self._cache: Dict[str, Any] = {}
        self._data_order: list[str] = []

    def _get_or_load_data(self, key: str, loader_fn: Any) -> Any:
        max_datasets = 1 if settings.APP_ENV == "production" else 2
        if key not in self._cache:
            while len(self._data_order) >= max_datasets:
                oldest = self._data_order.pop(0)
                self._cache.pop(oldest, None)
            self._cache[key] = loader_fn()
            self._data_order.append(key)
        return self._cache[key]

    def _load_joblib(self, filename: str) -> Any:
        key = f"joblib:{filename}"
        if key not in self._cache:
            path = settings.MODELS_DIR / filename
            if not path.exists():
                return None
            self._cache[key] = joblib.load(path)
        return self._cache[key]

    def get_cicids_artifacts(self) -> Dict[str, Any]:
        return {
            "classifier": self._load_joblib("cicids2017_best_classifier.joblib"),
            "scaler": self._load_joblib("cicids2017_scaler.joblib"),
            "iso_forest": self._load_joblib("cicids2017_isolation_forest.joblib"),
            "iso_scaler": self._load_joblib("cicids2017_iso_scaler.joblib"),
        }

    def get_unsw_baselines(self) -> Dict[str, Any]:
        return {
            "hgb": self._load_joblib("unsw_nb15_histgradientboosting.joblib"),
            "rf": self._load_joblib("unsw_nb15_randomforest.joblib"),
            "sgd": self._load_joblib("unsw_nb15_sgdclassifier.joblib"),
            "scaler": self._load_joblib("unsw_nb15_robust_scaler.joblib"),
        }

    def get_unsw_resnet(self) -> Optional[Tuple[ResNetTabularClassifier, TorchTabularPreprocessor, Dict[str, Any]]]:
        key = "torch:unsw_resnet"
        if key in self._cache:
            return self._cache[key]
        path = settings.MODELS_DIR / "unsw_nb15_resnet_tabular.pt"
        if not path.exists():
            return None
        state_dict, meta = load_torch_bundle(path)
        model = ResNetTabularClassifier(
            in_features=meta["in_features"],
            hidden_dim=meta["hidden_dim"],
            dropout=meta["dropout"],
        )
        model.load_state_dict(state_dict)
        model.eval()
        preproc = TorchTabularPreprocessor.from_state_dict(meta["preprocessor"])
        self._cache[key] = (model, preproc, meta)
        return self._cache[key]

    def get_unsw_autoencoder(self) -> Optional[Tuple[TabularAutoencoder, TorchTabularPreprocessor, Dict[str, Any]]]:
        key = "torch:unsw_ae"
        if key in self._cache:
            return self._cache[key]
        path = settings.MODELS_DIR / "unsw_nb15_autoencoder_zeroday.pt"
        if not path.exists():
            return None
        state_dict, meta = load_torch_bundle(path)
        model = TabularAutoencoder(in_features=meta["in_features"], latent_dim=meta["latent_dim"])
        model.load_state_dict(state_dict)
        model.eval()
        preproc = TorchTabularPreprocessor.from_state_dict(meta["preprocessor"])
        self._cache[key] = (model, preproc, meta)
        return self._cache[key]

    def get_ot_ics_artifacts(self) -> Dict[str, Any]:
        return {
            "rf": self._load_joblib("ot_ics_randomforest.joblib"),
            "hgb": self._load_joblib("ot_ics_histgradientboosting.joblib"),
            "scaler": self._load_joblib("ot_ics_standard_scaler.joblib"),
        }

    def get_ton_iot_models(self, device: str) -> Dict[str, Any]:
        iso = self._load_joblib(f"ton_iot_{device}_isolationforest.joblib")
        scaler = self._load_joblib(f"ton_iot_{device}_scaler.joblib")
        ae_key = f"torch:ton_iot_ae:{device}"
        if ae_key not in self._cache:
            ae_path = settings.MODELS_DIR / f"ton_iot_{device}_autoencoder.pt"
            if ae_path.exists():
                state_dict, meta = load_torch_bundle(ae_path)
                ae = TabularAutoencoder(in_features=meta["in_features"], latent_dim=meta["latent_dim"])
                ae.load_state_dict(state_dict)
                ae.eval()
                preproc = TorchTabularPreprocessor.from_state_dict(meta["preprocessor"])
                self._cache[ae_key] = (ae, preproc, meta)
            else:
                self._cache[ae_key] = None
        return {
            "iso_forest": iso,
            "scaler": scaler,
            "autoencoder_bundle": self._cache[ae_key],
        }

    def get_unsw_data(self) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
        return self._get_or_load_data("data:unsw", UNSWLoader.load)

    def get_ot_ics_data(self) -> pd.DataFrame:
        return self._get_or_load_data("data:ot_ics", OTICSLoader.load)

    def get_ton_iot_data(self, device: str) -> pd.DataFrame:
        return self._get_or_load_data(
            f"data:ton_iot:{device}",
            lambda: ToNIoTLoader.load_device(device, prune_empty=True),
        )

    def get_cicids_sample_df(self) -> pd.DataFrame:
        return self._get_or_load_data(
            "data:cicids_sample",
            lambda: pd.read_csv(settings.ARTIFACTS_DIR / "sample_traffic_cicids2017.csv")
            if (settings.ARTIFACTS_DIR / "sample_traffic_cicids2017.csv").exists()
            else pd.DataFrame(),
        )

    def get_all_benchmarks(self) -> Dict[str, Any]:
        files = {
            "cicids2017_pretrained": "cicids2017_evaluation_benchmark.json",
            "unsw_nb15_baselines": "unsw_nb15_dual_evaluation_benchmark.json",
            "unsw_nb15_deep_learning": "unsw_nb15_dl_benchmark.json",
            "ot_ics_baselines": "ot_ics_session_grouped_benchmark.json",
            "ton_iot_unsupervised_baselines": "ton_iot_unsupervised_benchmark.json",
            "ton_iot_deep_autoencoders": "ton_iot_dl_autoencoder_benchmark.json",
        }
        out: Dict[str, Any] = {}
        for k, fname in files.items():
            p = settings.BENCHMARKS_DIR / fname
            if p.exists():
                out[k] = json.loads(p.read_text(encoding="utf-8"))
        return out

    def status_summary(self) -> Dict[str, bool]:
        return {
            "cicids2017_rf_pretrained": (settings.MODELS_DIR / "cicids2017_best_classifier.joblib").exists(),
            "cicids2017_iforest_pretrained": (settings.MODELS_DIR / "cicids2017_isolation_forest.joblib").exists(),
            "unsw_hgb_baseline": (settings.MODELS_DIR / "unsw_nb15_histgradientboosting.joblib").exists(),
            "unsw_resnet_dl": (settings.MODELS_DIR / "unsw_nb15_resnet_tabular.pt").exists(),
            "unsw_zeroday_autoencoder": (settings.MODELS_DIR / "unsw_nb15_autoencoder_zeroday.pt").exists(),
            "ot_ics_rf": (settings.MODELS_DIR / "ot_ics_randomforest.joblib").exists(),
            "ton_iot_modbus_iforest": (settings.MODELS_DIR / "ton_iot_modbus_isolationforest.joblib").exists(),
            "ton_iot_modbus_autoencoder": (settings.MODELS_DIR / "ton_iot_modbus_autoencoder.pt").exists(),
        }

    def datasets_summary(self) -> Dict[str, bool]:
        return {
            "unsw_nb15_full_parquet": (settings.PROCESSED_DIR / "it_unsw_nb15_d5_train.parquet").exists(),
            "ot_ics_full_parquet": (settings.PROCESSED_DIR / "ot_ics_d1_d4_cleaned.parquet").exists(),
            "ton_iot_7_devices_parquet": (settings.PROCESSED_DIR / "ot_ton_iot_modbus.parquet").exists(),
            "cicids2017_sample_60_flows": (settings.ARTIFACTS_DIR / "sample_traffic_cicids2017.csv").exists(),
            "cicids2017_full_parquet_local": (settings.PROCESSED_DIR / "it_cicids2017_deduplicated.parquet").exists(),
        }


ml_registry = MLRegistry()
