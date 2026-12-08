"""
RESINET-IDAM: PyTorch Deep Learning Architectures (src/models/deep_learning.py)
Provides:
- ResNetTabularNet: Residual MLP for tabular intrusion classification
- TabularAutoencoder: Symmetric bottleneck autoencoder for unseen/zero-day anomaly detection
- TorchTabularPreprocessor: Leak-free log1p + Robust/Standard scaling + clipping wrapper
"""

from pathlib import Path
from typing import Dict, List, Optional, Tuple
import numpy as np
import torch
import torch.nn as nn


class TorchTabularPreprocessor:
    """
    Leak-free preprocessor for tabular neural networks.
    Fits skewed-column log1p mask, median/IQR or mean/std strictly on training data.
    """

    def __init__(self, feature_names: List[str], clip_value: float = 10.0) -> None:
        self.feature_names = list(feature_names)
        self.clip_value = float(clip_value)
        self.log_mask: Optional[np.ndarray] = None
        self.center_: Optional[np.ndarray] = None
        self.scale_: Optional[np.ndarray] = None
        self.is_fitted: bool = False

    def fit(self, X: np.ndarray) -> "TorchTabularPreprocessor":
        X_arr = np.nan_to_num(np.asarray(X, dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0)
        # Identify non-negative heavy-tailed columns suitable for log1p compression
        mins = np.min(X_arr, axis=0)
        maxs = np.max(X_arr, axis=0)
        stds = np.std(X_arr, axis=0)
        self.log_mask = (mins >= 0.0) & ((maxs > 100.0) | (stds > 50.0))

        X_proc = X_arr.copy()
        if np.any(self.log_mask):
            X_proc[:, self.log_mask] = np.log1p(np.maximum(X_proc[:, self.log_mask], 0.0))

        # Robust center and scale with fallback to std/1.0 for sparse binary columns
        q25 = np.percentile(X_proc, 25, axis=0)
        q50 = np.percentile(X_proc, 50, axis=0)
        q75 = np.percentile(X_proc, 75, axis=0)
        iqr = q75 - q25
        std = np.std(X_proc, axis=0)

        self.center_ = q50
        self.scale_ = np.where(iqr > 1e-6, iqr, np.where(std > 1e-6, std, 1.0))
        self.is_fitted = True
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        if not self.is_fitted or self.center_ is None or self.scale_ is None or self.log_mask is None:
            raise RuntimeError("TorchTabularPreprocessor must be fitted before transform().")
        X_arr = np.nan_to_num(np.asarray(X, dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0)
        X_proc = X_arr.copy()
        if np.any(self.log_mask):
            X_proc[:, self.log_mask] = np.log1p(np.maximum(X_proc[:, self.log_mask], 0.0))
        X_scaled = (X_proc - self.center_) / self.scale_
        X_clipped = np.clip(X_scaled, -self.clip_value, self.clip_value)
        return X_clipped.astype(np.float32)

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        return self.fit(X).transform(X)

    def state_dict(self) -> Dict:
        return {
            "feature_names": self.feature_names,
            "clip_value": self.clip_value,
            "log_mask": self.log_mask.tolist() if self.log_mask is not None else [],
            "center": self.center_.tolist() if self.center_ is not None else [],
            "scale": self.scale_.tolist() if self.scale_ is not None else [],
        }

    @classmethod
    def from_state_dict(cls, state: Dict) -> "TorchTabularPreprocessor":
        obj = cls(feature_names=state["feature_names"], clip_value=state["clip_value"])
        obj.log_mask = np.array(state["log_mask"], dtype=bool)
        obj.center_ = np.array(state["center"], dtype=np.float64)
        obj.scale_ = np.array(state["scale"], dtype=np.float64)
        obj.is_fitted = True
        return obj


class ResidualBlock(nn.Module):
    """Residual tabular block with BatchNorm, SiLU activation, and Dropout."""

    def __init__(self, dim: int, dropout: float = 0.2) -> None:
        super().__init__()
        self.block = nn.Sequential(
            nn.Linear(dim, dim),
            nn.BatchNorm1d(dim),
            nn.SiLU(),
            nn.Dropout(dropout),
            nn.Linear(dim, dim),
            nn.BatchNorm1d(dim),
        )
        self.act = nn.SiLU()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.act(x + self.block(x))


class ResNetTabularClassifier(nn.Module):
    """
    ResiNet Deep Tabular Classifier for IT network flow classification.
    Uses residual skip connections to stabilize gradient flow across heterogeneous flow statistics.
    """

    def __init__(self, in_features: int, hidden_dim: int = 128, dropout: float = 0.2) -> None:
        super().__init__()
        self.in_features = in_features
        self.hidden_dim = hidden_dim
        self.dropout = dropout

        self.input_proj = nn.Sequential(
            nn.Linear(in_features, hidden_dim),
            nn.BatchNorm1d(hidden_dim),
            nn.SiLU(),
        )
        self.res1 = ResidualBlock(hidden_dim, dropout=dropout)
        self.res2 = ResidualBlock(hidden_dim, dropout=dropout)
        self.head = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.SiLU(),
            nn.Dropout(dropout * 0.75),
            nn.Linear(hidden_dim // 2, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.input_proj(x)
        h = self.res1(h)
        h = self.res2(h)
        return self.head(h).squeeze(-1)


class TabularAutoencoder(nn.Module):
    """
    Symmetric bottleneck Autoencoder trained exclusively on normal baseline traffic.
    Higher per-sample MSE reconstruction error indicates deviation from learned normal manifold.
    """

    def __init__(self, in_features: int, latent_dim: int = 8) -> None:
        super().__init__()
        self.in_features = in_features
        self.latent_dim = latent_dim
        h1 = max(latent_dim * 2, min(64, in_features * 2))
        h2 = max(latent_dim + 2, h1 // 2)

        self.encoder = nn.Sequential(
            nn.Linear(in_features, h1),
            nn.BatchNorm1d(h1),
            nn.SiLU(),
            nn.Linear(h1, h2),
            nn.BatchNorm1d(h2),
            nn.SiLU(),
            nn.Linear(h2, latent_dim),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, h2),
            nn.BatchNorm1d(h2),
            nn.SiLU(),
            nn.Linear(h2, h1),
            nn.BatchNorm1d(h1),
            nn.SiLU(),
            nn.Linear(h1, in_features),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        z = self.encoder(x)
        return self.decoder(z)

    @torch.no_grad()
    def reconstruction_error(self, x: torch.Tensor) -> Tuple[np.ndarray, np.ndarray]:
        """Returns (per_sample_mse, per_feature_squared_error)."""
        self.eval()
        recon = self.forward(x)
        sq_err = (x - recon) ** 2
        sample_mse = torch.mean(sq_err, dim=1).cpu().numpy()
        return sample_mse, sq_err.cpu().numpy()


def save_torch_bundle(filepath: Path, model: nn.Module, metadata: Dict) -> Path:
    filepath.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "model_state_dict": model.state_dict(),
        "metadata": metadata,
    }
    torch.save(payload, filepath)
    return filepath


def load_torch_bundle(filepath: Path, device: str = "cpu") -> Tuple[Dict, Dict]:
    payload = torch.load(filepath, map_location=device, weights_only=False)
    return payload["model_state_dict"], payload["metadata"]
