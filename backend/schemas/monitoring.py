from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SimulateStreamRequest(BaseModel):
    domain: str = Field(default="IT", pattern="^(IT|OT)$")
    dataset: str = Field(default="unsw_nb15", pattern="^(unsw_nb15|ot_ics|ton_iot_modbus|ton_iot_weather|ton_iot_fridge)$")
    batch_size: int = Field(default=200, ge=20, le=2000)
    batch_index: int = Field(default=0, ge=0, le=100)
    inject_synthetic_drift_test: bool = Field(default=False)


class MonitoringRunResponse(BaseModel):
    run_id: int
    created_at: datetime
    run_mode: str
    domain: str
    dataset_name: str
    batch_size: int
    records_processed: int
    known_attacks_count: int
    unknown_anomalies_count: int
    mean_anomaly_score: float
    drift_psi: float
    drift_status: str
    summary_notes: str
    feature_drift_top: List[Dict[str, Any]]
    timeline_points: List[Dict[str, Any]]


class AdaptiveUpdateRequest(BaseModel):
    dataset: str = Field(default="unsw_nb15", pattern="^(unsw_nb15|ton_iot_modbus)$")
    candidate_batch_size: int = Field(default=200, ge=50, le=1000)
    target_quantile: float = Field(default=95.0, ge=90.0, le=99.5)
    simulate_poisoning_attack: bool = Field(default=False)


class AdaptiveUpdateRecord(BaseModel):
    update_id: int
    created_at: datetime
    model_name: str
    dataset_name: str
    update_type: str
    candidate_samples: int
    accepted_samples: int
    rejected_poison_samples: int
    threshold_before: float
    threshold_after: float
    val_metric_before: float
    val_metric_after: float
    fpr_before: float
    fpr_after: float
    safeguard_status: str
    rationale: str


class RollbackRequest(BaseModel):
    dataset: str = Field(default="unsw_nb15", pattern="^(unsw_nb15|ton_iot_modbus)$")
    reason: str = Field(default="Manual analyst rollback to verified baseline threshold", min_length=5, max_length=255)
