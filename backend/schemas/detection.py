from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SampleAnalysisRequest(BaseModel):
    dataset: str = Field(
        default="unsw_nb15",
        pattern="^(unsw_nb15|cicids2017_sample|ot_ics|ton_iot_modbus|ton_iot_fridge|ton_iot_thermostat|ton_iot_weather|ton_iot_garage_door|ton_iot_gps_tracker|ton_iot_motion_light)$",
    )
    sample_size: int = Field(default=50, ge=5, le=500)
    anomaly_threshold_percentile: str = Field(default="tau_95", pattern="^(tau_90|tau_95|tau_99)$")
    partition: str = Field(default="decontaminated_test", pattern="^(decontaminated_test|original_test|full)$")


class FlowPredictionItem(BaseModel):
    flow_id: str
    row_number: Optional[int] = None
    domain: str
    dataset_source: str
    detection_category: str
    predicted_class: str
    ground_truth_label: Optional[str] = None
    confidence_score: float
    anomaly_score: float
    anomaly_threshold: float
    is_potential_zero_day: bool
    threat_severity: str
    model_used: str
    notes: Optional[str] = None
    methods_agree: Optional[bool] = None
    supervised_prediction: Optional[str] = None
    anomaly_detector_flagged: Optional[bool] = None
    explanation: Optional[str] = None
    recommended_action: Optional[str] = None
    top_contributing_features: List[Dict[str, Any]] = Field(default_factory=list)
    record_features: Optional[Dict[str, Any]] = None
    record_values: Optional[List[Any]] = None


class DetectionBatchResponse(BaseModel):
    report_id: Optional[str] = None
    domain: str
    dataset_source: str
    filename: Optional[str] = None
    rows_in_file: Optional[int] = None
    model_used: Optional[str] = None
    detection_method: Optional[str] = None
    processing_status: str = "COMPLETED"
    total_flows: int
    benign_count: int
    known_attack_count: int
    unknown_anomaly_count: int
    potential_zero_day_count: int
    severity_breakdown: Dict[str, int]
    class_breakdown: Dict[str, int]
    scientific_disclaimer: str
    feature_names: List[str] = Field(default_factory=list)
    skipped_reasons: List[str] = Field(default_factory=list)
    dataset_profile: Optional[Dict[str, Any]] = None
    batch_explanation: Optional[Dict[str, Any]] = None
    recommended_actions: List[str] = Field(default_factory=list)
    results: List[FlowPredictionItem]


class AlertRecord(BaseModel):
    alert_id: int
    timestamp: datetime
    flow_id: str
    domain: str
    dataset_source: str
    detection_engine: str
    detection_category: str
    predicted_class: str
    confidence_score: float
    anomaly_score: float
    anomaly_threshold: float
    is_potential_zero_day: bool
    threat_severity: str
    dest_port: int
