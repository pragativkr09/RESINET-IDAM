from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator

VALID_NETWORK_ZONES = {
    "CORPORATE_IT",
    "OT_CONTROL_NET",
    "VPN_REMOTE",
    "UNTRUSTED_EXTERNAL",
}


def _validate_zones_csv(value: str) -> str:
    zones = [z.strip().upper() for z in value.split(",") if z.strip()]
    if not zones:
        raise ValueError("At least one valid network zone is required.")
    invalid = [z for z in zones if z not in VALID_NETWORK_ZONES]
    if invalid:
        raise ValueError(f"Unsupported network zone(s): {', '.join(invalid)}")
    # Preserve order while deduplicating
    return ",".join(dict.fromkeys(zones))


class ZeroTrustPolicyOut(BaseModel):
    policy_id: int
    policy_name: str
    resource_name: str
    action_name: str
    required_permission: str
    min_trust_score: float
    allowed_zones: str
    require_mfa: bool
    is_enabled: bool
    description: str
    created_at: datetime


class ZeroTrustPolicyCreate(BaseModel):
    policy_name: str = Field(..., min_length=3, max_length=100)
    resource_name: str = Field(..., min_length=2, max_length=64)
    action_name: str = Field(..., min_length=2, max_length=64)
    required_permission: str = Field(..., min_length=2, max_length=100)
    min_trust_score: float = Field(..., ge=0.0, le=100.0)
    allowed_zones: str = Field(default="CORPORATE_IT,OT_CONTROL_NET")
    require_mfa: bool = True
    is_enabled: bool = True
    description: str = Field(..., min_length=5, max_length=255)

    @field_validator("allowed_zones")
    @classmethod
    def check_zones(cls, v: str) -> str:
        return _validate_zones_csv(v)


class ZeroTrustPolicyUpdate(BaseModel):
    min_trust_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    allowed_zones: Optional[str] = None
    require_mfa: Optional[bool] = None
    is_enabled: Optional[bool] = None
    description: Optional[str] = Field(default=None, min_length=5, max_length=255)

    @field_validator("allowed_zones")
    @classmethod
    def check_zones(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _validate_zones_csv(v)


class AccessEvaluationRequest(BaseModel):
    resource_name: str = Field(..., min_length=2, max_length=64)
    action_name: str = Field(..., min_length=2, max_length=64)
    network_zone: str = Field(
        default="CORPORATE_IT",
        pattern="^(CORPORATE_IT|OT_CONTROL_NET|VPN_REMOTE|UNTRUSTED_EXTERNAL)$",
    )
    device_posture_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    device_trust_status: Optional[str] = Field(
        default=None,
        pattern="^(TRUSTED|DEGRADED|UNTRUSTED)$",
    )
    mfa_verified: Optional[bool] = Field(default=None)
    recent_anomalies_count: int = Field(default=0, ge=0, le=500)
    access_purpose: Optional[str] = Field(default=None, max_length=140)
    claimed_username: Optional[str] = Field(default=None, max_length=64)


class ZeroTrustSessionContextResponse(BaseModel):
    user_id: int
    username: str
    full_name: str
    role_name: str
    department: str
    user_domain: str
    clearance_level: str
    trust_baseline: float
    failed_login_attempts: int
    session_id: str
    session_zone: str
    device_posture_score: float
    mfa_verified: bool
    device_verification_source: str
    mfa_verification_source: str


class RiskFactorBreakdown(BaseModel):
    factor: str
    status: str
    impact: str
    detail: str


class AccessEvaluationResponse(BaseModel):
    decision_id: int
    decision: str
    display_decision: str = ""
    computed_trust_score: float
    required_trust_score: float
    risk_score: float = 0.0
    risk_level: str = "LOW"
    behavior_risk_penalty: float
    policy_name: str
    user_domain: str = "IT"
    resource_domain: str = "IT_OT"
    resource_sensitivity: str = "HIGH"
    effective_zone: str = "CORPORATE_IT"
    effective_posture: float = 0.0
    effective_mfa: bool = False
    access_purpose: Optional[str] = None
    reason: str
    checks: List[Dict[str, Any]]
    risk_factors: List[RiskFactorBreakdown] = []
    evaluated_at: datetime


class AccessDecisionRecord(BaseModel):
    decision_id: int
    user_id: Optional[int] = None
    username: Optional[str] = None
    user_full_name: Optional[str] = None
    user_role: Optional[str] = None
    user_department: Optional[str] = None
    policy_id: Optional[int] = None
    policy_name: Optional[str] = None
    required_permission: Optional[str] = None
    required_trust_score: Optional[float] = None
    allowed_zones: Optional[str] = None
    require_mfa: Optional[bool] = None
    session_mfa_verified: Optional[bool] = None
    resource_name: str
    action_name: str
    network_zone: str
    device_posture_score: float
    behavior_risk_penalty: float
    computed_trust_score: float
    risk_score: float = 0.0
    risk_level: str = "LOW"
    decision: str
    reason: str
    ip_source: str
    evaluated_at: datetime


class ZeroTrustStatsResponse(BaseModel):
    total_requests: int
    access_granted: int
    access_denied: int
    additional_verification_required: int
    high_risk_requests: int
    total_policies: int
    active_policies: int
    high_risk_trust_cutoff: float = 50.0


class ZeroTrustResourceOption(BaseModel):
    resource_name: str
    action_name: str
    label: str
    domain: str
    sensitivity: str
    description: str
    policy_configured: bool
    policy_enabled: bool
    required_permission: Optional[str] = None
    min_trust_score: Optional[float] = None
