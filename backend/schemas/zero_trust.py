from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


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


class ZeroTrustPolicyUpdate(BaseModel):
    min_trust_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    allowed_zones: Optional[str] = None
    require_mfa: Optional[bool] = None
    is_enabled: Optional[bool] = None
    description: Optional[str] = Field(default=None, max_length=255)


class AccessEvaluationRequest(BaseModel):
    resource_name: str = Field(..., min_length=2, max_length=64)
    action_name: str = Field(..., min_length=2, max_length=64)
    network_zone: str = Field(default="CORPORATE_IT", pattern="^(CORPORATE_IT|OT_CONTROL_NET|VPN_REMOTE|UNTRUSTED_EXTERNAL)$")
    device_posture_score: float = Field(default=85.0, ge=0.0, le=100.0)
    mfa_verified: bool = True
    recent_anomalies_count: int = Field(default=0, ge=0, le=500)


class AccessEvaluationResponse(BaseModel):
    decision_id: int
    decision: str
    computed_trust_score: float
    required_trust_score: float
    behavior_risk_penalty: float
    policy_name: str
    reason: str
    checks: List[dict]
    evaluated_at: datetime


class AccessDecisionRecord(BaseModel):
    decision_id: int
    user_id: Optional[int] = None
    username: Optional[str] = None
    resource_name: str
    action_name: str
    network_zone: str
    device_posture_score: float
    behavior_risk_penalty: float
    computed_trust_score: float
    decision: str
    reason: str
    ip_source: str
    evaluated_at: datetime
