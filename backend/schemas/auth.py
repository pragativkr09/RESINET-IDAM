from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)
    network_zone: str = Field(default="CORPORATE_IT", pattern="^(CORPORATE_IT|OT_CONTROL_NET|VPN_REMOTE|UNTRUSTED_EXTERNAL)$")
    device_posture_score: float = Field(default=88.0, ge=0.0, le=100.0)
    mfa_verified: bool = Field(default=True)


class UserProfile(BaseModel):
    user_id: int
    username: str
    email: str
    full_name: str
    role_name: str
    department: str
    clearance_level: str
    trust_baseline: float
    is_active: bool
    permissions: List[str]
    last_login_at: Optional[datetime] = None


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    session_id: str
    user: UserProfile


class SessionInfo(BaseModel):
    session_id: str
    user_id: int
    username: str
    role_name: str
    ip_address: str
    network_zone: str
    device_posture_score: float
    mfa_verified: bool
    is_active: bool
    issued_at: datetime
    expires_at: datetime
    last_verified_at: datetime
    revoked_at: Optional[datetime] = None


class RegisterUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern="^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=128, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=128)
    role_name: str = Field(default="soc_analyst")
    department: str = Field(default="SOC", max_length=64)
    clearance_level: str = Field(default="L1_STANDARD", pattern="^(L1_STANDARD|L2_OPERATOR|L3_ELEVATED|L4_CRITICAL)$")
