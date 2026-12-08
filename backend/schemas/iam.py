from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern="^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=128, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=128)
    account_type: Optional[str] = Field(default=None, pattern="^(IT_USER|OT_USER|ADMINISTRATOR)$")
    role_name: str = Field(default="soc_analyst")
    department: str = Field(default="SOC", max_length=64)
    clearance_level: str = Field(default="L1_STANDARD", pattern="^(L1_STANDARD|L2_OPERATOR|L3_ELEVATED|L4_CRITICAL)$")
    trust_baseline: float = Field(default=80.0, ge=0.0, le=100.0)


class UserUpdateRequest(BaseModel):
    role_name: Optional[str] = None
    department: Optional[str] = Field(default=None, max_length=64)
    clearance_level: Optional[str] = Field(default=None, pattern="^(L1_STANDARD|L2_OPERATOR|L3_ELEVATED|L4_CRITICAL)$")
    trust_baseline: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    is_active: Optional[bool] = None


class UserSummary(BaseModel):
    user_id: int
    username: str
    email: str
    full_name: str
    role_id: int
    role_name: str
    department: str
    clearance_level: str
    trust_baseline: float
    is_active: bool
    failed_login_attempts: int
    last_login_at: Optional[datetime] = None
    created_at: datetime


class RoleSummary(BaseModel):
    role_id: int
    role_name: str
    description: str
    privilege_tier: int
    permissions: List[str]


class RolePermissionsUpdateRequest(BaseModel):
    permission_codes: List[str]


class PermissionSummary(BaseModel):
    permission_id: int
    permission_code: str
    resource_scope: str
    description: str


class AuditLogEntry(BaseModel):
    log_id: int
    timestamp: datetime
    user_id: Optional[int] = None
    username: str
    event_type: str
    user_action: str
    details: Optional[str] = None
    status: str
    ip_source: str
