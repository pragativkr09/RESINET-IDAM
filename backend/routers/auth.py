from typing import Any, Dict
from fastapi import APIRouter, Depends, Request

from backend.schemas.auth import LoginRequest, LoginResponse, UserProfile
from backend.services.iam_service import (
    authenticate_user,
    get_current_auth_context,
    revoke_session,
    sanitize_user_profile,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request):
    ip = request.client.host if request.client else "127.0.0.1"
    ua = request.headers.get("user-agent", "unknown")
    return authenticate_user(
        username=payload.username,
        password=payload.password,
        ip_address=ip,
        user_agent=ua,
        network_zone=payload.network_zone,
        device_posture_score=payload.device_posture_score,
        mfa_verified=payload.mfa_verified,
    )


@router.post("/admin-login", response_model=LoginResponse)
def admin_login(payload: LoginRequest, request: Request):
    ip = request.client.host if request.client else "127.0.0.1"
    ua = request.headers.get("user-agent", "unknown")
    return authenticate_user(
        username=payload.username,
        password=payload.password,
        ip_address=ip,
        user_agent=ua,
        network_zone="CORPORATE_IT",
        device_posture_score=payload.device_posture_score,
        mfa_verified=payload.mfa_verified,
        require_admin=True,
    )


@router.post("/logout")
def logout(auth_ctx: Dict[str, Any] = Depends(get_current_auth_context)):
    revoke_session(auth_ctx["session"]["session_id"], auth_ctx["user"], auth_ctx["ip_address"])
    return {"status": "logged_out", "session_id": auth_ctx["session"]["session_id"]}


@router.get("/me", response_model=UserProfile)
def me(auth_ctx: Dict[str, Any] = Depends(get_current_auth_context)):
    return sanitize_user_profile(auth_ctx["user"])
