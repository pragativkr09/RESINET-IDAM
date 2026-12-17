from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.db.connection import db
from backend.schemas.zero_trust import (
    AccessDecisionRecord,
    AccessEvaluationRequest,
    AccessEvaluationResponse,
    ZeroTrustPolicyCreate,
    ZeroTrustPolicyOut,
    ZeroTrustPolicyUpdate,
    ZeroTrustResourceOption,
    ZeroTrustSessionContextResponse,
    ZeroTrustStatsResponse,
)
from backend.services.iam_service import log_audit_event, require_permission
from backend.services.zero_trust_service import (
    evaluate_access_request,
    get_zero_trust_session_context,
    get_zero_trust_stats,
    list_decisions,
    list_policies,
    list_resource_options,
)

router = APIRouter(prefix="/api/zero-trust", tags=["Zero-Trust Security"])


def _require_admin_policy_actor(auth_ctx: Dict[str, Any]) -> None:
    if str(auth_ctx["user"].get("role_name", "")).lower() != "admin":
        log_audit_event(
            "ZERO_TRUST_POLICY",
            f"Blocked non-admin policy modification by '{auth_ctx['user']['username']}'",
            f"role={auth_ctx['user']['role_name']}",
            "DENIED",
            auth_ctx["user"]["user_id"],
            auth_ctx["user"]["username"],
            auth_ctx["ip_address"],
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only authorized administrators may modify Zero-Trust policies.",
        )


@router.get("/stats", response_model=ZeroTrustStatsResponse)
def get_stats(auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:view"))):
    return get_zero_trust_stats()


@router.get("/context", response_model=ZeroTrustSessionContextResponse)
def get_context(auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:view"))):
    return get_zero_trust_session_context(auth_ctx)


@router.get("/resources", response_model=List[ZeroTrustResourceOption])
def get_resources(auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:view"))):
    return list_resource_options()


@router.get("/policies", response_model=List[ZeroTrustPolicyOut])
def get_policies(auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:view"))):
    return list_policies()


@router.post("/policies", response_model=ZeroTrustPolicyOut)
def create_policy(
    payload: ZeroTrustPolicyCreate,
    auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:manage_policy")),
):
    _require_admin_policy_actor(auth_ctx)
    existing = db.fetch_one("SELECT policy_id FROM zero_trust_policies WHERE policy_name = %s", (payload.policy_name,))
    if existing:
        raise HTTPException(status_code=409, detail="Policy name already exists.")
    pid = db.execute(
        """
        INSERT INTO zero_trust_policies
            (policy_name, resource_name, action_name, required_permission, min_trust_score, allowed_zones, require_mfa, is_enabled, description)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            payload.policy_name,
            payload.resource_name,
            payload.action_name,
            payload.required_permission,
            payload.min_trust_score,
            payload.allowed_zones,
            payload.require_mfa,
            payload.is_enabled,
            payload.description,
        ),
    )
    log_audit_event(
        "ZERO_TRUST_POLICY",
        f"Created policy '{payload.policy_name}'",
        f"min_trust={payload.min_trust_score}, zones={payload.allowed_zones}",
        "SUCCESS",
        auth_ctx["user"]["user_id"],
        auth_ctx["user"]["username"],
        auth_ctx["ip_address"],
    )
    return db.fetch_one("SELECT * FROM zero_trust_policies WHERE policy_id = %s", (pid,))


@router.patch("/policies/{policy_id}", response_model=ZeroTrustPolicyOut)
def update_policy(
    policy_id: int,
    payload: ZeroTrustPolicyUpdate,
    auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:manage_policy")),
):
    _require_admin_policy_actor(auth_ctx)
    pol = db.fetch_one("SELECT * FROM zero_trust_policies WHERE policy_id = %s", (policy_id,))
    if not pol:
        raise HTTPException(status_code=404, detail="Policy not found.")

    min_trust = payload.min_trust_score if payload.min_trust_score is not None else pol["min_trust_score"]
    zones = payload.allowed_zones if payload.allowed_zones is not None else pol["allowed_zones"]
    require_mfa = payload.require_mfa if payload.require_mfa is not None else pol["require_mfa"]
    is_enabled = payload.is_enabled if payload.is_enabled is not None else pol["is_enabled"]
    desc = payload.description if payload.description is not None else pol["description"]

    db.execute(
        """
        UPDATE zero_trust_policies
        SET min_trust_score = %s, allowed_zones = %s, require_mfa = %s, is_enabled = %s, description = %s
        WHERE policy_id = %s
        """,
        (min_trust, zones, require_mfa, is_enabled, desc, policy_id),
    )
    log_audit_event(
        "ZERO_TRUST_POLICY",
        f"Updated policy '{pol['policy_name']}'",
        f"enabled={bool(is_enabled)}, min_trust={min_trust}, mfa={bool(require_mfa)}, zones={zones}",
        "SUCCESS",
        auth_ctx["user"]["user_id"],
        auth_ctx["user"]["username"],
        auth_ctx["ip_address"],
    )
    return db.fetch_one("SELECT * FROM zero_trust_policies WHERE policy_id = %s", (policy_id,))


@router.post("/evaluate", response_model=AccessEvaluationResponse)
def evaluate_request(
    payload: AccessEvaluationRequest,
    auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:evaluate")),
):
    return evaluate_access_request(
        auth_ctx=auth_ctx,
        resource_name=payload.resource_name,
        action_name=payload.action_name,
        network_zone=payload.network_zone,
        device_posture_score=payload.device_posture_score,
        mfa_verified=payload.mfa_verified,
        recent_anomalies_count=payload.recent_anomalies_count,
        device_trust_status=payload.device_trust_status,
        access_purpose=payload.access_purpose,
        claimed_username=payload.claimed_username,
    )


@router.get("/decisions", response_model=List[AccessDecisionRecord])
def get_decisions(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    decision_filter: str = Query(default="ALL"),
    high_risk_only: bool = Query(default=False),
    search: Optional[str] = Query(default=None, max_length=100),
    auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:view")),
):
    return list_decisions(
        limit=limit,
        offset=offset,
        decision_filter=decision_filter,
        high_risk_only=high_risk_only,
        search=search,
    )
