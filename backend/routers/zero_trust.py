from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException

from backend.db.connection import db
from backend.schemas.zero_trust import (
    AccessDecisionRecord,
    AccessEvaluationRequest,
    AccessEvaluationResponse,
    ZeroTrustPolicyCreate,
    ZeroTrustPolicyOut,
    ZeroTrustPolicyUpdate,
)
from backend.services.iam_service import log_audit_event, require_permission
from backend.services.zero_trust_service import evaluate_access_request, list_decisions, list_policies

router = APIRouter(prefix="/api/zero-trust", tags=["Zero-Trust Security"])


@router.get("/policies", response_model=List[ZeroTrustPolicyOut])
def get_policies(auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:view"))):
    return list_policies()


@router.post("/policies", response_model=ZeroTrustPolicyOut)
def create_policy(
    payload: ZeroTrustPolicyCreate,
    auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:manage_policy")),
):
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
        f"enabled={is_enabled}, min_trust={min_trust}",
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
    )


@router.get("/decisions", response_model=List[AccessDecisionRecord])
def get_decisions(limit: int = 50, auth_ctx: Dict[str, Any] = Depends(require_permission("zero_trust:view"))):
    return list_decisions(max(1, min(200, limit)))
