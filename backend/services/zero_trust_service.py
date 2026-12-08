"""
RESINET-IDAM: Zero-Trust Policy Decision Point (PDP) & Continuous Trust Engine
Implements NEVER TRUST, ALWAYS VERIFY across Identity, RBAC, Network Zone,
Device Posture, MFA state, and Behavioral Anomaly Risk.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import HTTPException

from backend.db.connection import db
from backend.services.iam_service import log_audit_event


ZONE_TRUST_WEIGHTS = {
    "CORPORATE_IT": 25.0,
    "OT_CONTROL_NET": 25.0,
    "VPN_REMOTE": 16.0,
    "UNTRUSTED_EXTERNAL": 0.0,
}


def evaluate_access_request(
    auth_ctx: Dict[str, Any],
    resource_name: str,
    action_name: str,
    network_zone: str,
    device_posture_score: float,
    mfa_verified: bool,
    recent_anomalies_count: int,
) -> Dict[str, Any]:
    user = auth_ctx["user"]
    perms = auth_ctx["permissions"]
    session = auth_ctx["session"]
    ip_source = auth_ctx["ip_address"]

    policy = db.fetch_one(
        """
        SELECT * FROM zero_trust_policies
        WHERE resource_name = %s AND action_name = %s AND is_enabled = TRUE
        LIMIT 1
        """,
        (resource_name, action_name),
    )

    if not policy:
        # Default-deny when no explicit enabled policy exists (Zero-Trust Deny-by-Default)
        decision = "DENY"
        reason = f"Default-Deny: No active Zero-Trust policy authorizes ({resource_name}, {action_name})."
        dec_id = db.execute(
            """
            INSERT INTO access_decisions
                (user_id, session_id, policy_id, resource_name, action_name, network_zone,
                 device_posture_score, behavior_risk_penalty, computed_trust_score, decision, reason, ip_source)
            VALUES (%s, %s, NULL, %s, %s, %s, %s, 0.0, 0.0, %s, %s, %s)
            """,
            (user["user_id"], session["session_id"], resource_name, action_name, network_zone, device_posture_score, decision, reason, ip_source),
        )
        log_audit_event("ZERO_TRUST_DECISION", reason, f"resource={resource_name}", "DENIED", user["user_id"], user["username"], ip_source)
        return {
            "decision_id": dec_id,
            "decision": decision,
            "computed_trust_score": 0.0,
            "required_trust_score": 100.0,
            "behavior_risk_penalty": 0.0,
            "policy_name": "DEFAULT_DENY",
            "reason": reason,
            "checks": [{"check": "Policy Lookup", "passed": False, "detail": "No matching enabled policy"}],
            "evaluated_at": datetime.now(timezone.utc),
        }

    # Compute continuous trust score
    user_component = float(user["trust_baseline"]) * 0.40
    device_component = float(device_posture_score) * 0.35
    zone_component = ZONE_TRUST_WEIGHTS.get(network_zone, 0.0)
    risk_penalty = min(45.0, float(recent_anomalies_count) * 4.5 + float(user["failed_login_attempts"]) * 5.0)
    computed_trust = round(max(0.0, min(100.0, user_component + device_component + zone_component - risk_penalty)), 2)

    allowed_zones = [z.strip() for z in policy["allowed_zones"].split(",") if z.strip()]
    has_permission = policy["required_permission"] in perms
    zone_allowed = network_zone in allowed_zones
    mfa_ok = (not policy["require_mfa"]) or bool(mfa_verified)
    trust_ok = computed_trust >= float(policy["min_trust_score"])

    checks: List[Dict[str, Any]] = [
        {
            "check": "Active Session & Identity",
            "passed": True,
            "detail": f"User '{user['username']}' ({user['role_name']}), session verified",
        },
        {
            "check": "RBAC Permission",
            "passed": has_permission,
            "detail": f"Required '{policy['required_permission']}'",
        },
        {
            "check": "Network Micro-Segmentation Zone",
            "passed": zone_allowed,
            "detail": f"Zone '{network_zone}' vs allowed [{policy['allowed_zones']}]",
        },
        {
            "check": "MFA Verification",
            "passed": mfa_ok,
            "detail": "MFA verified" if mfa_ok else "Policy requires MFA verification",
        },
        {
            "check": "Continuous Trust Threshold",
            "passed": trust_ok,
            "detail": f"Score {computed_trust:.1f} vs required {float(policy['min_trust_score']):.1f} (risk penalty -{risk_penalty:.1f})",
        },
    ]

    if not has_permission:
        decision = "DENY"
        reason = f"Denied: Role '{user['role_name']}' lacks required permission '{policy['required_permission']}'."
    elif not zone_allowed:
        decision = "DENY"
        reason = f"Denied: Network zone '{network_zone}' violates micro-segmentation policy '{policy['policy_name']}'."
    elif not mfa_ok:
        decision = "STEP_UP_REQUIRED"
        reason = f"Step-up MFA required by policy '{policy['policy_name']}'."
    elif not trust_ok:
        gap = float(policy["min_trust_score"]) - computed_trust
        if gap <= 12.0:
            decision = "STEP_UP_REQUIRED"
            reason = f"Step-up verification required: Trust {computed_trust:.1f} below policy threshold {float(policy['min_trust_score']):.1f}."
        else:
            decision = "DENY"
            reason = f"Denied: Continuous trust score {computed_trust:.1f} critically below threshold {float(policy['min_trust_score']):.1f}."
    else:
        decision = "ALLOW"
        reason = f"Authorized by policy '{policy['policy_name']}' (Trust {computed_trust:.1f}/100)."

    dec_id = db.execute(
        """
        INSERT INTO access_decisions
            (user_id, session_id, policy_id, resource_name, action_name, network_zone,
             device_posture_score, behavior_risk_penalty, computed_trust_score, decision, reason, ip_source)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            user["user_id"],
            session["session_id"],
            policy["policy_id"],
            resource_name,
            action_name,
            network_zone,
            device_posture_score,
            risk_penalty,
            computed_trust,
            decision,
            reason,
            ip_source,
        ),
    )

    audit_status = "SUCCESS" if decision == "ALLOW" else ("WARNING" if decision == "STEP_UP_REQUIRED" else "DENIED")
    log_audit_event(
        "ZERO_TRUST_DECISION",
        f"[{decision}] {policy['policy_name']} for '{user['username']}'",
        reason,
        audit_status,
        user_id=user["user_id"],
        username=user["username"],
        ip_source=ip_source,
    )

    return {
        "decision_id": dec_id,
        "decision": decision,
        "computed_trust_score": computed_trust,
        "required_trust_score": float(policy["min_trust_score"]),
        "behavior_risk_penalty": risk_penalty,
        "policy_name": policy["policy_name"],
        "reason": reason,
        "checks": checks,
        "evaluated_at": datetime.now(timezone.utc),
    }


def list_policies() -> List[Dict[str, Any]]:
    return db.fetch_all("SELECT * FROM zero_trust_policies ORDER BY policy_id ASC")


def list_decisions(limit: int = 50) -> List[Dict[str, Any]]:
    return db.fetch_all(
        """
        SELECT ad.*, u.username
        FROM access_decisions ad
        LEFT JOIN users u ON ad.user_id = u.user_id
        ORDER BY ad.decision_id DESC
        LIMIT %s
        """,
        (limit,),
    )
