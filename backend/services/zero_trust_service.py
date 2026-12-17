"""
RESINET-IDAM: Zero-Trust Policy Decision Point (PDP) & Continuous Trust Engine
Implements NEVER TRUST, ALWAYS VERIFY across Identity, RBAC, Department Isolation,
Network Zone, Device Posture, MFA state, Resource Sensitivity, and Behavioral Risk.
"""

from datetime import datetime, timezone
import logging
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status

from backend.db.connection import db
from backend.services.iam_service import log_audit_event

logger = logging.getLogger(__name__)

OT_DEPARTMENTS = {"OT", "OPERATIONAL TECHNOLOGY", "OT_SUB_CONTROL", "ICS", "SCADA"}

ZONE_TRUST_WEIGHTS = {
    "CORPORATE_IT": 25.0,
    "OT_CONTROL_NET": 25.0,
    "VPN_REMOTE": 16.0,
    "UNTRUSTED_EXTERNAL": 0.0,
}

DEVICE_TRUST_MAP = {
    "TRUSTED": 92.0,
    "DEGRADED": 58.0,
    "UNTRUSTED": 25.0,
}

RESOURCE_CATALOG: List[Dict[str, str]] = [
    {
        "resource_name": "it_ot_ids_engine",
        "action_name": "analyze_traffic",
        "label": "IT-OT Hybrid IDS Engine",
        "domain": "IT_OT",
        "sensitivity": "ELEVATED",
        "description": "Traffic classification and zero-day anomaly scanning across authorized domains.",
    },
    {
        "resource_name": "security_audit_log",
        "action_name": "read_audit",
        "label": "IT Security Audit & Compliance Log",
        "domain": "IT",
        "sensitivity": "ELEVATED",
        "description": "Immutable IT/SOC identity and security audit log inspection.",
    },
    {
        "resource_name": "ot_telemetry_stream",
        "action_name": "run_monitoring",
        "label": "Restricted OT SCADA Telemetry Stream",
        "domain": "OT",
        "sensitivity": "CRITICAL",
        "description": "Industrial OT/SCADA telemetry monitoring restricted to OT operators and admins.",
    },
    {
        "resource_name": "adaptive_monitoring_engine",
        "action_name": "apply_model_update",
        "label": "Adaptive Model Governance Engine",
        "domain": "IT_OT",
        "sensitivity": "HIGH",
        "description": "Safeguarded adaptive threshold recalibration and model rollback controls.",
    },
    {
        "resource_name": "iam_directory",
        "action_name": "manage_users",
        "label": "IAM Identity Directory",
        "domain": "ADMIN",
        "sensitivity": "CRITICAL",
        "description": "User account provisioning, clearance assignment, and session revocation.",
    },
    {
        "resource_name": "zero_trust_pdp",
        "action_name": "modify_policy",
        "label": "Zero-Trust Policy Engine",
        "domain": "ADMIN",
        "sensitivity": "CRITICAL",
        "description": "Governance control over Zero-Trust policies and trust thresholds.",
    },
    {
        "resource_name": "ot_scada_control",
        "action_name": "execute_command",
        "label": "Restricted OT Actuator Control",
        "domain": "OT",
        "sensitivity": "CRITICAL",
        "description": "Direct industrial actuator control protected by default-deny enforcement.",
    },
]

_RESOURCE_INDEX = {(r["resource_name"], r["action_name"]): r for r in RESOURCE_CATALOG}


def _resolve_user_domain(user: Dict[str, Any]) -> str:
    role_name = str(user.get("role_name") or "").strip().lower()
    dept = str(user.get("department") or "").strip().upper()
    if role_name == "admin":
        return "ADMIN"
    if role_name == "ot_operator" or dept in OT_DEPARTMENTS:
        return "OT"
    return "IT"


def _resolve_resource_meta(resource_name: str, action_name: str) -> Dict[str, str]:
    exact = _RESOURCE_INDEX.get((resource_name, action_name))
    if exact:
        return exact
    lower_res = resource_name.lower()
    if lower_res.startswith("ot_"):
        return {
            "resource_name": resource_name,
            "action_name": action_name,
            "label": resource_name,
            "domain": "OT",
            "sensitivity": "CRITICAL",
            "description": "OT infrastructure resource",
        }
    if lower_res.startswith(("iam_", "zero_trust_")):
        return {
            "resource_name": resource_name,
            "action_name": action_name,
            "label": resource_name,
            "domain": "ADMIN",
            "sensitivity": "CRITICAL",
            "description": "Administrative control plane resource",
        }
    if lower_res.startswith(("it_", "security_")):
        return {
            "resource_name": resource_name,
            "action_name": action_name,
            "label": resource_name,
            "domain": "IT",
            "sensitivity": "HIGH",
            "description": "IT infrastructure resource",
        }
    return {
        "resource_name": resource_name,
        "action_name": action_name,
        "label": resource_name,
        "domain": "IT_OT",
        "sensitivity": "HIGH",
        "description": "Protected platform resource",
    }


def _is_domain_compatible(user_domain: str, resource_domain: str) -> bool:
    if user_domain == "ADMIN":
        return True
    if resource_domain == "IT_OT":
        return user_domain in {"IT", "OT"}
    return user_domain == resource_domain


def _derive_effective_zone(session_zone: str, requested_zone: str) -> str:
    if session_zone == "UNTRUSTED_EXTERNAL":
        return "UNTRUSTED_EXTERNAL"
    if session_zone == "VPN_REMOTE" and requested_zone in {"CORPORATE_IT", "OT_CONTROL_NET"}:
        return "VPN_REMOTE"
    return requested_zone or session_zone


def _risk_level_from_score(risk_score: float) -> str:
    if risk_score >= 75.0:
        return "CRITICAL"
    if risk_score >= 50.0:
        return "HIGH"
    if risk_score >= 25.0:
        return "MODERATE"
    return "LOW"


def _display_decision(decision: str) -> str:
    if decision == "STEP_UP_REQUIRED":
        return "STEP-UP REQUIRED"
    return decision


def get_zero_trust_session_context(auth_ctx: Dict[str, Any]) -> Dict[str, Any]:
    user = auth_ctx["user"]
    session = auth_ctx["session"]
    return {
        "user_id": int(user["user_id"]),
        "username": str(user["username"]),
        "full_name": str(user["full_name"]),
        "role_name": str(user["role_name"]),
        "department": str(user["department"]),
        "user_domain": _resolve_user_domain(user),
        "clearance_level": str(user["clearance_level"]),
        "trust_baseline": float(user["trust_baseline"]),
        "failed_login_attempts": int(user["failed_login_attempts"]),
        "session_id": str(session["session_id"]),
        "session_zone": str(session.get("network_zone") or "CORPORATE_IT"),
        "device_posture_score": round(float(session.get("device_posture_score") or 0.0), 2),
        "mfa_verified": bool(session.get("mfa_verified")),
        "device_verification_source": "Backend session posture (no live MDM/EDR agent integrated)",
        "mfa_verification_source": "Backend session flag (no external TOTP/WebAuthn provider integrated)",
    }


def evaluate_access_request(
    auth_ctx: Dict[str, Any],
    resource_name: str,
    action_name: str,
    network_zone: str,
    device_posture_score: Optional[float] = None,
    mfa_verified: Optional[bool] = None,
    recent_anomalies_count: int = 0,
    device_trust_status: Optional[str] = None,
    access_purpose: Optional[str] = None,
    claimed_username: Optional[str] = None,
) -> Dict[str, Any]:
    user = auth_ctx["user"]
    perms = auth_ctx["permissions"]
    session = auth_ctx["session"]
    ip_source = auth_ctx["ip_address"]

    if claimed_username and claimed_username.strip().lower() != str(user["username"]).lower():
        reason = (
            f"Denied: Identity impersonation blocked for authenticated user '{user['username']}' "
            f"(attempted '{claimed_username.strip()}')."
        )
        log_audit_event(
            "ZERO_TRUST_SECURITY_VIOLATION",
            reason,
            f"resource={resource_name}, action={action_name}",
            "DENIED",
            user["user_id"],
            user["username"],
            ip_source,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Identity impersonation prohibited: requests are bound to the authenticated session user.",
        )

    try:
        user_domain = _resolve_user_domain(user)
        res_meta = _resolve_resource_meta(resource_name, action_name)
        resource_domain = res_meta["domain"]
        resource_sensitivity = res_meta["sensitivity"]

        # Authoritative server-side context clamping (prevent privilege/trust spoofing)
        session_zone = str(session.get("network_zone") or "CORPORATE_IT")
        effective_zone = _derive_effective_zone(session_zone, network_zone)

        session_posture = float(session.get("device_posture_score") or 0.0)
        if device_trust_status and device_trust_status in DEVICE_TRUST_MAP:
            requested_posture = DEVICE_TRUST_MAP[device_trust_status]
            effective_posture = round(min(session_posture, requested_posture), 2)
        elif device_posture_score is not None:
            requested_posture = float(device_posture_score)
            effective_posture = round(min(session_posture, requested_posture), 2)
        else:
            requested_posture = session_posture
            effective_posture = round(session_posture, 2)

        session_mfa = bool(session.get("mfa_verified"))
        effective_mfa = session_mfa if mfa_verified is None else (session_mfa and bool(mfa_verified))
        clean_purpose = access_purpose.strip() if access_purpose and access_purpose.strip() else None

        policy = db.fetch_one(
            """
            SELECT * FROM zero_trust_policies
            WHERE resource_name = %s AND action_name = %s AND is_enabled = TRUE
            LIMIT 1
            """,
            (resource_name, action_name),
        )

        if not policy:
            reason = f"Default-Deny: No active Zero-Trust policy authorizes ({resource_name}, {action_name})."
            if clean_purpose:
                reason = f"{reason} Purpose: {clean_purpose[:60]}"[:255]
            risk_factors = [
                {
                    "factor": "Identity Verification",
                    "status": "PASS",
                    "impact": "Baseline Verified",
                    "detail": f"Authenticated user '{user['username']}' ({user['role_name']}, {user['department']}).",
                },
                {
                    "factor": "Role & Permission Validation",
                    "status": "FAIL",
                    "impact": "Default-Deny Triggered",
                    "detail": f"No active Zero-Trust policy authorizes ({resource_name}, {action_name}).",
                },
                {
                    "factor": "Department Compatibility",
                    "status": "PASS" if _is_domain_compatible(user_domain, resource_domain) else "FAIL",
                    "impact": "Domain Check",
                    "detail": f"User domain '{user_domain}' vs resource domain '{resource_domain}'.",
                },
                {
                    "factor": "Device Trust",
                    "status": "PASS" if effective_posture >= 60.0 else "FAIL",
                    "impact": f"Posture {effective_posture:.1f}/100",
                    "detail": f"Session posture {session_posture:.1f} vs requested {requested_posture:.1f}.",
                },
                {
                    "factor": "Network Trust",
                    "status": "FAIL" if effective_zone == "UNTRUSTED_EXTERNAL" else "INFO",
                    "impact": effective_zone,
                    "detail": f"Effective zone '{effective_zone}' (session origin '{session_zone}').",
                },
                {
                    "factor": "Resource Sensitivity",
                    "status": "FAIL",
                    "impact": resource_sensitivity,
                    "detail": f"Protected {resource_sensitivity.lower()} resource requires explicit enabled policy.",
                },
            ]
            dec_id = db.execute(
                """
                INSERT INTO access_decisions
                    (user_id, session_id, policy_id, resource_name, action_name, network_zone,
                     device_posture_score, behavior_risk_penalty, computed_trust_score, decision, reason, ip_source)
                VALUES (%s, %s, NULL, %s, %s, %s, %s, 0.0, 0.0, %s, %s, %s)
                """,
                (
                    user["user_id"],
                    session["session_id"],
                    resource_name,
                    action_name,
                    effective_zone,
                    effective_posture,
                    "DENY",
                    reason,
                    ip_source,
                ),
            )
            log_audit_event(
                "ZERO_TRUST_DECISION",
                reason,
                f"resource={resource_name}, action={action_name}",
                "DENIED",
                user["user_id"],
                user["username"],
                ip_source,
            )
            return {
                "decision_id": dec_id,
                "decision": "DENY",
                "display_decision": "DENY",
                "computed_trust_score": 0.0,
                "required_trust_score": 100.0,
                "risk_score": 100.0,
                "risk_level": "CRITICAL",
                "behavior_risk_penalty": 0.0,
                "policy_name": "DEFAULT_DENY",
                "user_domain": user_domain,
                "resource_domain": resource_domain,
                "resource_sensitivity": resource_sensitivity,
                "effective_zone": effective_zone,
                "effective_posture": effective_posture,
                "effective_mfa": effective_mfa,
                "access_purpose": clean_purpose,
                "reason": reason,
                "checks": [
                    {"check": "Policy Lookup", "passed": False, "detail": "No matching enabled policy (fail-closed)"}
                ],
                "risk_factors": risk_factors,
                "evaluated_at": datetime.now(timezone.utc),
            }

        # Deterministic continuous trust calculation
        user_component = float(user["trust_baseline"]) * 0.40
        device_component = effective_posture * 0.35
        zone_component = ZONE_TRUST_WEIGHTS.get(effective_zone, 0.0)
        risk_penalty = round(
            min(45.0, float(recent_anomalies_count) * 4.5 + float(user["failed_login_attempts"]) * 5.0),
            2,
        )
        computed_trust = round(
            max(0.0, min(100.0, user_component + device_component + zone_component - risk_penalty)),
            2,
        )

        allowed_zones = [z.strip() for z in policy["allowed_zones"].split(",") if z.strip()]
        has_permission = policy["required_permission"] in perms
        domain_compatible = _is_domain_compatible(user_domain, resource_domain)
        zone_allowed = effective_zone in allowed_zones
        device_ok = effective_posture >= 50.0
        mfa_ok = (not policy["require_mfa"]) or effective_mfa

        # Hard security boundary violations force elevated risk score (>= 65.0)
        if not has_permission or not domain_compatible or not zone_allowed or not device_ok:
            computed_trust = round(min(computed_trust, 35.0), 2)

        trust_ok = computed_trust >= float(policy["min_trust_score"])
        risk_score = round(max(0.0, min(100.0, 100.0 - computed_trust)), 2)
        risk_level = _risk_level_from_score(risk_score)

        checks: List[Dict[str, Any]] = [
            {
                "check": "Active Session & Identity",
                "passed": True,
                "detail": f"User '{user['username']}' ({user['role_name']}, {user['department']}), session verified",
            },
            {
                "check": "RBAC Permission",
                "passed": has_permission,
                "detail": f"Required '{policy['required_permission']}'",
            },
            {
                "check": "IT/OT Department Compatibility",
                "passed": domain_compatible,
                "detail": f"User domain '{user_domain}' vs resource domain '{resource_domain}'",
            },
            {
                "check": "Device Posture Compliance",
                "passed": device_ok,
                "detail": f"Effective posture {effective_posture:.1f}/100 (min compliant 50.0, session cap {session_posture:.1f})",
            },
            {
                "check": "Network Micro-Segmentation Zone",
                "passed": zone_allowed,
                "detail": f"Effective zone '{effective_zone}' vs allowed [{policy['allowed_zones']}]",
            },
            {
                "check": "MFA Verification",
                "passed": mfa_ok,
                "detail": "MFA verified" if mfa_ok else "Policy requires MFA verification",
            },
            {
                "check": "Continuous Trust Threshold",
                "passed": trust_ok,
                "detail": (
                    f"Trust {computed_trust:.1f}/100 (Risk {risk_score:.1f}) vs required "
                    f"{float(policy['min_trust_score']):.1f} (risk penalty -{risk_penalty:.1f})"
                ),
            },
        ]

        if not has_permission:
            decision = "DENY"
            reason = f"Denied: Role '{user['role_name']}' lacks required permission '{policy['required_permission']}'."
        elif not domain_compatible:
            decision = "DENY"
            reason = (
                f"Denied: {user_domain}-domain user '{user['username']}' is not authorized "
                f"for restricted {resource_domain} resource '{resource_name}'."
            )
        elif not device_ok:
            decision = "DENY"
            reason = (
                f"Denied: Device trust posture {effective_posture:.1f}/100 is below minimum compliant threshold (50.0)."
            )
        elif not zone_allowed:
            decision = "DENY"
            reason = f"Denied: Network zone '{effective_zone}' violates micro-segmentation policy '{policy['policy_name']}'."
        elif not mfa_ok:
            decision = "STEP_UP_REQUIRED"
            reason = f"Additional verification required: MFA needed by policy '{policy['policy_name']}'."
        elif not trust_ok:
            gap = float(policy["min_trust_score"]) - computed_trust
            if gap <= 12.0:
                decision = "STEP_UP_REQUIRED"
                reason = (
                    f"Additional verification required: Trust {computed_trust:.1f} below "
                    f"policy threshold {float(policy['min_trust_score']):.1f}."
                )
            else:
                decision = "DENY"
                reason = (
                    f"Denied: Continuous trust score {computed_trust:.1f} critically below "
                    f"threshold {float(policy['min_trust_score']):.1f}."
                )
        else:
            decision = "ALLOW"
            reason = f"Authorized by policy '{policy['policy_name']}' (Trust {computed_trust:.1f}/100)."

        stored_reason = f"{reason} [Purpose: {clean_purpose[:60]}]"[:255] if clean_purpose else reason[:255]

        risk_factors = [
            {
                "factor": "Identity Verification",
                "status": "PASS" if int(user["failed_login_attempts"]) == 0 else "WARN",
                "impact": f"+{user_component:.1f} trust (40% wt)",
                "detail": (
                    f"User '{user['username']}' baseline {float(user['trust_baseline']):.1f}/100, "
                    f"failed logins: {int(user['failed_login_attempts'])}."
                ),
            },
            {
                "factor": "Role & Permission Validation",
                "status": "PASS" if has_permission else "FAIL",
                "impact": "Authorized" if has_permission else "Hard Deny",
                "detail": (
                    f"Role '{user['role_name']}' holds '{policy['required_permission']}'."
                    if has_permission
                    else f"Role '{user['role_name']}' lacks '{policy['required_permission']}'."
                ),
            },
            {
                "factor": "Department Compatibility",
                "status": "PASS" if domain_compatible else "FAIL",
                "impact": "Domain Isolated" if domain_compatible else "Cross-Domain Blocked",
                "detail": f"Authenticated domain '{user_domain}' requesting '{resource_domain}' resource.",
            },
            {
                "factor": "Device Trust",
                "status": "PASS" if effective_posture >= 70.0 else ("WARN" if effective_posture >= 50.0 else "FAIL"),
                "impact": f"+{device_component:.1f} trust (35% wt)",
                "detail": f"Effective posture {effective_posture:.1f}/100 (session cap {session_posture:.1f}).",
            },
            {
                "factor": "Network Trust",
                "status": "PASS" if zone_allowed else "FAIL",
                "impact": f"+{zone_component:.1f} trust (25 max)",
                "detail": f"Effective zone '{effective_zone}' vs allowed [{policy['allowed_zones']}].",
            },
            {
                "factor": "Resource Sensitivity",
                "status": "PASS" if (mfa_ok and trust_ok) else ("WARN" if mfa_ok else "FAIL"),
                "impact": f"{resource_sensitivity} (min {float(policy['min_trust_score']):.0f})",
                "detail": (
                    f"Requires MFA={bool(policy['require_mfa'])}, risk penalty=-{risk_penalty:.1f}."
                ),
            },
        ]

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
                effective_zone,
                effective_posture,
                risk_penalty,
                computed_trust,
                decision,
                stored_reason,
                ip_source,
            ),
        )

        audit_status = "SUCCESS" if decision == "ALLOW" else ("WARNING" if decision == "STEP_UP_REQUIRED" else "DENIED")
        log_audit_event(
            "ZERO_TRUST_DECISION",
            f"[{decision}] {policy['policy_name']} for '{user['username']}'",
            stored_reason,
            audit_status,
            user_id=user["user_id"],
            username=user["username"],
            ip_source=ip_source,
        )

        return {
            "decision_id": dec_id,
            "decision": decision,
            "display_decision": _display_decision(decision),
            "computed_trust_score": computed_trust,
            "required_trust_score": float(policy["min_trust_score"]),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "behavior_risk_penalty": risk_penalty,
            "policy_name": policy["policy_name"],
            "user_domain": user_domain,
            "resource_domain": resource_domain,
            "resource_sensitivity": resource_sensitivity,
            "effective_zone": effective_zone,
            "effective_posture": effective_posture,
            "effective_mfa": effective_mfa,
            "access_purpose": clean_purpose,
            "reason": stored_reason,
            "checks": checks,
            "risk_factors": risk_factors,
            "evaluated_at": datetime.now(timezone.utc),
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Zero-Trust PDP evaluation failure (fail-closed): %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Zero-Trust policy evaluation unavailable; access denied by fail-secure control.",
        )


def list_policies() -> List[Dict[str, Any]]:
    return db.fetch_all("SELECT * FROM zero_trust_policies ORDER BY policy_id ASC")


def list_resource_options() -> List[Dict[str, Any]]:
    policies = list_policies()
    pol_map = {(p["resource_name"], p["action_name"]): p for p in policies}
    seen = set()
    options: List[Dict[str, Any]] = []

    for item in RESOURCE_CATALOG:
        key = (item["resource_name"], item["action_name"])
        seen.add(key)
        pol = pol_map.get(key)
        options.append(
            {
                "resource_name": item["resource_name"],
                "action_name": item["action_name"],
                "label": item["label"],
                "domain": item["domain"],
                "sensitivity": item["sensitivity"],
                "description": item["description"],
                "policy_configured": pol is not None,
                "policy_enabled": bool(pol["is_enabled"]) if pol else False,
                "required_permission": pol["required_permission"] if pol else None,
                "min_trust_score": float(pol["min_trust_score"]) if pol else None,
            }
        )

    for pol in policies:
        key = (pol["resource_name"], pol["action_name"])
        if key not in seen:
            meta = _resolve_resource_meta(pol["resource_name"], pol["action_name"])
            options.append(
                {
                    "resource_name": pol["resource_name"],
                    "action_name": pol["action_name"],
                    "label": meta["label"],
                    "domain": meta["domain"],
                    "sensitivity": meta["sensitivity"],
                    "description": pol["description"],
                    "policy_configured": True,
                    "policy_enabled": bool(pol["is_enabled"]),
                    "required_permission": pol["required_permission"],
                    "min_trust_score": float(pol["min_trust_score"]),
                }
            )
    return options


def get_zero_trust_stats() -> Dict[str, Any]:
    dec_row = db.fetch_one(
        """
        SELECT
            COUNT(*) AS total_requests,
            COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS access_granted,
            COALESCE(SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END), 0) AS access_denied,
            COALESCE(SUM(CASE WHEN decision = 'STEP_UP_REQUIRED' THEN 1 ELSE 0 END), 0) AS additional_verification_required,
            COALESCE(SUM(CASE WHEN computed_trust_score <= 50.0 OR decision = 'DENY' THEN 1 ELSE 0 END), 0) AS high_risk_requests
        FROM access_decisions
        """
    ) or {}
    pol_row = db.fetch_one(
        """
        SELECT
            COUNT(*) AS total_policies,
            COALESCE(SUM(CASE WHEN is_enabled = TRUE THEN 1 ELSE 0 END), 0) AS active_policies
        FROM zero_trust_policies
        """
    ) or {}
    return {
        "total_requests": int(dec_row.get("total_requests") or 0),
        "access_granted": int(dec_row.get("access_granted") or 0),
        "access_denied": int(dec_row.get("access_denied") or 0),
        "additional_verification_required": int(dec_row.get("additional_verification_required") or 0),
        "high_risk_requests": int(dec_row.get("high_risk_requests") or 0),
        "total_policies": int(pol_row.get("total_policies") or 0),
        "active_policies": int(pol_row.get("active_policies") or 0),
        "high_risk_trust_cutoff": 50.0,
    }


def list_decisions(
    limit: int = 50,
    offset: int = 0,
    decision_filter: str = "ALL",
    high_risk_only: bool = False,
    search: Optional[str] = None,
) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []

    norm_filter = (decision_filter or "ALL").strip().upper()
    if norm_filter in {"ALLOW", "DENY", "STEP_UP_REQUIRED"}:
        clauses.append("ad.decision = %s")
        params.append(norm_filter)

    if high_risk_only:
        clauses.append("(ad.computed_trust_score <= 50.0 OR ad.decision = 'DENY')")

    clean_search = (search or "").strip().lower()
    if clean_search:
        like_term = f"%{clean_search}%"
        clauses.append(
            "("
            "CAST(ad.decision_id AS CHAR) LIKE %s "
            "OR LOWER(COALESCE(u.username, '')) LIKE %s "
            "OR LOWER(COALESCE(u.full_name, '')) LIKE %s "
            "OR LOWER(ad.resource_name) LIKE %s "
            "OR LOWER(ad.action_name) LIKE %s "
            "OR LOWER(ad.network_zone) LIKE %s "
            "OR LOWER(ad.reason) LIKE %s "
            "OR LOWER(COALESCE(p.policy_name, '')) LIKE %s"
            ")"
        )
        params.extend([like_term] * 8)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.extend([limit, offset])

    rows = db.fetch_all(
        f"""
        SELECT ad.*,
               u.username,
               u.full_name AS user_full_name,
               r.role_name AS user_role,
               u.department AS user_department,
               p.policy_name,
               p.required_permission,
               p.min_trust_score AS required_trust_score,
               p.allowed_zones,
               p.require_mfa,
               s.mfa_verified AS session_mfa_verified
        FROM access_decisions ad
        LEFT JOIN users u ON ad.user_id = u.user_id
        LEFT JOIN roles r ON u.role_id = r.role_id
        LEFT JOIN zero_trust_policies p ON ad.policy_id = p.policy_id
        LEFT JOIN user_sessions s ON ad.session_id = s.session_id
        {where_sql}
        ORDER BY ad.decision_id DESC
        LIMIT %s OFFSET %s
        """,
        tuple(params),
    )
    for row in rows:
        trust = float(row.get("computed_trust_score") or 0.0)
        risk = round(max(0.0, min(100.0, 100.0 - trust)), 2)
        row["risk_score"] = risk
        row["risk_level"] = _risk_level_from_score(risk)
        if row.get("require_mfa") is not None:
            row["require_mfa"] = bool(row["require_mfa"])
        if row.get("session_mfa_verified") is not None:
            row["session_mfa_verified"] = bool(row["session_mfa_verified"])
    return rows
