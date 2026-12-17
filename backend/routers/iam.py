from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException

from backend.db.connection import db
from backend.schemas.auth import SessionInfo
from backend.schemas.iam import (
    AuditLogEntry,
    PermissionSummary,
    RolePermissionsUpdateRequest,
    RoleSummary,
    UserCreateRequest,
    UserSummary,
    UserUpdateRequest,
)
from backend.services.iam_service import (
    create_user_account,
    ensure_utc_datetime,
    get_user_by_id,
    get_user_permissions,
    log_audit_event,
    require_permission,
    revoke_session,
)

router = APIRouter(prefix="/api/iam", tags=["Identity & Access Management"])


@router.get("/users", response_model=List[UserSummary])
def list_users(auth_ctx: Dict[str, Any] = Depends(require_permission("iam:view"))):
    rows = db.fetch_all(
        """
        SELECT u.user_id, u.username, u.email, u.full_name, u.role_id, r.role_name,
               u.department, u.clearance_level, u.trust_baseline, u.is_active,
               u.failed_login_attempts,
               u.last_login_at,
               (SELECT MAX(s.issued_at) FROM user_sessions s WHERE s.user_id = u.user_id) AS latest_session_at,
               (
                   SELECT MAX(a.timestamp)
                   FROM resinet_audit_logs a
                   WHERE (a.user_id = u.user_id OR a.username = u.username)
                     AND a.event_type = 'AUTH_LOGIN'
                     AND a.status = 'SUCCESS'
               ) AS latest_audit_login_at,
               TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), NOW()) AS mysql_tz_offset_sec,
               u.created_at
        FROM users u
        INNER JOIN roles r ON u.role_id = r.role_id
        ORDER BY u.user_id ASC
        """
    )
    for row in rows:
        raw_last_login = row.get("last_login_at")
        if raw_last_login is not None:
            row["last_login_at"] = ensure_utc_datetime(raw_last_login)
        else:
            candidates = [
                c
                for c in (row.get("latest_session_at"), row.get("latest_audit_login_at"))
                if c is not None
            ]
            if candidates:
                latest_local = max(candidates)
                if latest_local.tzinfo is None:
                    offset_sec = int(row.get("mysql_tz_offset_sec") or 0)
                    row["last_login_at"] = (latest_local - timedelta(seconds=offset_sec)).replace(
                        tzinfo=timezone.utc
                    )
                else:
                    row["last_login_at"] = latest_local.astimezone(timezone.utc)
            else:
                row["last_login_at"] = None
    return rows


@router.post("/users", response_model=UserSummary)
def create_user(payload: UserCreateRequest, auth_ctx: Dict[str, Any] = Depends(require_permission("iam:manage_users"))):
    user = create_user_account(payload.model_dump(), auth_ctx["user"], auth_ctx["ip_address"])
    return {
        "user_id": user["user_id"],
        "username": user["username"],
        "email": user["email"],
        "full_name": user["full_name"],
        "role_id": user["role_id"],
        "role_name": user["role_name"],
        "department": user["department"],
        "clearance_level": user["clearance_level"],
        "trust_baseline": float(user["trust_baseline"]),
        "is_active": bool(user["is_active"]),
        "failed_login_attempts": int(user["failed_login_attempts"]),
        "last_login_at": ensure_utc_datetime(user["last_login_at"]),
        "created_at": user["created_at"],
    }


@router.patch("/users/{user_id}", response_model=UserSummary)
def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    auth_ctx: Dict[str, Any] = Depends(require_permission("iam:manage_users")),
):
    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")

    actor = auth_ctx["user"]
    actor_role = str(actor.get("role_name") or "").lower()
    if payload.role_name == "admin" and actor_role != "admin":
        raise HTTPException(status_code=403, detail="Only administrators can assign the admin role.")
    if str(target.get("role_name") or "").lower() == "admin" and actor_role != "admin":
        raise HTTPException(status_code=403, detail="Only administrators can modify administrator accounts.")
    if user_id == actor["user_id"] and payload.is_active is False:
        raise HTTPException(status_code=400, detail="You cannot deactivate your own active administrator account.")

    role_id = target["role_id"]
    effective_role = target["role_name"]
    if payload.role_name is not None:
        role = db.fetch_one("SELECT role_id, role_name FROM roles WHERE role_name = %s", (payload.role_name,))
        if not role:
            raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role_name}'.")
        role_id = role["role_id"]
        effective_role = role["role_name"]

    department = payload.department if payload.department is not None else target["department"]
    if payload.department is None and payload.role_name is not None:
        if effective_role == "ot_operator":
            department = "OT"
        elif effective_role == "admin":
            department = "Administration"
        elif effective_role == "soc_analyst":
            department = "IT"

    clearance = payload.clearance_level if payload.clearance_level is not None else target["clearance_level"]
    trust = payload.trust_baseline if payload.trust_baseline is not None else target["trust_baseline"]
    is_active = payload.is_active if payload.is_active is not None else target["is_active"]

    db.execute(
        """
        UPDATE users
        SET role_id = %s, department = %s, clearance_level = %s, trust_baseline = %s, is_active = %s
        WHERE user_id = %s
        """,
        (role_id, department, clearance, trust, is_active, user_id),
    )

    if not is_active:
        now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
        db.execute(
            "UPDATE user_sessions SET is_active = FALSE, revoked_at = %s WHERE user_id = %s AND is_active = TRUE",
            (now_utc, user_id),
        )

    log_audit_event(
        "IAM_USER_UPDATE",
        f"Updated user '{target['username']}' (role={effective_role}, dept={department}, active={is_active})",
        f"active={is_active}, role={effective_role}, department={department}, clearance={clearance}",
        "SUCCESS",
        auth_ctx["user"]["user_id"],
        auth_ctx["user"]["username"],
        auth_ctx["ip_address"],
    )
    updated = get_user_by_id(user_id)
    return {
        "user_id": updated["user_id"],
        "username": updated["username"],
        "email": updated["email"],
        "full_name": updated["full_name"],
        "role_id": updated["role_id"],
        "role_name": updated["role_name"],
        "department": updated["department"],
        "clearance_level": updated["clearance_level"],
        "trust_baseline": float(updated["trust_baseline"]),
        "is_active": bool(updated["is_active"]),
        "failed_login_attempts": int(updated["failed_login_attempts"]),
        "last_login_at": ensure_utc_datetime(updated["last_login_at"]),
        "created_at": updated["created_at"],
    }


@router.get("/roles", response_model=List[RoleSummary])
def list_roles(auth_ctx: Dict[str, Any] = Depends(require_permission("iam:view"))):
    roles = db.fetch_all("SELECT * FROM roles ORDER BY privilege_tier DESC")
    return [
        {
            "role_id": r["role_id"],
            "role_name": r["role_name"],
            "description": r["description"],
            "privilege_tier": r["privilege_tier"],
            "permissions": get_user_permissions(r["role_id"]),
        }
        for r in roles
    ]


@router.get("/permissions", response_model=List[PermissionSummary])
def list_permissions(auth_ctx: Dict[str, Any] = Depends(require_permission("iam:view"))):
    return db.fetch_all("SELECT * FROM permissions ORDER BY permission_code ASC")


@router.put("/roles/{role_id}/permissions", response_model=RoleSummary)
def update_role_permissions(
    role_id: int,
    payload: RolePermissionsUpdateRequest,
    auth_ctx: Dict[str, Any] = Depends(require_permission("iam:manage_roles")),
):
    role = db.fetch_one("SELECT * FROM roles WHERE role_id = %s", (role_id,))
    if not role:
        raise HTTPException(status_code=404, detail="Role not found.")
    perm_rows = db.fetch_all("SELECT permission_id, permission_code FROM permissions")
    perm_map = {p["permission_code"]: p["permission_id"] for p in perm_rows}
    invalid = [c for c in payload.permission_codes if c not in perm_map]
    if invalid:
        raise HTTPException(status_code=400, detail=f"Invalid permission codes: {invalid}")

    db.execute("DELETE FROM role_permissions WHERE role_id = %s", (role_id,))
    for code in payload.permission_codes:
        db.execute("INSERT INTO role_permissions (role_id, permission_id) VALUES (%s, %s)", (role_id, perm_map[code]))

    log_audit_event(
        "IAM_ROLE_UPDATE",
        f"Updated permissions for role '{role['role_name']}'",
        f"Permissions={payload.permission_codes}",
        "SUCCESS",
        auth_ctx["user"]["user_id"],
        auth_ctx["user"]["username"],
        auth_ctx["ip_address"],
    )
    return {
        "role_id": role["role_id"],
        "role_name": role["role_name"],
        "description": role["description"],
        "privilege_tier": role["privilege_tier"],
        "permissions": get_user_permissions(role_id),
    }


@router.get("/sessions", response_model=List[SessionInfo])
def list_sessions(auth_ctx: Dict[str, Any] = Depends(require_permission("iam:view"))):
    rows = db.fetch_all(
        """
        SELECT s.session_id, s.user_id, u.username, r.role_name, s.ip_address,
               s.network_zone, s.device_posture_score, s.mfa_verified, s.is_active,
               s.issued_at, s.expires_at, s.last_verified_at, s.revoked_at
        FROM user_sessions s
        INNER JOIN users u ON s.user_id = u.user_id
        INNER JOIN roles r ON u.role_id = r.role_id
        ORDER BY s.issued_at DESC
        LIMIT 50
        """
    )
    for row in rows:
        for field in ("issued_at", "expires_at", "last_verified_at", "revoked_at"):
            row[field] = ensure_utc_datetime(row.get(field))
    return rows


@router.post("/sessions/{session_id}/revoke")
def revoke_target_session(
    session_id: str,
    auth_ctx: Dict[str, Any] = Depends(require_permission("iam:manage_users")),
):
    sess = db.fetch_one("SELECT session_id FROM user_sessions WHERE session_id = %s", (session_id,))
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")
    revoke_session(session_id, auth_ctx["user"], auth_ctx["ip_address"])
    return {"status": "revoked", "session_id": session_id}


@router.get("/audit-logs", response_model=List[AuditLogEntry])
def list_audit_logs(limit: int = 80, auth_ctx: Dict[str, Any] = Depends(require_permission("iam:view"))):
    safe_limit = max(1, min(200, limit))
    return db.fetch_all(
        "SELECT * FROM resinet_audit_logs ORDER BY log_id DESC LIMIT %s",
        (safe_limit,),
    )
