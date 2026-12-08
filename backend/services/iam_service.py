"""
RESINET-IDAM: Identity & Access Management (IAM) Service
Handles authentication, bcrypt password hashing, session lifecycle, RBAC, and audit trails.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
import uuid

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt

from backend.core.config import settings
from backend.core.security import create_access_token, decode_access_token, hash_password, verify_password
from backend.db.connection import db

bearer_scheme = HTTPBearer(auto_error=False)


def log_audit_event(
    event_type: str,
    user_action: str,
    details: str = "",
    status_val: str = "SUCCESS",
    user_id: Optional[int] = None,
    username: str = "system",
    ip_source: str = "127.0.0.1",
) -> None:
    try:
        db.execute(
            """
            INSERT INTO resinet_audit_logs (user_id, username, event_type, user_action, details, status, ip_source)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (user_id, username, event_type, user_action, details, status_val, ip_source),
        )
    except Exception:
        pass


def get_user_permissions(role_id: int) -> List[str]:
    rows = db.fetch_all(
        """
        SELECT p.permission_code
        FROM permissions p
        INNER JOIN role_permissions rp ON p.permission_id = rp.permission_id
        WHERE rp.role_id = %s
        ORDER BY p.permission_code
        """,
        (role_id,),
    )
    return [r["permission_code"] for r in rows]


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    return db.fetch_one(
        """
        SELECT u.*, r.role_name, r.privilege_tier
        FROM users u
        INNER JOIN roles r ON u.role_id = r.role_id
        WHERE u.username = %s
        """,
        (username,),
    )


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    return db.fetch_one(
        """
        SELECT u.*, r.role_name, r.privilege_tier
        FROM users u
        INNER JOIN roles r ON u.role_id = r.role_id
        WHERE u.user_id = %s
        """,
        (user_id,),
    )


def sanitize_user_profile(user_row: Dict[str, Any]) -> Dict[str, Any]:
    """Never expose password_hash or internal lockout fields unless appropriate."""
    perms = get_user_permissions(user_row["role_id"])
    return {
        "user_id": user_row["user_id"],
        "username": user_row["username"],
        "email": user_row["email"],
        "full_name": user_row["full_name"],
        "role_name": user_row["role_name"],
        "department": user_row["department"],
        "clearance_level": user_row["clearance_level"],
        "trust_baseline": float(user_row["trust_baseline"]),
        "is_active": bool(user_row["is_active"]),
        "permissions": perms,
        "last_login_at": user_row["last_login_at"],
    }


def authenticate_user(
    username: str,
    password: str,
    ip_address: str,
    user_agent: str,
    network_zone: str,
    device_posture_score: float,
    mfa_verified: bool,
) -> Dict[str, Any]:
    user = get_user_by_username(username)
    if not user:
        log_audit_event(
            "AUTH_LOGIN",
            f"Failed login attempt for unknown username '{username}'",
            "User account does not exist",
            "DENIED",
            username=username,
            ip_source=ip_address,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    if not user["is_active"]:
        log_audit_event(
            "AUTH_LOGIN",
            f"Blocked login for deactivated user '{username}'",
            "Account is deactivated",
            "DENIED",
            user_id=user["user_id"],
            username=username,
            ip_source=ip_address,
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is deactivated.")

    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    if user["locked_until"] and user["locked_until"] > now_utc:
        log_audit_event(
            "AUTH_LOCKOUT",
            f"Login attempted while locked out for '{username}'",
            f"Locked until {user['locked_until']}",
            "DENIED",
            user_id=user["user_id"],
            username=username,
            ip_source=ip_address,
        )
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Account temporarily locked due to failed attempts.")

    if not verify_password(password, user["password_hash"]):
        attempts = int(user["failed_login_attempts"]) + 1
        lock_until = now_utc + timedelta(minutes=15) if attempts >= 5 else None
        db.execute(
            "UPDATE users SET failed_login_attempts = %s, locked_until = %s WHERE user_id = %s",
            (attempts, lock_until, user["user_id"]),
        )
        log_audit_event(
            "AUTH_LOGIN",
            f"Invalid password for '{username}' (attempt {attempts}/5)",
            "Password hash verification failed",
            "DENIED",
            user_id=user["user_id"],
            username=username,
            ip_source=ip_address,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    # Successful authentication -> reset failed attempts & create bound session
    session_id = str(uuid.uuid4())
    token_bundle = create_access_token(
        subject=user["username"],
        user_id=user["user_id"],
        role=user["role_name"],
        session_id=session_id,
    )
    expires_naive = token_bundle["expires_at"].astimezone(timezone.utc).replace(tzinfo=None)

    db.execute(
        "UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = %s WHERE user_id = %s",
        (now_utc, user["user_id"]),
    )
    db.execute(
        """
        INSERT INTO user_sessions
            (session_id, user_id, token_jti, ip_address, user_agent, network_zone, device_posture_score, mfa_verified, is_active, expires_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s)
        """,
        (
            session_id,
            user["user_id"],
            token_bundle["jti"],
            ip_address[:64],
            (user_agent or "unknown")[:255],
            network_zone,
            device_posture_score,
            mfa_verified,
            expires_naive,
        ),
    )

    log_audit_event(
        "AUTH_LOGIN",
        f"Authenticated user '{username}' ({user['role_name']})",
        f"Session {session_id} issued from zone={network_zone}, posture={device_posture_score}",
        "SUCCESS",
        user_id=user["user_id"],
        username=username,
        ip_source=ip_address,
    )

    refreshed_user = get_user_by_id(user["user_id"])
    return {
        "access_token": token_bundle["access_token"],
        "token_type": "bearer",
        "expires_at": token_bundle["expires_at"],
        "session_id": session_id,
        "user": sanitize_user_profile(refreshed_user),
    }


def get_current_auth_context(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Dict[str, Any]:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication token required.")

    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session token has expired.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token.")

    jti = payload.get("jti")
    user_id = payload.get("uid")
    session_id = payload.get("sid")
    if not jti or not user_id or not session_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed token claims.")

    session = db.fetch_one(
        "SELECT * FROM user_sessions WHERE session_id = %s AND token_jti = %s",
        (session_id, jti),
    )
    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    if not session or not session["is_active"] or session["revoked_at"] is not None or session["expires_at"] <= now_utc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session is inactive or revoked.")

    user = get_user_by_id(int(user_id))
    if not user or not user["is_active"]:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account inactive.")

    db.execute("UPDATE user_sessions SET last_verified_at = %s WHERE session_id = %s", (now_utc, session_id))
    perms = get_user_permissions(user["role_id"])

    return {
        "user": user,
        "permissions": perms,
        "session": session,
        "ip_address": request.client.host if request.client else "127.0.0.1",
    }


def require_permission(permission_code: str):
    def _checker(ctx: Dict[str, Any] = Depends(get_current_auth_context)) -> Dict[str, Any]:
        if permission_code not in ctx["permissions"]:
            log_audit_event(
                "RBAC_DENIED",
                f"Permission '{permission_code}' denied for '{ctx['user']['username']}'",
                f"Role={ctx['user']['role_name']}",
                "DENIED",
                user_id=ctx["user"]["user_id"],
                username=ctx["user"]["username"],
                ip_source=ctx["ip_address"],
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {permission_code}",
            )
        return ctx

    return _checker


def revoke_session(session_id: str, actor_user: Dict[str, Any], ip_address: str) -> None:
    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    db.execute(
        "UPDATE user_sessions SET is_active = FALSE, revoked_at = %s WHERE session_id = %s",
        (now_utc, session_id),
    )
    log_audit_event(
        "AUTH_LOGOUT",
        f"Revoked session {session_id}",
        f"Initiated by {actor_user['username']}",
        "SUCCESS",
        user_id=actor_user["user_id"],
        username=actor_user["username"],
        ip_source=ip_address,
    )


def create_user_account(data: Dict[str, Any], actor_user: Optional[Dict[str, Any]], ip_address: str) -> Dict[str, Any]:
    role = db.fetch_one("SELECT role_id, role_name FROM roles WHERE role_name = %s", (data["role_name"],))
    if not role:
        raise HTTPException(status_code=400, detail=f"Unknown role '{data['role_name']}'.")
    existing = db.fetch_one(
        "SELECT user_id FROM users WHERE username = %s OR email = %s",
        (data["username"], data["email"]),
    )
    if existing:
        raise HTTPException(status_code=409, detail="Username or email already exists.")

    pwd_hash = hash_password(data["password"])
    uid = db.execute(
        """
        INSERT INTO users (username, email, password_hash, full_name, role_id, department, clearance_level, trust_baseline)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            data["username"],
            data["email"],
            pwd_hash,
            data["full_name"],
            role["role_id"],
            data.get("department", "SOC"),
            data.get("clearance_level", "L1_STANDARD"),
            float(data.get("trust_baseline", 80.0)),
        ),
    )
    actor_name = actor_user["username"] if actor_user else "bootstrap"
    actor_id = actor_user["user_id"] if actor_user else None
    log_audit_event(
        "IAM_USER_CREATE",
        f"Created user '{data['username']}' with role '{role['role_name']}'",
        f"Clearance={data.get('clearance_level', 'L1_STANDARD')}",
        "SUCCESS",
        user_id=actor_id,
        username=actor_name,
        ip_source=ip_address,
    )
    return get_user_by_id(uid)
