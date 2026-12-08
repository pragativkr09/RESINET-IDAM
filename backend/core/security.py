"""
RESINET-IDAM: Cryptographic Security & Authentication Helpers
Uses bcrypt for password hashing and HS256 JWT tokens with JTI session binding.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
import uuid

import bcrypt
import jwt

from backend.core.config import settings


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt with per-password random salt."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except Exception:
        return False


def create_access_token(
    subject: str,
    user_id: int,
    role: str,
    session_id: str,
    jti: Optional[str] = None,
    expires_minutes: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a signed JWT bound to a MySQL user_sessions record."""
    now = datetime.now(timezone.utc)
    expire_delta = timedelta(minutes=expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    exp = now + expire_delta
    token_jti = jti or str(uuid.uuid4())

    payload = {
        "sub": subject,
        "uid": user_id,
        "role": role,
        "sid": session_id,
        "jti": token_jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.get_jwt_secret(), algorithm=settings.JWT_ALGORITHM)
    return {
        "access_token": encoded,
        "token_type": "bearer",
        "jti": token_jti,
        "expires_at": exp,
    }


def decode_access_token(token: str) -> Dict[str, Any]:
    """Decode and validate JWT signature and expiration."""
    return jwt.decode(
        token,
        settings.get_jwt_secret(),
        algorithms=[settings.JWT_ALGORITHM],
    )
