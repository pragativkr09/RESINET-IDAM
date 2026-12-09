"""
RESINET-IDAM: Backend Configuration Module
Loads environment variables via Pydantic Settings without hardcoded secrets.
"""

import os
from pathlib import Path
from typing import List
import secrets
from urllib.parse import unquote, urlparse
import warnings
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "RESINET-IDAM"
    APP_ENV: str = "development"
    LOG_LEVEL: str = "INFO"
    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    # MySQL configuration (must be provided via .env / environment)
    MYSQL_HOST: str = "127.0.0.1"
    MYSQL_PORT: int = 3306
    MYSQL_DATABASE: str = "resinet_db"
    MYSQL_USER: str = "resinet_app"
    MYSQL_PASSWORD: str = ""
    MYSQL_URL: str = ""
    MYSQL_SSL_REQUIRED: bool = False
    MYSQL_SSL_CA: str = ""

    # JWT Authentication
    JWT_SECRET_KEY: str = Field(default="")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Initial bootstrap admin (used only when users table is empty)
    BOOTSTRAP_ADMIN_USERNAME: str = "admin"
    BOOTSTRAP_ADMIN_EMAIL: str = "admin@resinet.local"
    BOOTSTRAP_ADMIN_PASSWORD: str = ""

    # Paths
    ARTIFACTS_DIR: Path = PROJECT_ROOT / "artifacts"
    MODELS_DIR: Path = PROJECT_ROOT / "artifacts" / "models"
    BENCHMARKS_DIR: Path = PROJECT_ROOT / "artifacts" / "benchmarks"
    RUNTIME_CACHE_DIR: str = ""
    PROCESSED_DIR: Path = PROJECT_ROOT / "processed"
    REPORTS_DIR: Path = PROJECT_ROOT / "reports"
    DICTIONARIES_DIR: Path = PROJECT_ROOT / "dictionaries"

    @model_validator(mode="after")
    def _apply_cloud_mysql_fallbacks(self) -> "Settings":
        # 1. Parse MYSQL_URL / MYSQL_PRIVATE_URL / DATABASE_URL if individual password is unset
        raw_url = (
            self.MYSQL_URL.strip()
            or os.getenv("MYSQL_PRIVATE_URL", "").strip()
            or os.getenv("DATABASE_URL", "").strip()
        )
        if raw_url.startswith("mysql://") and not self.MYSQL_PASSWORD:
            parsed = urlparse(raw_url)
            if parsed.hostname:
                self.MYSQL_HOST = parsed.hostname
            if parsed.port:
                self.MYSQL_PORT = parsed.port
            if parsed.username:
                self.MYSQL_USER = unquote(parsed.username)
            if parsed.password:
                self.MYSQL_PASSWORD = unquote(parsed.password)
            db_name = (parsed.path or "").lstrip("/")
            if db_name:
                self.MYSQL_DATABASE = db_name
            if "ssl-mode=REQUIRED" in raw_url or "ssl=true" in raw_url.lower():
                self.MYSQL_SSL_REQUIRED = True

        # 2. Support Railway native MYSQLHOST/MYSQLPORT/MYSQLDATABASE/MYSQLUSER/MYSQLPASSWORD
        if not self.MYSQL_PASSWORD and os.getenv("MYSQLPASSWORD"):
            self.MYSQL_PASSWORD = os.getenv("MYSQLPASSWORD", "")
        if self.MYSQL_HOST == "127.0.0.1" and os.getenv("MYSQLHOST"):
            self.MYSQL_HOST = os.getenv("MYSQLHOST", "127.0.0.1")
        if self.MYSQL_PORT == 3306 and os.getenv("MYSQLPORT"):
            try:
                self.MYSQL_PORT = int(os.getenv("MYSQLPORT", "3306"))
            except ValueError:
                pass
        if self.MYSQL_DATABASE == "resinet_db" and os.getenv("MYSQLDATABASE"):
            self.MYSQL_DATABASE = os.getenv("MYSQLDATABASE", "resinet_db")
        if self.MYSQL_USER == "resinet_app" and os.getenv("MYSQLUSER"):
            self.MYSQL_USER = os.getenv("MYSQLUSER", "resinet_app")
        return self

    @property
    def runtime_cache_dir(self) -> Path:
        if self.RUNTIME_CACHE_DIR.strip():
            return Path(self.RUNTIME_CACHE_DIR.strip()).expanduser().resolve()
        return self.ARTIFACTS_DIR / "runtime_cache"

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip().rstrip("/") for o in self.CORS_ORIGINS.split(",") if o.strip()]

    def get_jwt_secret(self) -> str:
        if self.JWT_SECRET_KEY and self.JWT_SECRET_KEY != "CHANGE_ME_GENERATE_RANDOM_SECRET":
            return self.JWT_SECRET_KEY
        if self.APP_ENV == "production":
            raise RuntimeError("JWT_SECRET_KEY must be explicitly configured in production.")
        # Ephemeral dev-only key (not persisted or hardcoded)
        if not hasattr(self, "_ephemeral_jwt_secret"):
            warnings.warn(
                "JWT_SECRET_KEY not set in environment; generating ephemeral development key.",
                RuntimeWarning,
            )
            object.__setattr__(self, "_ephemeral_jwt_secret", secrets.token_urlsafe(48))
        return getattr(self, "_ephemeral_jwt_secret")


settings = Settings()
