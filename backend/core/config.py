"""
RESINET-IDAM: Backend Configuration Module
Loads environment variables via Pydantic Settings without hardcoded secrets.
"""

from pathlib import Path
from typing import List
import secrets
import warnings
from pydantic import Field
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
    PROCESSED_DIR: Path = PROJECT_ROOT / "processed"
    REPORTS_DIR: Path = PROJECT_ROOT / "reports"
    DICTIONARIES_DIR: Path = PROJECT_ROOT / "dictionaries"

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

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
