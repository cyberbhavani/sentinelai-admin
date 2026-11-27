"""
Centralized configuration. All secrets/config come from environment
variables — nothing sensitive is ever hardcoded here.
"""
import os
import secrets
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

# Load backend/.env (if present) into the process environment. Real
# environment variables set outside the file always take precedence —
# load_dotenv() never overwrites a variable that's already set.
load_dotenv(Path(__file__).resolve().parents[1] / ".env")


class Settings:
    # --- Core ---
    APP_NAME: str = "WebPwn Collective Admin"
    ENV: str = os.getenv("ENV", "development")

    # --- Database ---
    # SQLite by default for local/self-hosted use. Point DATABASE_URL at a
    # postgres:// DSN to use Postgres instead — no code changes required.
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./sentinelai_admin.db")

    # --- Secrets (REQUIRED in production; dev fallbacks are generated and
    # printed once so nothing is ever silently hardcoded) ---
    SESSION_SECRET: str = os.getenv("SESSION_SECRET", "")
    ENCRYPTION_KEY: str = os.getenv("ENCRYPTION_KEY", "")  # Fernet key, base64 urlsafe 32 bytes

    # --- Session / cookies ---
    SESSION_COOKIE_NAME: str = "sentinel_admin_session"
    SESSION_TTL_MINUTES: int = int(os.getenv("SESSION_TTL_MINUTES", "60"))
    CSRF_COOKIE_NAME: str = "sentinel_admin_csrf"
    COOKIE_SECURE: bool = os.getenv("COOKIE_SECURE", "true" if os.getenv("ENV") == "production" else "false").lower() == "true"

    # --- Login throttling ---
    MAX_FAILED_LOGINS: int = int(os.getenv("MAX_FAILED_LOGINS", "5"))
    LOCKOUT_MINUTES: int = int(os.getenv("LOCKOUT_MINUTES", "15"))

    # --- Log retention ---
    NETWORK_LOG_RETENTION_DAYS: int = int(os.getenv("NETWORK_LOG_RETENTION_DAYS", "90"))
    AUDIT_LOG_RETENTION_DAYS: int = int(os.getenv("AUDIT_LOG_RETENTION_DAYS", "365"))

    # --- CORS (for the static admin frontend / original app being served elsewhere) ---
    CORS_ORIGINS: list[str] = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:8000").split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if not s.SESSION_SECRET:
        if s.ENV == "production":
            raise RuntimeError("SESSION_SECRET must be set via environment variable in production.")
        s.SESSION_SECRET = secrets.token_urlsafe(48)
        print("[config] WARNING: SESSION_SECRET not set — generated an ephemeral dev value. "
              "Set SESSION_SECRET in your environment for persistent sessions across restarts.")
    if not s.ENCRYPTION_KEY:
        if s.ENV == "production":
            raise RuntimeError("ENCRYPTION_KEY must be set via environment variable in production.")
        from cryptography.fernet import Fernet
        s.ENCRYPTION_KEY = Fernet.generate_key().decode()
        print("[config] WARNING: ENCRYPTION_KEY not set — generated an ephemeral dev value. "
              "Stored secrets will be UNREADABLE after restart. Set ENCRYPTION_KEY in production.")
    return s
