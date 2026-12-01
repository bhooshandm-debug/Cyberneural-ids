"""Hardened application configuration for CyberNeural IDS backend."""
from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path
from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent

load_dotenv(BACKEND_DIR / ".env")
load_dotenv(PROJECT_ROOT / ".env")

_PLACEHOLDER_SECRETS = {
    "",
    "replace-with-a-long-random-secret-key",
    "dev-only-change-in-production-cyberneural-ids-key",
    "changeme",
    "secret",
}


def _resolve_secret_key() -> str:
    env_key = os.getenv("SECRET_KEY", "").strip()
    if env_key and env_key not in _PLACEHOLDER_SECRETS and len(env_key) >= 32:
        return env_key
    secret_file = BACKEND_DIR / ".secret_key"
    if secret_file.is_file():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_hex(32)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


def _parse_cors_origins() -> list[str]:
    raw = os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5001,http://127.0.0.1:5001",
    )
    # Never allow wildcard '*' when credentials/cookies are enabled
    return [
        origin.strip().rstrip("/")
        for origin in raw.split(",")
        if origin.strip() and origin.strip() != "*"
    ]


class Config:
    APP_NAME = "CyberNeural IDS"
    APP_VERSION = "2.0.0"
    FLASK_ENV = os.getenv("FLASK_ENV", "production").strip().lower()
    DEBUG = FLASK_ENV == "development" and os.getenv("FLASK_DEBUG", "false").lower() == "true"
    TESTING = False

    SECRET_KEY = _resolve_secret_key()
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(BACKEND_DIR / 'cyberneural_ids.db').as_posix()}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    # Session, Cookie & CSRF Security
    SESSION_EXPIRY_MINUTES = int(os.getenv("SESSION_EXPIRY_MINUTES", "60"))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_EXPIRY_MINUTES)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.getenv("SESSION_COOKIE_SAMESITE", "Lax")
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    SESSION_COOKIE_NAME = "cyberneural_session"
    WTF_CSRF_ENABLED = True

    # File Upload Limits
    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "100"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
    ALLOWED_EXTENSIONS = {"csv", "arff", "parquet", "txt"}

    # Strict CORS & Rate Limiting
    CORS_ORIGINS = _parse_cors_origins()
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True

    # Directories
    UPLOAD_DIR = BACKEND_DIR / "uploads"
    REPORTS_DIR = BACKEND_DIR / "generated_reports"
    DATASETS_DIR = BACKEND_DIR / "datasets"
    SAVED_MODELS_DIR = BACKEND_DIR / "ml" / "saved_models"
    FRONTEND_DIST_DIR = PROJECT_ROOT / "frontend" / "dist"

    # Password Reset & Seed Configuration (read strictly from env; never hardcoded in source)
    ENABLE_DEV_RESET_PREVIEW = os.getenv("ENABLE_DEV_RESET_PREVIEW", "false").lower() == "true"
    ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "soc_admin")
    ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@cyberneural.local")
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
    ANALYST_USERNAME = os.getenv("ANALYST_USERNAME", "sec_analyst")
    ANALYST_EMAIL = os.getenv("ANALYST_EMAIL", "analyst@cyberneural.local")
    ANALYST_PASSWORD = os.getenv("ANALYST_PASSWORD", "")


class TestConfig(Config):
    FLASK_ENV = "testing"
    TESTING = True
    DEBUG = False
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    ENABLE_DEV_RESET_PREVIEW = True
    SECRET_KEY = secrets.token_hex(32)
    ADMIN_PASSWORD = "TestAdmin#Password9"
    ANALYST_PASSWORD = "TestAnalyst#Password9"
