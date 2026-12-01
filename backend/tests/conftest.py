"""Pytest fixtures for CyberNeural IDS backend integration tests."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.extensions import db
from config import TestConfig


@pytest.fixture()
def app(tmp_path):
    class TempTestConfig(TestConfig):
        UPLOAD_DIR = tmp_path / "uploads"
        REPORTS_DIR = tmp_path / "reports"
        DATASETS_DIR = BACKEND_DIR / "datasets"
        SAVED_MODELS_DIR = BACKEND_DIR / "ml" / "saved_models"

    application = create_app(TempTestConfig)
    yield application
    with application.app_context():
        db.session.remove()
        db.drop_all()
    shutil.rmtree(tmp_path, ignore_errors=True)


@pytest.fixture()
def client(app):
    return app.test_client()


def login_as(client, email: str, password: str):
    return client.post("/api/auth/login", json={"email": email, "password": password})
