"""Comprehensive tests for auth, RBAC, IDOR, XSS sanitization, headers, ML, alerts, reports, and CSRF."""
from __future__ import annotations

import io
from datetime import timedelta

from app.extensions import db
from app.models.entities import User, utcnow
from config import Config
from tests.conftest import login_as

ADMIN_EMAIL = "admin@cyberneural.local"
ADMIN_PW = "TestAdmin#Password9"
ANALYST_EMAIL = "analyst@cyberneural.local"
ANALYST_PW = "TestAnalyst#Password9"


def test_registration_login_and_scrypt_password_hashing(client, app):
    # Attempt mass-assignment of admin role during registration -> must be ignored
    res = client.post("/api/auth/register", json={
        "username": "jdoe",
        "email": "jdoe@example.com",
        "password": "Password123",
        "full_name": "<script>alert(1)</script>Jane Doe",
        "role": "admin",
        "is_active": False,
    })
    assert res.status_code == 201
    user_json = res.get_json()["user"]
    assert user_json["role"] == "user"
    assert "<script>" not in user_json["full_name"]
    assert "&lt;script&gt;" in user_json["full_name"]

    with app.app_context():
        user = User.query.filter_by(email="jdoe@example.com").first()
        assert user is not None
        assert user.password_hash != "Password123"
        assert user.password_hash.startswith("scrypt:")

    # Invalid username with HTML chars rejected
    bad_user = client.post("/api/auth/register", json={
        "username": "<bad>",
        "email": "ok@example.com",
        "password": "Password123",
    })
    assert bad_user.status_code == 400

    # Invalid email rejected
    bad_email = client.post("/api/auth/register", json={
        "username": "badmail",
        "email": "not-an-email",
        "password": "Password123",
    })
    assert bad_email.status_code == 400

    # Login succeeds and records login history
    login_res = login_as(client, "jdoe@example.com", "Password123")
    assert login_res.status_code == 200
    assert login_res.get_json()["user"]["username"] == "jdoe"

    hist = client.get("/api/auth/login-history")
    assert hist.status_code == 200
    assert len(hist.get_json()["items"]) == 1
    assert hist.get_json()["items"][0]["success"] is True


def test_forgot_and_reset_password_workflow(client):
    client.post("/api/auth/register", json={
        "username": "resetuser",
        "email": "reset@example.com",
        "password": "OldPassword1",
    })
    fp = client.post("/api/auth/forgot-password", json={"email": "reset@example.com"})
    assert fp.status_code == 200
    token = fp.get_json().get("dev_reset_token")
    assert token

    rp = client.post("/api/auth/reset-password", json={"token": token, "new_password": "NewPassword9"})
    assert rp.status_code == 200

    # Token cannot be reused
    rp_again = client.post("/api/auth/reset-password", json={"token": token, "new_password": "AnotherPassword9"})
    assert rp_again.status_code == 400

    assert login_as(client, "reset@example.com", "NewPassword9").status_code == 200


def test_protected_routes_and_session_expiration(client):
    assert client.get("/api/dashboard/overview").status_code == 401
    assert client.get("/api/threats").status_code == 401

    login_as(client, ANALYST_EMAIL, ANALYST_PW)
    assert client.get("/api/dashboard/overview").status_code == 200

    with client.session_transaction() as sess:
        sess["expires_at"] = (utcnow() - timedelta(minutes=5)).isoformat()
    assert client.get("/api/dashboard/overview").status_code == 401


def test_admin_rbac_and_user_management(client):
    login_as(client, ANALYST_EMAIL, ANALYST_PW)
    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/admin/health").status_code == 403

    login_as(client, ADMIN_EMAIL, ADMIN_PW)
    users_res = client.get("/api/admin/users")
    assert users_res.status_code == 200
    users = users_res.get_json()["users"]
    analyst = next(u for u in users if u["email"] == ANALYST_EMAIL)

    patch_res = client.patch(f"/api/admin/users/{analyst['id']}", json={"is_active": False})
    assert patch_res.status_code == 200
    assert patch_res.get_json()["user"]["is_active"] is False

    client.post("/api/auth/logout")
    assert login_as(client, ANALYST_EMAIL, ANALYST_PW).status_code == 403


def test_upload_validation_and_path_traversal_blocked(client):
    login_as(client, ANALYST_EMAIL, ANALYST_PW)

    bad_ext = client.post(
        "/api/monitoring/upload",
        data={"file": (io.BytesIO(b"abc"), "malware.exe")},
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400

    bad_cols = client.post(
        "/api/monitoring/upload",
        data={"file": (io.BytesIO(b"col_a,col_b\n1,2\n"), "wrong_cols.csv")},
        content_type="multipart/form-data",
    )
    assert bad_cols.status_code == 400
    assert "missing" in bad_cols.get_json()["error"].lower()

    traversal = client.post("/api/monitoring/analyze", json={"sample_key": "../../config.py"})
    assert traversal.status_code == 404


def test_idor_isolation_between_standard_users(client):
    # User 1 creates a scan and PDF report
    login_as(client, ANALYST_EMAIL, ANALYST_PW)
    scan1 = client.post("/api/monitoring/analyze", json={"sample_key": "nsl_kdd_sample_200.csv"}).get_json()
    scan_id = scan1["scan"]["id"]
    rep = client.post("/api/reports/generate", json={"scan_id": scan_id}).get_json()
    report_id = rep["report"]["id"]
    alert_id = client.get("/api/alerts?resolved=false").get_json()["items"][0]["id"]
    client.post("/api/auth/logout")

    # User 2 registers and signs in -> cannot access User 1's scan, report, or alert
    client.post("/api/auth/register", json={
        "username": "other_user",
        "email": "other@example.com",
        "password": "OtherPassword9",
    })
    login_as(client, "other@example.com", "OtherPassword9")

    assert client.get(f"/api/reports/{report_id}/download").status_code == 403
    assert client.get(f"/api/reports/export/csv?scan_id={scan_id}").status_code == 403
    assert client.patch(f"/api/alerts/{alert_id}/resolve", json={"note": "hijack"}).status_code == 403
    assert client.get("/api/threats").get_json()["total"] == 0


def test_end_to_end_cnn_lstm_detection_alerts_analytics_and_reports(client):
    login_as(client, ANALYST_EMAIL, ANALYST_PW)

    status = client.get("/api/monitoring/status")
    assert status.status_code == 200
    status_data = status.get_json()
    assert status_data["active_model"]["architecture"] == "CNN-LSTM Autoencoder"
    assert status_data["capture"]["live_capture_active"] is False

    scan1 = client.post("/api/monitoring/analyze", json={"sample_key": "nsl_kdd_sample_200.csv"})
    assert scan1.status_code == 200
    s1_data = scan1.get_json()
    assert s1_data["scan"]["total_flows"] == 200
    assert s1_data["alerts_generated"] > 0

    scan2 = client.post("/api/monitoring/analyze", json={"sample_key": "sample_traffic.csv"})
    assert scan2.status_code == 200
    assert scan2.get_json()["scan"]["total_flows"] == 32

    threats = client.get("/api/threats?per_page=10&page=1")
    assert threats.status_code == 200
    t_json = threats.get_json()
    assert t_json["total"] == 232
    assert len(t_json["items"]) == 10

    alerts = client.get("/api/alerts?resolved=false")
    assert alerts.status_code == 200
    a_items = alerts.get_json()["items"]
    assert len(a_items) > 0
    first_alert_id = a_items[0]["id"]
    resolved = client.patch(
        f"/api/alerts/{first_alert_id}/resolve",
        json={"note": "<script>alert('xss')</script>Verified"},
    )
    assert resolved.status_code == 200
    assert "<script>" not in resolved.get_json()["alert"]["resolution_note"]

    overview = client.get("/api/dashboard/overview").get_json()
    assert overview["kpis"]["total_packets_analyzed"] == 232
    analytics = client.get("/api/analytics").get_json()
    assert analytics["model_performance"]["labeled_evaluation"] is True
    assert analytics["model_performance"]["accuracy"] > 0.85

    scan1_id = s1_data["scan"]["id"]
    scan2_id = scan2.get_json()["scan"]["id"]
    rep = client.post("/api/reports/generate", json={"scan_id": scan1_id})
    assert rep.status_code == 201
    rep_id = rep.get_json()["report"]["id"]

    pdf_res = client.get(f"/api/reports/{rep_id}/download")
    assert pdf_res.status_code == 200
    assert pdf_res.data[:5] == b"%PDF-"

    csv_res = client.get(f"/api/reports/export/csv?scan_id={scan1_id}")
    assert csv_res.status_code == 200
    assert b"Attack ID,Timestamp" in csv_res.data

    eval_res = client.get("/api/reports/export/model-evaluation")
    assert eval_res.status_code == 200
    assert b"CNN-LSTM Autoencoder" in eval_res.data

    cmp_res = client.get(f"/api/reports/compare?scan_a={scan1_id}&scan_b={scan2_id}")
    assert cmp_res.status_code == 200
    assert cmp_res.get_json()["delta"]["total_flows"] == -168


def test_security_headers_debug_off_and_csrf_enforced(tmp_path):
    from pathlib import Path
    from app import create_app
    from config import TestConfig

    assert Config.DEBUG is False

    class CsrfProdLikeConfig(TestConfig):
        FLASK_ENV = "production"
        ENABLE_DEV_RESET_PREVIEW = False
        WTF_CSRF_ENABLED = True
        UPLOAD_DIR = tmp_path / "uploads"
        REPORTS_DIR = tmp_path / "reports"
        DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"
        SAVED_MODELS_DIR = Path(__file__).resolve().parents[1] / "ml" / "saved_models"

    csrf_app = create_app(CsrfProdLikeConfig)
    c = csrf_app.test_client()

    # Check security headers on public & API routes
    health = c.get("/api/health")
    assert health.headers.get("Content-Security-Policy")
    assert health.headers.get("X-Content-Type-Options") == "nosniff"
    assert health.headers.get("X-Frame-Options") == "DENY"
    assert "no-store" in (health.headers.get("Cache-Control") or "")

    # Even login requires CSRF when WTF_CSRF_ENABLED = True
    no_csrf_login = c.post("/api/auth/login", json={"email": ANALYST_EMAIL, "password": ANALYST_PW})
    assert no_csrf_login.status_code == 403

    token = c.get("/api/auth/csrf-token").get_json()["csrf_token"]
    ok_login = c.post(
        "/api/auth/login",
        json={"email": ANALYST_EMAIL, "password": ANALYST_PW},
        headers={"X-CSRF-Token": token},
    )
    assert ok_login.status_code == 200
    new_token = ok_login.get_json()["csrf_token"]

    # Production forgot-password never exposes dev_reset_token
    fp = c.post(
        "/api/auth/forgot-password",
        json={"email": ANALYST_EMAIL},
        headers={"X-CSRF-Token": new_token},
    )
    assert fp.status_code == 200
    assert "dev_reset_token" not in fp.get_json()

    # Mutating endpoint rejects missing CSRF
    no_csrf = c.post("/api/monitoring/analyze", json={"sample_key": "sample_traffic.csv"})
    assert no_csrf.status_code == 403

    with_csrf = c.post(
        "/api/monitoring/analyze",
        json={"sample_key": "sample_traffic.csv"},
        headers={"X-CSRF-Token": new_token},
    )
    assert with_csrf.status_code == 200
