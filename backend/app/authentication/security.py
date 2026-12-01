"""Hardened authentication, input sanitization, XSS protection, CSRF, RBAC, and audit logging."""
from __future__ import annotations

import hashlib
import hmac
import html
import re
import secrets
from datetime import datetime, timedelta
from functools import wraps
from typing import Callable

from flask import current_app, g, jsonify, request, session
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models.entities import AuditLog, User, utcnow

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_text(value: object, max_len: int = 200, escape_html: bool = True) -> str:
    """Strip control characters, trim whitespace, bound length, and escape HTML to prevent XSS."""
    if value is None:
        return ""
    cleaned = CONTROL_CHARS_RE.sub("", str(value)).strip()
    if escape_html:
        cleaned = html.escape(cleaned, quote=True)
    return cleaned[:max_len]


def validate_username(username: str) -> bool:
    return bool(username and USERNAME_RE.match(username.strip()))


def validate_email(email: str) -> bool:
    return bool(email and len(email) <= 160 and EMAIL_RE.match(email.strip()))


def validate_password_strength(password: str) -> tuple[bool, str]:
    if not password or len(password) < 8 or len(password) > 128:
        return False, "Password must be between 8 and 128 characters."
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter."
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter."
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one digit."
    return True, ""


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="scrypt")


def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_reset_token(email: str) -> str:
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
    return serializer.dumps(email.lower().strip(), salt="cyberneural-password-reset")


def verify_reset_token(token: str, max_age_seconds: int = 1800) -> str | None:
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
    try:
        return serializer.loads(token, salt="cyberneural-password-reset", max_age=max_age_seconds)
    except (BadSignature, SignatureExpired):
        return None


def get_or_create_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf_request() -> bool:
    if not current_app.config.get("WTF_CSRF_ENABLED", True):
        return True
    origin = (request.headers.get("Origin") or "").strip().rstrip("/")
    if origin:
        allowed = set(current_app.config.get("CORS_ORIGINS", []))
        if origin not in allowed:
            return False
    expected = session.get("csrf_token")
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not expected or not provided:
        return False
    return hmac.compare_digest(str(expected), str(provided))


def load_authenticated_user() -> User | None:
    user_id = session.get("user_id")
    expires_at_iso = session.get("expires_at")
    if not user_id or not expires_at_iso:
        return None
    try:
        expires_at = datetime.fromisoformat(expires_at_iso)
    except ValueError:
        session.clear()
        return None
    if utcnow() > expires_at:
        session.clear()
        return None
    user = db.session.get(User, user_id)
    if not user or not user.is_active:
        session.clear()
        return None
    session["expires_at"] = (
        utcnow() + timedelta(minutes=current_app.config["SESSION_EXPIRY_MINUTES"])
    ).isoformat()
    return user


def is_admin(user: User | None) -> bool:
    return bool(user and user.role and user.role.name == "admin")


def login_required(fn: Callable) -> Callable:
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = load_authenticated_user()
        if user is None:
            return jsonify({"error": "Authentication required or session expired."}), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn: Callable) -> Callable:
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        user: User = g.current_user
        if not is_admin(user):
            return jsonify({"error": "Administrator privileges required."}), 403
        return fn(*args, **kwargs)

    return wrapper


def record_audit_log(user_id: int | None, action: str, resource: str, details: str = "") -> None:
    entry = AuditLog(
        user_id=user_id,
        action=sanitize_text(action, 64, escape_html=False),
        resource=sanitize_text(resource, 128, escape_html=False),
        details=sanitize_text(details, 512, escape_html=False),
        ip_address=sanitize_text(request.remote_addr or "unknown", 64, escape_html=False),
    )
    db.session.add(entry)
    db.session.commit()
