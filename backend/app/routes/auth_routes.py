"""Hardened authentication & user profile REST API routes."""
from __future__ import annotations

from datetime import timedelta
from flask import Blueprint, current_app, g, jsonify, request, session

from app.authentication.security import (
    create_reset_token,
    get_or_create_csrf_token,
    hash_password,
    hash_token,
    login_required,
    record_audit_log,
    sanitize_text,
    validate_email,
    validate_password_strength,
    validate_username,
    verify_password,
    verify_reset_token,
)
from app.extensions import db, limiter
from app.models.entities import LoginActivity, Role, User, utcnow

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.get("/csrf-token")
def csrf_token():
    return jsonify({"csrf_token": get_or_create_csrf_token()})


@auth_bp.post("/register")
@limiter.limit("10 per hour")
def register():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    username = sanitize_text(payload.get("username", ""), 64, escape_html=False)
    email = sanitize_text(payload.get("email", ""), 160, escape_html=False).lower()
    password = str(payload.get("password", ""))
    full_name = sanitize_text(payload.get("full_name", ""), 120, escape_html=True)

    if not validate_username(username):
        return jsonify({"error": "Username must be 3-64 characters (letters, numbers, _, ., - only)."}), 400
    if not validate_email(email):
        return jsonify({"error": "Please provide a valid email address."}), 400
    ok_pw, pw_msg = validate_password_strength(password)
    if not ok_pw:
        return jsonify({"error": pw_msg}), 400

    if User.query.filter((db.func.lower(User.username) == username.lower()) | (User.email == email)).first():
        return jsonify({"error": "Username or email is already registered."}), 409

    # Always force least-privilege 'user' role regardless of client payload
    user_role = Role.query.filter_by(name="user").first()
    if not user_role:
        user_role = Role(name="user", description="Standard Security Analyst")
        db.session.add(user_role)
        db.session.flush()

    user = User(
        username=username,
        email=email,
        full_name=full_name or username,
        password_hash=hash_password(password),
        role_id=user_role.id,
        is_active=True,
    )
    db.session.add(user)
    db.session.commit()
    record_audit_log(user.id, "USER_REGISTER", f"user:{user.id}", f"Registered {user.email}")
    return jsonify({"message": "Registration successful.", "user": user.to_dict()}), 201


@auth_bp.post("/login")
@limiter.limit("10 per minute")
def login():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    identifier = sanitize_text(payload.get("email") or payload.get("username") or "", 160, escape_html=False).lower()
    password = str(payload.get("password", ""))
    ip_addr = sanitize_text(request.remote_addr or "unknown", 64, escape_html=False)
    ua = sanitize_text(request.headers.get("User-Agent") or "", 256, escape_html=False)

    if not identifier or not password:
        return jsonify({"error": "Email/username and password are required."}), 400

    user = User.query.filter(
        (db.func.lower(User.email) == identifier) | (db.func.lower(User.username) == identifier)
    ).first()

    if not user or not verify_password(user.password_hash, password):
        db.session.add(LoginActivity(
            user_id=user.id if user else None,
            email_attempted=identifier,
            ip_address=ip_addr,
            user_agent=ua,
            success=False,
            reason="Invalid credentials",
        ))
        db.session.commit()
        return jsonify({"error": "Invalid credentials."}), 401

    if not user.is_active:
        db.session.add(LoginActivity(
            user_id=user.id,
            email_attempted=identifier,
            ip_address=ip_addr,
            user_agent=ua,
            success=False,
            reason="Account deactivated",
        ))
        db.session.commit()
        return jsonify({"error": "Account is deactivated. Contact an administrator."}), 403

    # Rotate session & CSRF token on authentication to prevent session fixation
    session.clear()
    session.permanent = True
    session["user_id"] = user.id
    session["expires_at"] = (
        utcnow() + timedelta(minutes=current_app.config["SESSION_EXPIRY_MINUTES"])
    ).isoformat()
    csrf = get_or_create_csrf_token()

    user.last_login_at = utcnow()
    db.session.add(LoginActivity(
        user_id=user.id,
        email_attempted=user.email,
        ip_address=ip_addr,
        user_agent=ua,
        success=True,
        reason="Authenticated",
    ))
    db.session.commit()
    record_audit_log(user.id, "USER_LOGIN", f"user:{user.id}", "Successful login")
    return jsonify({"user": user.to_dict(), "csrf_token": csrf})


@auth_bp.post("/logout")
@login_required
def logout():
    user: User = g.current_user
    record_audit_log(user.id, "USER_LOGOUT", f"user:{user.id}", "User logged out")
    session.clear()
    return jsonify({"message": "Logged out successfully."})


@auth_bp.get("/me")
@login_required
def me():
    return jsonify({"user": g.current_user.to_dict(), "csrf_token": get_or_create_csrf_token()})


@auth_bp.put("/profile")
@login_required
@limiter.limit("30 per hour")
def update_profile():
    user: User = g.current_user
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    if "full_name" in payload:
        user.full_name = sanitize_text(payload["full_name"], 120, escape_html=True)
    if "theme_preference" in payload:
        theme = sanitize_text(payload["theme_preference"], 32, escape_html=False)
        if theme not in {"dark-navy", "midnight", "high-contrast"}:
            return jsonify({"error": "Invalid theme preference."}), 400
        user.theme_preference = theme
    if "notify_critical" in payload:
        user.notify_critical = bool(payload["notify_critical"])
    if "notify_email" in payload:
        user.notify_email = bool(payload["notify_email"])
    db.session.commit()
    record_audit_log(user.id, "PROFILE_UPDATE", f"user:{user.id}", "Updated profile/preferences")
    return jsonify({"user": user.to_dict()})


@auth_bp.post("/change-password")
@login_required
@limiter.limit("10 per hour")
def change_password():
    user: User = g.current_user
    payload = request.get_json(silent=True) or {}
    current_pw = str(payload.get("current_password", ""))
    new_pw = str(payload.get("new_password", ""))

    if not verify_password(user.password_hash, current_pw):
        return jsonify({"error": "Current password is incorrect."}), 400
    ok_pw, pw_msg = validate_password_strength(new_pw)
    if not ok_pw:
        return jsonify({"error": pw_msg}), 400

    user.password_hash = hash_password(new_pw)
    db.session.commit()
    record_audit_log(user.id, "PASSWORD_CHANGE", f"user:{user.id}", "Password updated")
    return jsonify({"message": "Password changed successfully."})


@auth_bp.post("/forgot-password")
@limiter.limit("8 per hour")
def forgot_password():
    payload = request.get_json(silent=True) or {}
    email = sanitize_text(payload.get("email", ""), 160, escape_html=False).lower()
    if not validate_email(email):
        return jsonify({"error": "Please enter a valid email address."}), 400

    user = User.query.filter(db.func.lower(User.email) == email).first()
    response_body: dict = {
        "message": "If an account exists for that email, a password reset link has been generated."
    }
    if user and user.is_active:
        token = create_reset_token(user.email)
        user.reset_token_hash = hash_token(token)
        user.reset_token_expires_at = utcnow() + timedelta(minutes=30)
        db.session.commit()
        record_audit_log(user.id, "PASSWORD_RESET_REQUEST", f"user:{user.id}", "Reset token issued")
        if current_app.config.get("ENABLE_DEV_RESET_PREVIEW") and current_app.config.get("FLASK_ENV") != "production":
            response_body["dev_reset_token"] = token
    return jsonify(response_body)


@auth_bp.post("/reset-password")
@limiter.limit("10 per hour")
def reset_password():
    payload = request.get_json(silent=True) or {}
    token = sanitize_text(payload.get("token", ""), 512, escape_html=False)
    new_pw = str(payload.get("new_password", ""))

    if not token:
        return jsonify({"error": "Reset token is required."}), 400
    ok_pw, pw_msg = validate_password_strength(new_pw)
    if not ok_pw:
        return jsonify({"error": pw_msg}), 400

    email = verify_reset_token(token)
    if not email:
        return jsonify({"error": "Reset token is invalid or expired."}), 400

    user = User.query.filter(db.func.lower(User.email) == email).first()
    if (
        not user
        or not user.reset_token_hash
        or user.reset_token_hash != hash_token(token)
        or not user.reset_token_expires_at
        or utcnow() > user.reset_token_expires_at
    ):
        return jsonify({"error": "Reset token has already been used or expired."}), 400

    user.password_hash = hash_password(new_pw)
    user.reset_token_hash = None
    user.reset_token_expires_at = None
    db.session.commit()
    record_audit_log(user.id, "PASSWORD_RESET_COMPLETE", f"user:{user.id}", "Password reset completed")
    return jsonify({"message": "Password reset successfully. You may now sign in."})


@auth_bp.get("/login-history")
@login_required
def my_login_history():
    user: User = g.current_user
    entries = (
        LoginActivity.query
        .filter_by(user_id=user.id)
        .order_by(LoginActivity.created_at.desc())
        .limit(50)
        .all()
    )
    return jsonify({"items": [e.to_dict() for e in entries]})
