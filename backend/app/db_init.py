"""Database creation, seed roles/users, and active CNN-LSTM Autoencoder registration."""
from __future__ import annotations

import json
import secrets
from pathlib import Path
from flask import current_app

from app.authentication.security import hash_password
from app.extensions import db
from app.models.entities import ModelVersion, Role, User


def initialize_database() -> None:
    """Create tables and seed default roles, configured accounts, and saved ML model versions."""
    db.create_all()

    admin_role = Role.query.filter_by(name="admin").first()
    if not admin_role:
        admin_role = Role(name="admin", description="Platform & Security Administrator")
        db.session.add(admin_role)

    user_role = Role.query.filter_by(name="user").first()
    if not user_role:
        user_role = Role(name="user", description="Standard Security Analyst")
        db.session.add(user_role)

    db.session.flush()

    admin_email = current_app.config["ADMIN_EMAIL"].lower()
    if not User.query.filter_by(email=admin_email).first():
        raw_admin_pw = current_app.config.get("ADMIN_PASSWORD") or f"Adm!{secrets.token_urlsafe(14)}"
        db.session.add(User(
            username=current_app.config["ADMIN_USERNAME"],
            email=admin_email,
            full_name="SOC Administrator",
            password_hash=hash_password(raw_admin_pw),
            role_id=admin_role.id,
            is_active=True,
        ))

    analyst_email = current_app.config["ANALYST_EMAIL"].lower()
    if not User.query.filter_by(email=analyst_email).first():
        raw_analyst_pw = current_app.config.get("ANALYST_PASSWORD") or f"Anl!{secrets.token_urlsafe(14)}"
        db.session.add(User(
            username=current_app.config["ANALYST_USERNAME"],
            email=analyst_email,
            full_name="Security Analyst",
            password_hash=hash_password(raw_analyst_pw),
            role_id=user_role.id,
            is_active=True,
        ))

    models_root = Path(current_app.config["SAVED_MODELS_DIR"])
    if models_root.exists():
        for meta_path in sorted(models_root.glob("*/metadata.json")):
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            tag = meta["version_tag"]
            if not ModelVersion.query.filter_by(version_tag=tag).first():
                has_active = ModelVersion.query.filter_by(is_active=True).first() is not None
                db.session.add(ModelVersion(
                    version_tag=tag,
                    architecture=meta.get("architecture", "CNN-LSTM Autoencoder"),
                    dataset_name="NSL-KDD Benchmark",
                    anomaly_threshold=float(meta["anomaly_threshold"]),
                    val_mean_error=float(meta.get("val_mean_error", 0.0)),
                    val_std_error=float(meta.get("val_std_error", 0.0)),
                    metrics_json=json.dumps(meta.get("metrics", {})),
                    artifact_dir=str(meta_path.parent),
                    is_active=not has_active,
                ))

    db.session.commit()
