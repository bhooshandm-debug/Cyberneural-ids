"""Admin panel REST routes (user management, datasets, ML versions, audit logs, health)."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import tensorflow as tf
from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import text

from app.authentication.security import admin_required, record_audit_log, sanitize_text
from app.extensions import db, limiter
from app.models.entities import AuditLog, Dataset, LoginActivity, ModelVersion, Role, ScanHistory, SecurityAlert, User
from ml.evaluation.evaluator import clear_model_cache
from ml.training.cnn_lstm_autoencoder import train_cnn_lstm_pipeline

admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")


@admin_bp.get("/users")
@admin_required
def list_users():
    users = User.query.order_by(User.created_at.desc()).all()
    roles = Role.query.all()
    return jsonify({"users": [u.to_dict() for u in users], "roles": [r.to_dict() for r in roles]})


@admin_bp.patch("/users/<int:user_id>")
@admin_required
def update_user(user_id: int):
    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"error": "User not found."}), 404
    payload = request.get_json(silent=True) or {}

    if "is_active" in payload:
        if target.id == g.current_user.id and not bool(payload["is_active"]):
            return jsonify({"error": "You cannot deactivate your own admin account."}), 400
        target.is_active = bool(payload["is_active"])

    if "role" in payload:
        role_name = str(payload["role"]).strip().lower()
        role = Role.query.filter_by(name=role_name).first()
        if not role:
            return jsonify({"error": "Invalid role specified."}), 400
        if target.id == g.current_user.id and role_name != "admin":
            return jsonify({"error": "You cannot demote your own admin account."}), 400
        target.role_id = role.id

    db.session.commit()
    record_audit_log(
        g.current_user.id,
        "ADMIN_USER_UPDATE",
        f"user:{target.id}",
        f"active={target.is_active}, role={target.role.name}",
    )
    return jsonify({"user": target.to_dict()})


@admin_bp.get("/login-history")
@admin_required
def all_login_history():
    items = LoginActivity.query.order_by(LoginActivity.created_at.desc()).limit(100).all()
    return jsonify({"items": [i.to_dict() for i in items]})


@admin_bp.get("/audit-logs")
@admin_required
def list_audit_logs():
    items = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(150).all()
    return jsonify({"items": [i.to_dict() for i in items]})


@admin_bp.get("/datasets")
@admin_required
def admin_datasets():
    items = Dataset.query.order_by(Dataset.created_at.desc()).all()
    return jsonify({"items": [d.to_dict() for d in items]})


@admin_bp.delete("/datasets/<int:dataset_id>")
@admin_required
def delete_dataset(dataset_id: int):
    ds = db.session.get(Dataset, dataset_id)
    if not ds:
        return jsonify({"error": "Dataset not found."}), 404
    if ds.is_sample:
        return jsonify({"error": "Built-in sample datasets cannot be deleted."}), 400
    uploads_root = Path(current_app.config["UPLOAD_DIR"]).resolve()
    ds_path = Path(ds.storage_path).resolve()
    if ds_path.is_relative_to(uploads_root):
        ds_path.unlink(missing_ok=True)
    name = ds.name
    db.session.delete(ds)
    db.session.commit()
    record_audit_log(g.current_user.id, "DATASET_DELETE", f"dataset:{dataset_id}", f"Deleted {name}")
    return jsonify({"message": f"Dataset '{name}' removed."})


@admin_bp.get("/models")
@admin_required
def list_models():
    models = ModelVersion.query.order_by(ModelVersion.created_at.desc()).all()
    return jsonify({"items": [m.to_dict() for m in models]})


@admin_bp.post("/models/<int:model_id>/activate")
@admin_required
def activate_model(model_id: int):
    target = db.session.get(ModelVersion, model_id)
    if not target:
        return jsonify({"error": "Model version not found."}), 404
    ModelVersion.query.update({"is_active": False})
    target.is_active = True
    db.session.commit()
    clear_model_cache()
    record_audit_log(g.current_user.id, "MODEL_ACTIVATE", f"model:{target.version_tag}", "Activated model version")
    return jsonify({"model": target.to_dict()})


@admin_bp.post("/models/train")
@admin_required
@limiter.limit("5 per hour")
def train_new_model():
    payload = request.get_json(silent=True) or {}
    dataset_id = payload.get("dataset_id")
    epochs = min(30, max(3, int(payload.get("epochs", 10))))
    version_tag = sanitize_text(payload.get("version_tag", ""), 48, escape_html=False) or None

    if dataset_id:
        ds = db.session.get(Dataset, int(dataset_id))
        if not ds or not Path(ds.storage_path).exists():
            return jsonify({"error": "Selected dataset not found."}), 404
        source_path = ds.storage_path
        ds_name = ds.name
    else:
        raw_dir = Path(current_app.config["FRONTEND_DIST_DIR"]).parent.parent / "data" / "raw"
        if raw_dir.exists() and list(raw_dir.glob("*.csv")):
            source_path = str(raw_dir)
            ds_name = "data/raw"
        else:
            return jsonify({"error": "Select an uploaded dataset with at least 30 rows to train."}), 400

    try:
        res = train_cnn_lstm_pipeline(
            dataset_path=source_path,
            output_dir=current_app.config["SAVED_MODELS_DIR"],
            version_tag=version_tag,
            epochs=epochs,
            max_rows=80_000,
        )
    except Exception as exc:
        return jsonify({"error": f"Model training failed: {exc}"}), 400

    meta = res["metadata"]
    ModelVersion.query.update({"is_active": False})
    mv = ModelVersion(
        version_tag=meta["version_tag"],
        architecture=meta["architecture"],
        dataset_name=ds_name,
        anomaly_threshold=float(meta["anomaly_threshold"]),
        val_mean_error=float(meta["val_mean_error"]),
        val_std_error=float(meta["val_std_error"]),
        metrics_json=json.dumps(meta["metrics"]),
        artifact_dir=res["artifact_dir"],
        is_active=True,
        trained_by_id=g.current_user.id,
    )
    db.session.add(mv)
    db.session.commit()
    clear_model_cache()
    record_audit_log(g.current_user.id, "MODEL_TRAIN", f"model:{mv.version_tag}", f"Trained on {ds_name}")
    return jsonify({"model": mv.to_dict()}), 201


@admin_bp.get("/health")
@admin_required
def system_health():
    db_ok = True
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    usage = shutil.disk_usage(Path(current_app.config["SAVED_MODELS_DIR"]))
    active_model = ModelVersion.query.filter_by(is_active=True).first()
    recent_security_events = (
        SecurityAlert.query.order_by(SecurityAlert.created_at.desc()).limit(10).all()
    )

    return jsonify({
        "database": {
            "status": "connected" if db_ok else "error",
            "dialect": db.engine.dialect.name,
        },
        "ml_engine": {
            "tensorflow_version": tf.__version__,
            "active_model": active_model.version_tag if active_model else None,
            "architecture": active_model.architecture if active_model else None,
        },
        "counts": {
            "users": User.query.count(),
            "datasets": Dataset.query.count(),
            "scans": ScanHistory.query.count(),
            "unresolved_alerts": SecurityAlert.query.filter_by(is_resolved=False).count(),
            "models": ModelVersion.query.count(),
        },
        "storage": {
            "free_gb": round(usage.free / (1024 ** 3), 2),
            "total_gb": round(usage.total / (1024 ** 3), 2),
        },
        "security_events": [e.to_dict() for e in recent_security_events],
    })
