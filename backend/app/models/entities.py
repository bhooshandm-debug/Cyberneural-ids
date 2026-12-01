"""SQLAlchemy database models for CyberNeural IDS."""
from __future__ import annotations

from datetime import datetime, timezone
from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Role(db.Model):
    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(32), unique=True, nullable=False, index=True)
    description = db.Column(db.String(255), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    users = db.relationship("User", back_populates="role", lazy="dynamic")

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "description": self.description}


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(160), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    full_name = db.Column(db.String(120), nullable=False, default="")
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id"), nullable=False, index=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False, index=True)
    theme_preference = db.Column(db.String(32), default="dark-navy", nullable=False)
    notify_critical = db.Column(db.Boolean, default=True, nullable=False)
    notify_email = db.Column(db.Boolean, default=False, nullable=False)
    reset_token_hash = db.Column(db.String(256), nullable=True)
    reset_token_expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    last_login_at = db.Column(db.DateTime, nullable=True)

    role = db.relationship("Role", back_populates="users")
    login_activities = db.relationship("LoginActivity", back_populates="user", lazy="dynamic")
    datasets = db.relationship("Dataset", back_populates="uploaded_by", lazy="dynamic")
    scans = db.relationship("ScanHistory", back_populates="user", lazy="dynamic")
    audit_logs = db.relationship("AuditLog", back_populates="user", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "full_name": self.full_name,
            "role": self.role.name if self.role else "user",
            "is_active": self.is_active,
            "theme_preference": self.theme_preference,
            "notify_critical": self.notify_critical,
            "notify_email": self.notify_email,
            "created_at": self.created_at.isoformat() + "Z",
            "last_login_at": self.last_login_at.isoformat() + "Z" if self.last_login_at else None,
        }


class LoginActivity(db.Model):
    __tablename__ = "login_activity"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    email_attempted = db.Column(db.String(160), nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=False, default="unknown")
    user_agent = db.Column(db.String(256), nullable=False, default="")
    success = db.Column(db.Boolean, nullable=False, index=True)
    reason = db.Column(db.String(160), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    user = db.relationship("User", back_populates="login_activities")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "username": self.user.username if self.user else None,
            "email_attempted": self.email_attempted,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "success": self.success,
            "reason": self.reason,
            "created_at": self.created_at.isoformat() + "Z",
        }


class Dataset(db.Model):
    __tablename__ = "datasets"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    storage_path = db.Column(db.String(512), nullable=False)
    file_format = db.Column(db.String(32), nullable=False, default="csv")
    file_size_bytes = db.Column(db.Integer, nullable=False, default=0)
    row_count = db.Column(db.Integer, nullable=False, default=0)
    column_count = db.Column(db.Integer, nullable=False, default=0)
    columns_json = db.Column(db.Text, nullable=False, default="[]")
    has_label_column = db.Column(db.Boolean, default=False, nullable=False)
    is_sample = db.Column(db.Boolean, default=False, nullable=False)
    status = db.Column(db.String(32), default="validated", nullable=False)
    uploaded_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    uploaded_by = db.relationship("User", back_populates="datasets")
    scans = db.relationship("ScanHistory", back_populates="dataset", lazy="dynamic")

    def to_dict(self) -> dict:
        import json
        return {
            "id": self.id,
            "name": self.name,
            "filename": self.filename,
            "file_format": self.file_format,
            "file_size_bytes": self.file_size_bytes,
            "row_count": self.row_count,
            "column_count": self.column_count,
            "columns": json.loads(self.columns_json or "[]"),
            "has_label_column": self.has_label_column,
            "is_sample": self.is_sample,
            "status": self.status,
            "uploaded_by": self.uploaded_by.username if self.uploaded_by else "system",
            "created_at": self.created_at.isoformat() + "Z",
        }


class ModelVersion(db.Model):
    __tablename__ = "model_versions"

    id = db.Column(db.Integer, primary_key=True)
    version_tag = db.Column(db.String(64), unique=True, nullable=False, index=True)
    architecture = db.Column(db.String(128), nullable=False, default="CNN-LSTM Autoencoder")
    dataset_name = db.Column(db.String(160), nullable=False, default="")
    anomaly_threshold = db.Column(db.Float, nullable=False, default=0.05)
    val_mean_error = db.Column(db.Float, nullable=False, default=0.0)
    val_std_error = db.Column(db.Float, nullable=False, default=0.0)
    metrics_json = db.Column(db.Text, nullable=False, default="{}")
    artifact_dir = db.Column(db.String(512), nullable=False)
    is_active = db.Column(db.Boolean, default=False, nullable=False, index=True)
    trained_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    scans = db.relationship("ScanHistory", back_populates="model_version", lazy="dynamic")

    def to_dict(self) -> dict:
        import json
        return {
            "id": self.id,
            "version_tag": self.version_tag,
            "architecture": self.architecture,
            "dataset_name": self.dataset_name,
            "anomaly_threshold": self.anomaly_threshold,
            "val_mean_error": self.val_mean_error,
            "val_std_error": self.val_std_error,
            "metrics": json.loads(self.metrics_json or "{}"),
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() + "Z",
        }


class ScanHistory(db.Model):
    __tablename__ = "scan_history"

    id = db.Column(db.Integer, primary_key=True)
    scan_uid = db.Column(db.String(32), unique=True, nullable=False, index=True)
    dataset_id = db.Column(db.Integer, db.ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True, index=True)
    model_version_id = db.Column(db.Integer, db.ForeignKey("model_versions.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    source_type = db.Column(db.String(48), nullable=False, default="uploaded_dataset")
    total_flows = db.Column(db.Integer, nullable=False, default=0)
    normal_count = db.Column(db.Integer, nullable=False, default=0)
    suspicious_count = db.Column(db.Integer, nullable=False, default=0)
    malicious_count = db.Column(db.Integer, nullable=False, default=0)
    anomalous_count = db.Column(db.Integer, nullable=False, default=0)
    critical_count = db.Column(db.Integer, nullable=False, default=0)
    avg_anomaly_score = db.Column(db.Float, nullable=False, default=0.0)
    max_anomaly_score = db.Column(db.Float, nullable=False, default=0.0)
    duration_ms = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(32), nullable=False, default="completed")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    dataset = db.relationship("Dataset", back_populates="scans")
    model_version = db.relationship("ModelVersion", back_populates="scans")
    user = db.relationship("User", back_populates="scans")
    detections = db.relationship("DetectionResult", back_populates="scan", cascade="all, delete-orphan", lazy="dynamic")
    alerts = db.relationship("SecurityAlert", back_populates="scan", cascade="all, delete-orphan", lazy="dynamic")
    reports = db.relationship("Report", back_populates="scan", cascade="all, delete-orphan", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_uid": self.scan_uid,
            "dataset_id": self.dataset_id,
            "dataset_name": self.dataset.name if self.dataset else "Removed Dataset",
            "model_version": self.model_version.version_tag if self.model_version else "unknown",
            "user": self.user.username if self.user else "system",
            "source_type": self.source_type,
            "total_flows": self.total_flows,
            "normal_count": self.normal_count,
            "suspicious_count": self.suspicious_count,
            "malicious_count": self.malicious_count,
            "anomalous_count": self.anomalous_count,
            "critical_count": self.critical_count,
            "avg_anomaly_score": round(self.avg_anomaly_score, 6),
            "max_anomaly_score": round(self.max_anomaly_score, 6),
            "duration_ms": self.duration_ms,
            "status": self.status,
            "created_at": self.created_at.isoformat() + "Z",
        }


class DetectionResult(db.Model):
    __tablename__ = "detection_results"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_history.id", ondelete="CASCADE"), nullable=False, index=True)
    attack_id = db.Column(db.String(32), nullable=False, index=True)
    detection_timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    source_ip = db.Column(db.String(64), nullable=False, default="N/A (Flow Feature CSV)")
    destination_ip = db.Column(db.String(64), nullable=False, default="N/A (Flow Feature CSV)")
    protocol = db.Column(db.String(32), nullable=False, default="unknown", index=True)
    service = db.Column(db.String(64), nullable=False, default="other")
    attack_category = db.Column(db.String(64), nullable=False, default="Unclassified")
    anomaly_score = db.Column(db.Float, nullable=False, index=True)
    threshold_used = db.Column(db.Float, nullable=False, default=0.05)
    classifier_confidence = db.Column(db.Float, nullable=True)
    severity = db.Column(db.String(24), nullable=False, index=True)
    traffic_class = db.Column(db.String(32), nullable=False, index=True)
    detection_status = db.Column(db.String(48), nullable=False, index=True)
    ground_truth_label = db.Column(db.String(64), nullable=True)
    details_json = db.Column(db.Text, nullable=False, default="{}")

    scan = db.relationship("ScanHistory", back_populates="detections")

    def to_dict(self) -> dict:
        import json
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "attack_id": self.attack_id,
            "detection_timestamp": self.detection_timestamp.isoformat() + "Z",
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "service": self.service,
            "attack_category": self.attack_category,
            "anomaly_score": round(self.anomaly_score, 6),
            "threshold_used": round(self.threshold_used, 6),
            "classifier_confidence": round(self.classifier_confidence, 4) if self.classifier_confidence is not None else None,
            "severity": self.severity,
            "traffic_class": self.traffic_class,
            "detection_status": self.detection_status,
            "ground_truth_label": self.ground_truth_label,
            "details": json.loads(self.details_json or "{}"),
        }


class SecurityAlert(db.Model):
    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_history.id", ondelete="CASCADE"), nullable=False, index=True)
    detection_id = db.Column(db.Integer, db.ForeignKey("detection_results.id", ondelete="SET NULL"), nullable=True)
    title = db.Column(db.String(180), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(24), nullable=False, index=True)
    anomaly_score = db.Column(db.Float, nullable=False)
    attack_category = db.Column(db.String(64), nullable=False, default="Anomalous Traffic")
    source_ip = db.Column(db.String(64), nullable=False, default="N/A (Flow Feature CSV)")
    destination_ip = db.Column(db.String(64), nullable=False, default="N/A (Flow Feature CSV)")
    protocol = db.Column(db.String(32), nullable=False, default="unknown")
    is_resolved = db.Column(db.Boolean, default=False, nullable=False, index=True)
    resolved_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    resolved_at = db.Column(db.DateTime, nullable=True)
    resolution_note = db.Column(db.String(255), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    scan = db.relationship("ScanHistory", back_populates="alerts")
    resolved_by = db.relationship("User", foreign_keys=[resolved_by_id])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "detection_id": self.detection_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "anomaly_score": round(self.anomaly_score, 6),
            "attack_category": self.attack_category,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "is_resolved": self.is_resolved,
            "resolved_by": self.resolved_by.username if self.resolved_by else None,
            "resolved_at": self.resolved_at.isoformat() + "Z" if self.resolved_at else None,
            "resolution_note": self.resolution_note,
            "created_at": self.created_at.isoformat() + "Z",
        }


class Report(db.Model):
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_history.id", ondelete="CASCADE"), nullable=True, index=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    report_type = db.Column(db.String(32), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    file_path = db.Column(db.String(512), nullable=False)
    summary_json = db.Column(db.Text, nullable=False, default="{}")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    scan = db.relationship("ScanHistory", back_populates="reports")
    created_by = db.relationship("User", foreign_keys=[created_by_id])

    def to_dict(self) -> dict:
        import json
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "report_type": self.report_type,
            "title": self.title,
            "created_by": self.created_by.username if self.created_by else "system",
            "summary": json.loads(self.summary_json or "{}"),
            "created_at": self.created_at.isoformat() + "Z",
        }


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = db.Column(db.String(64), nullable=False, index=True)
    resource = db.Column(db.String(128), nullable=False)
    details = db.Column(db.String(512), nullable=False, default="")
    ip_address = db.Column(db.String(64), nullable=False, default="unknown")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    user = db.relationship("User", back_populates="audit_logs")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "username": self.user.username if self.user else "system",
            "action": self.action,
            "resource": self.resource,
            "details": self.details,
            "ip_address": self.ip_address,
            "created_at": self.created_at.isoformat() + "Z",
        }
