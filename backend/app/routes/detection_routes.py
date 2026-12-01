"""Hardened network traffic monitoring, threat detection, and alert API routes with IDOR protection."""
from __future__ import annotations

from pathlib import Path
from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import asc, desc, or_

from app.authentication.security import is_admin, login_required, record_audit_log, sanitize_text
from app.detection.detector_service import (
    get_active_model_version,
    register_sample_dataset,
    run_detection_scan,
    validate_and_store_dataset,
)
from app.extensions import db, limiter
from app.models.entities import Dataset, DetectionResult, ScanHistory, SecurityAlert, utcnow
from app.services.capture_service import get_capture_status

detection_bp = Blueprint("detection", __name__, url_prefix="/api")


@detection_bp.get("/monitoring/status")
@login_required
def monitoring_status():
    model = get_active_model_version()
    capture = get_capture_status()
    datasets_dir = Path(current_app.config["DATASETS_DIR"])
    samples = []
    for fname, label in (
        ("sample_traffic.csv", "Sample Unlabeled Network Flows (32 records)"),
        ("nsl_kdd_sample_200.csv", "NSL-KDD Labeled Benchmark Sample (200 records)"),
    ):
        fpath = datasets_dir / fname
        if fpath.exists():
            samples.append({"key": fname, "label": label, "size_bytes": fpath.stat().st_size})
    return jsonify({
        "active_model": model.to_dict() if model else None,
        "capture": capture,
        "samples": samples,
    })


@detection_bp.get("/monitoring/datasets")
@login_required
def list_datasets():
    query = Dataset.query
    if not is_admin(g.current_user):
        query = query.filter(
            or_(Dataset.uploaded_by_id == g.current_user.id, Dataset.is_sample.is_(True))
        )
    items = query.order_by(Dataset.created_at.desc()).limit(50).all()
    return jsonify({"items": [d.to_dict() for d in items]})


@detection_bp.post("/monitoring/upload")
@login_required
@limiter.limit("20 per hour")
def upload_dataset():
    file = request.files.get("file")
    try:
        dataset = validate_and_store_dataset(
            file_storage=file,
            user=g.current_user,
            upload_dir=Path(current_app.config["UPLOAD_DIR"]),
            allowed_extensions=set(current_app.config["ALLOWED_EXTENSIONS"]),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    record_audit_log(
        g.current_user.id,
        "DATASET_UPLOAD",
        f"dataset:{dataset.id}",
        f"Uploaded {dataset.name} ({dataset.row_count} rows)",
    )
    return jsonify({"dataset": dataset.to_dict()}), 201


@detection_bp.post("/monitoring/analyze")
@login_required
@limiter.limit("30 per hour")
def analyze_dataset():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    dataset_id = payload.get("dataset_id")
    sample_key = payload.get("sample_key")
    threshold_override = payload.get("threshold")

    if threshold_override is not None:
        try:
            threshold_override = float(threshold_override)
            if threshold_override <= 0 or threshold_override > 1000:
                return jsonify({"error": "Threshold must be between 0 and 1000."}), 400
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid threshold value."}), 400

    source_type = "uploaded_dataset"
    if sample_key:
        clean_key = sanitize_text(sample_key, 100, escape_html=False)
        datasets_root = Path(current_app.config["DATASETS_DIR"]).resolve()
        sample_path = (datasets_root / clean_key).resolve()
        if not sample_path.is_relative_to(datasets_root) or not sample_path.is_file():
            return jsonify({"error": "Requested sample dataset not found."}), 404
        dataset = register_sample_dataset(sample_path, sample_path.name, g.current_user.id)
        source_type = "sample_dataset"
    elif dataset_id is not None:
        try:
            ds_id = int(dataset_id)
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid dataset_id."}), 400
        dataset = db.session.get(Dataset, ds_id)
        if not dataset:
            return jsonify({"error": "Dataset not found."}), 404
        if not is_admin(g.current_user) and not dataset.is_sample and dataset.uploaded_by_id != g.current_user.id:
            return jsonify({"error": "Access denied to another user's dataset."}), 403
        if not Path(dataset.storage_path).exists():
            return jsonify({"error": "Dataset file is missing from storage."}), 404
    else:
        return jsonify({"error": "Provide either dataset_id or sample_key."}), 400

    try:
        result = run_detection_scan(
            dataset=dataset,
            user=g.current_user,
            source_type=source_type,
            threshold_override=threshold_override,
        )
    except (ValueError, RuntimeError) as exc:
        return jsonify({"error": str(exc)}), 400

    record_audit_log(
        g.current_user.id,
        "TRAFFIC_SCAN",
        f"scan:{result['scan']['scan_uid']}",
        f"Analyzed {result['scan']['total_flows']} flows ({result['alerts_generated']} alerts)",
    )
    return jsonify(result)


@detection_bp.get("/threats")
@login_required
def list_threats():
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(5, request.args.get("per_page", 20, type=int)))
    severity = sanitize_text(request.args.get("severity", ""), 24, escape_html=False)
    status = sanitize_text(request.args.get("status", ""), 48, escape_html=False)
    traffic_class = sanitize_text(request.args.get("traffic_class", ""), 32, escape_html=False)
    protocol = sanitize_text(request.args.get("protocol", ""), 32, escape_html=False)
    search = sanitize_text(request.args.get("search", ""), 100, escape_html=False)
    scan_id = request.args.get("scan_id", type=int)
    sort_by = request.args.get("sort_by", "anomaly_score")
    sort_dir = request.args.get("sort_dir", "desc")

    query = DetectionResult.query.join(ScanHistory, DetectionResult.scan_id == ScanHistory.id)
    scan_list_query = ScanHistory.query
    if not is_admin(g.current_user):
        query = query.filter(ScanHistory.user_id == g.current_user.id)
        scan_list_query = scan_list_query.filter(ScanHistory.user_id == g.current_user.id)

    if scan_id:
        query = query.filter(DetectionResult.scan_id == scan_id)
    if severity and severity != "All":
        query = query.filter(DetectionResult.severity == severity)
    if status and status != "All":
        query = query.filter(DetectionResult.detection_status == status)
    if traffic_class and traffic_class != "All":
        query = query.filter(DetectionResult.traffic_class == traffic_class)
    if protocol and protocol != "All":
        query = query.filter(db.func.lower(DetectionResult.protocol) == protocol.lower())
    if search:
        like = f"%{search}%"
        query = query.filter(
            or_(
                DetectionResult.attack_id.ilike(like),
                DetectionResult.source_ip.ilike(like),
                DetectionResult.destination_ip.ilike(like),
                DetectionResult.attack_category.ilike(like),
                DetectionResult.protocol.ilike(like),
                DetectionResult.service.ilike(like),
            )
        )

    sort_map = {
        "anomaly_score": DetectionResult.anomaly_score,
        "detection_timestamp": DetectionResult.detection_timestamp,
        "severity": DetectionResult.severity,
        "protocol": DetectionResult.protocol,
        "attack_id": DetectionResult.attack_id,
    }
    sort_col = sort_map.get(sort_by, DetectionResult.anomaly_score)
    query = query.order_by(asc(sort_col) if sort_dir == "asc" else desc(sort_col))

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    scans = scan_list_query.order_by(ScanHistory.created_at.desc()).limit(25).all()
    return jsonify({
        "items": [d.to_dict() for d in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
        "per_page": per_page,
        "scans": [{"id": s.id, "scan_uid": s.scan_uid, "created_at": s.created_at.isoformat() + "Z"} for s in scans],
    })


@detection_bp.get("/alerts")
@login_required
def list_alerts():
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(5, request.args.get("per_page", 20, type=int)))
    severity = sanitize_text(request.args.get("severity", ""), 24, escape_html=False)
    resolved_param = request.args.get("resolved", "false").strip().lower()
    search = sanitize_text(request.args.get("search", ""), 100, escape_html=False)

    base_query = SecurityAlert.query.join(ScanHistory, SecurityAlert.scan_id == ScanHistory.id)
    if not is_admin(g.current_user):
        base_query = base_query.filter(ScanHistory.user_id == g.current_user.id)

    query = base_query
    if resolved_param in {"true", "false"}:
        query = query.filter(SecurityAlert.is_resolved == (resolved_param == "true"))
    if severity and severity != "All":
        query = query.filter(SecurityAlert.severity == severity)
    if search:
        like = f"%{search}%"
        query = query.filter(
            or_(
                SecurityAlert.title.ilike(like),
                SecurityAlert.description.ilike(like),
                SecurityAlert.attack_category.ilike(like),
                SecurityAlert.protocol.ilike(like),
            )
        )

    pagination = query.order_by(SecurityAlert.created_at.desc(), SecurityAlert.anomaly_score.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    unresolved_total = base_query.filter(SecurityAlert.is_resolved.is_(False)).count()
    critical_unresolved = base_query.filter(
        SecurityAlert.is_resolved.is_(False),
        SecurityAlert.severity == "Critical",
    ).count()

    return jsonify({
        "items": [a.to_dict() for a in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
        "unresolved_count": unresolved_total,
        "critical_unresolved_count": critical_unresolved,
    })


@detection_bp.patch("/alerts/<int:alert_id>/resolve")
@login_required
def resolve_alert(alert_id: int):
    alert = db.session.get(SecurityAlert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found."}), 404
    if not is_admin(g.current_user) and (not alert.scan or alert.scan.user_id != g.current_user.id):
        return jsonify({"error": "Access denied to another user's security alert."}), 403

    payload = request.get_json(silent=True) or {}
    note = sanitize_text(payload.get("note", "Reviewed and resolved by analyst"), 255, escape_html=True)
    alert.is_resolved = True
    alert.resolved_by_id = g.current_user.id
    alert.resolved_at = utcnow()
    alert.resolution_note = note or "Reviewed and resolved"
    db.session.commit()
    record_audit_log(g.current_user.id, "ALERT_RESOLVE", f"alert:{alert.id}", alert.resolution_note)
    return jsonify({"alert": alert.to_dict()})


@detection_bp.post("/alerts/resolve-all")
@login_required
def resolve_all_alerts():
    payload = request.get_json(silent=True) or {}
    severity = sanitize_text(payload.get("severity", ""), 24, escape_html=False)
    query = SecurityAlert.query.join(ScanHistory, SecurityAlert.scan_id == ScanHistory.id).filter(
        SecurityAlert.is_resolved.is_(False)
    )
    if not is_admin(g.current_user):
        query = query.filter(ScanHistory.user_id == g.current_user.id)
    if severity and severity != "All":
        query = query.filter(SecurityAlert.severity == severity)
    alerts = query.all()
    now = utcnow()
    for alert in alerts:
        alert.is_resolved = True
        alert.resolved_by_id = g.current_user.id
        alert.resolved_at = now
        alert.resolution_note = "Bulk resolved"
    db.session.commit()
    record_audit_log(g.current_user.id, "ALERT_BULK_RESOLVE", "alerts", f"Resolved {len(alerts)} alerts")
    return jsonify({"resolved_count": len(alerts)})
