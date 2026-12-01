"""Dataset validation, CNN-LSTM Autoencoder inference orchestration, and alert generation."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

from flask import current_app
from werkzeug.utils import secure_filename

from app.extensions import db
from app.models.entities import Dataset, DetectionResult, ModelVersion, ScanHistory, SecurityAlert, User, utcnow
from ml.evaluation.evaluator import score_flow_dataframe
from ml.preprocessing.pipeline import find_label_column, load_flow_file


def get_active_model_version() -> ModelVersion | None:
    model = ModelVersion.query.filter_by(is_active=True).order_by(ModelVersion.created_at.desc()).first()
    if model is None:
        model = ModelVersion.query.order_by(ModelVersion.created_at.desc()).first()
    return model


def validate_and_store_dataset(
    file_storage,
    user: User,
    upload_dir: Path,
    allowed_extensions: set[str],
) -> Dataset:
    """Validate uploaded file extension, parse schema, and persist Dataset record."""
    if not file_storage or not file_storage.filename:
        raise ValueError("No file uploaded.")

    raw_name = secure_filename(file_storage.filename)
    if "." not in raw_name:
        raise ValueError("Uploaded file must have a valid extension (.csv, .arff, .parquet, .txt).")

    ext = raw_name.rsplit(".", 1)[1].lower()
    if ext not in allowed_extensions:
        raise ValueError(f"Unsupported file format '.{ext}'. Allowed: {', '.join(sorted(allowed_extensions))}.")

    upload_dir.mkdir(parents=True, exist_ok=True)
    stored_name = f"{uuid.uuid4().hex[:12]}_{raw_name}"
    dest_path = upload_dir / stored_name
    file_storage.save(dest_path)

    try:
        df = load_flow_file(dest_path)
    except Exception as exc:
        dest_path.unlink(missing_ok=True)
        raise ValueError(f"Dataset could not be parsed: {exc}") from exc

    # Verify dataset matches active model schema if one is active
    active_model = get_active_model_version()
    if active_model:
        meta_path = Path(active_model.artifact_dir) / "metadata.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            missing = [c for c in meta.get("input_columns", []) if c not in df.columns]
            if missing:
                dest_path.unlink(missing_ok=True)
                raise ValueError(
                    f"Dataset is missing {len(missing)} required columns for active model "
                    f"({active_model.version_tag}): {missing[:8]}"
                )

    label_col = find_label_column(df)
    dataset = Dataset(
        name=raw_name,
        filename=stored_name,
        storage_path=str(dest_path),
        file_format=ext,
        file_size_bytes=dest_path.stat().st_size,
        row_count=int(len(df)),
        column_count=int(len(df.columns)),
        columns_json=json.dumps([str(c) for c in df.columns]),
        has_label_column=label_col is not None,
        is_sample=False,
        status="validated",
        uploaded_by_id=user.id,
    )
    db.session.add(dataset)
    db.session.commit()
    return dataset


def register_sample_dataset(sample_path: Path, display_name: str, user_id: int | None = None) -> Dataset:
    existing = Dataset.query.filter_by(storage_path=str(sample_path), is_sample=True).first()
    if existing:
        return existing
    df = load_flow_file(sample_path)
    label_col = find_label_column(df)
    dataset = Dataset(
        name=display_name,
        filename=sample_path.name,
        storage_path=str(sample_path),
        file_format=sample_path.suffix.lstrip(".").lower() or "csv",
        file_size_bytes=sample_path.stat().st_size,
        row_count=int(len(df)),
        column_count=int(len(df.columns)),
        columns_json=json.dumps([str(c) for c in df.columns]),
        has_label_column=label_col is not None,
        is_sample=True,
        status="validated",
        uploaded_by_id=user_id,
    )
    db.session.add(dataset)
    db.session.commit()
    return dataset


def run_detection_scan(
    dataset: Dataset,
    user: User,
    source_type: str = "uploaded_dataset",
    threshold_override: float | None = None,
    max_rows_to_analyze: int = 10_000,
) -> dict[str, Any]:
    """Run real CNN-LSTM Autoencoder inference on a validated dataset and persist results."""
    model_ver = get_active_model_version()
    if model_ver is None:
        raise RuntimeError("No trained CNN-LSTM Autoencoder model is available. Train a model first.")

    start_time = time.perf_counter()
    df = load_flow_file(dataset.storage_path, max_rows=max_rows_to_analyze)
    scored = score_flow_dataframe(
        df,
        artifact_dir=model_ver.artifact_dir,
        threshold_override=threshold_override,
    )
    elapsed_ms = int((time.perf_counter() - start_time) * 1000)

    records = scored["records"]
    normal_count = sum(1 for r in records if r["traffic_class"] == "Normal")
    suspicious_count = sum(1 for r in records if r["traffic_class"] == "Suspicious")
    malicious_count = sum(1 for r in records if r["traffic_class"] == "Potential Malicious")
    anomalous_count = sum(1 for r in records if r["traffic_class"] == "Anomalous")
    critical_count = sum(1 for r in records if r["severity"] == "Critical")

    scan_uid = f"SCN-{uuid.uuid4().hex[:8].upper()}"
    scan = ScanHistory(
        scan_uid=scan_uid,
        dataset_id=dataset.id,
        model_version_id=model_ver.id,
        user_id=user.id,
        source_type=source_type,
        total_flows=len(records),
        normal_count=normal_count,
        suspicious_count=suspicious_count,
        malicious_count=malicious_count,
        anomalous_count=anomalous_count,
        critical_count=critical_count,
        avg_anomaly_score=scored["avg_anomaly_score"],
        max_anomaly_score=scored["max_anomaly_score"],
        duration_ms=elapsed_ms,
        status="completed",
    )
    db.session.add(scan)
    db.session.flush()

    now = utcnow()
    detection_objs: list[DetectionResult] = []
    for idx, rec in enumerate(records, start=1):
        det = DetectionResult(
            scan_id=scan.id,
            attack_id=f"{scan_uid}-{idx:05d}",
            detection_timestamp=now,
            source_ip=rec["source_ip"],
            destination_ip=rec["destination_ip"],
            protocol=rec["protocol"],
            service=rec["service"],
            attack_category=rec["attack_category"],
            anomaly_score=rec["anomaly_score"],
            threshold_used=rec["threshold_used"],
            classifier_confidence=rec["classifier_confidence"],
            severity=rec["severity"],
            traffic_class=rec["traffic_class"],
            detection_status=rec["detection_status"],
            ground_truth_label=rec["ground_truth_label"],
            details_json=json.dumps(rec["summary"]),
        )
        detection_objs.append(det)

    db.session.add_all(detection_objs)
    db.session.flush()

    # Generate alerts for detections exceeding threshold (Critical / High / Medium), capped at top 100 per scan
    flagged = [
        d for d in detection_objs
        if d.severity in {"Critical", "High", "Medium"}
    ]
    flagged.sort(key=lambda d: d.anomaly_score, reverse=True)
    alert_objs: list[SecurityAlert] = []
    for det in flagged[:100]:
        alert_objs.append(SecurityAlert(
            scan_id=scan.id,
            detection_id=det.id,
            title=f"{det.severity} {det.detection_status}: {det.attack_category} ({det.protocol.upper()})",
            description=(
                f"CNN-LSTM Autoencoder reconstruction MSE {det.anomaly_score:.5f} "
                f"(threshold {det.threshold_used:.5f}) on {det.protocol}/{det.service} flow."
            ),
            severity=det.severity,
            anomaly_score=det.anomaly_score,
            attack_category=det.attack_category,
            source_ip=det.source_ip,
            destination_ip=det.destination_ip,
            protocol=det.protocol,
            is_resolved=False,
        ))
    if alert_objs:
        db.session.add_all(alert_objs)

    db.session.commit()
    return {
        "scan": scan.to_dict(),
        "alerts_generated": len(alert_objs),
        "sample_detections": [d.to_dict() for d in detection_objs[:25]],
    }
