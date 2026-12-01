"""Real database-backed analytics & dashboard aggregation service scoped by user authorization."""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import func

from app.detection.detector_service import get_active_model_version
from app.extensions import db
from app.models.entities import DetectionResult, ScanHistory, SecurityAlert, utcnow
from app.services.capture_service import get_capture_status


def get_dashboard_overview(owner_user_id: int | None = None) -> dict[str, Any]:
    """Compute main cybersecurity dashboard metrics strictly from database records."""
    scan_filter = [ScanHistory.user_id == owner_user_id] if owner_user_id is not None else []

    totals_q = db.session.query(
        func.coalesce(func.sum(ScanHistory.total_flows), 0),
        func.coalesce(func.sum(ScanHistory.normal_count), 0),
        func.coalesce(func.sum(ScanHistory.suspicious_count), 0),
        func.coalesce(func.sum(ScanHistory.malicious_count), 0),
        func.coalesce(func.sum(ScanHistory.anomalous_count), 0),
        func.coalesce(func.sum(ScanHistory.critical_count), 0),
    )
    if scan_filter:
        totals_q = totals_q.filter(*scan_filter)
    totals = totals_q.one()

    total_flows = int(totals[0])
    normal_count = int(totals[1])
    suspicious_count = int(totals[2])
    malicious_count = int(totals[3])
    anomalous_count = int(totals[4])
    critical_count = int(totals[5])
    total_threats = malicious_count + anomalous_count

    normal_pct = round((normal_count / total_flows) * 100, 2) if total_flows else 0.0
    suspicious_pct = round((suspicious_count / total_flows) * 100, 2) if total_flows else 0.0
    threat_pct = round((total_threats / total_flows) * 100, 2) if total_flows else 0.0

    alert_q = SecurityAlert.query.join(ScanHistory, SecurityAlert.scan_id == ScanHistory.id)
    if scan_filter:
        alert_q = alert_q.filter(*scan_filter)
    recent_alerts = alert_q.order_by(SecurityAlert.created_at.desc()).limit(8).all()
    unresolved_alerts = alert_q.filter(SecurityAlert.is_resolved.is_(False)).count()

    det_q = DetectionResult.query.join(ScanHistory, DetectionResult.scan_id == ScanHistory.id)
    if scan_filter:
        det_q = det_q.filter(*scan_filter)

    cat_rows = (
        det_q.with_entities(DetectionResult.attack_category, func.count(DetectionResult.id))
        .group_by(DetectionResult.attack_category)
        .order_by(func.count(DetectionResult.id).desc())
        .limit(8)
        .all()
    )
    attack_distribution = [{"name": row[0], "count": int(row[1])} for row in cat_rows]

    sev_order = ["Critical", "High", "Medium", "Low", "Normal"]
    sev_rows = dict(
        det_q.with_entities(DetectionResult.severity, func.count(DetectionResult.id))
        .group_by(DetectionResult.severity)
        .all()
    )
    severity_distribution = [
        {"severity": sev, "count": int(sev_rows.get(sev, 0))}
        for sev in sev_order
    ]

    scan_q = ScanHistory.query
    if scan_filter:
        scan_q = scan_q.filter(*scan_filter)
    scans = scan_q.order_by(ScanHistory.created_at.asc()).limit(30).all()
    traffic_timeline = [
        {
            "label": s.scan_uid,
            "timestamp": s.created_at.strftime("%m-%d %H:%M"),
            "normal": s.normal_count,
            "suspicious": s.suspicious_count,
            "threats": s.malicious_count + s.anomalous_count,
            "total": s.total_flows,
            "avg_score": round(s.avg_anomaly_score, 5),
        }
        for s in scans
    ]

    daily_map: dict[str, dict[str, int]] = defaultdict(lambda: {"normal": 0, "attacks": 0, "suspicious": 0})
    weekly_map: dict[str, dict[str, int]] = defaultdict(lambda: {"normal": 0, "attacks": 0, "suspicious": 0})
    for s in scans:
        day_key = s.created_at.strftime("%Y-%m-%d")
        week_key = f"{s.created_at.isocalendar().year}-W{s.created_at.isocalendar().week:02d}"
        daily_map[day_key]["normal"] += s.normal_count
        daily_map[day_key]["suspicious"] += s.suspicious_count
        daily_map[day_key]["attacks"] += s.malicious_count + s.anomalous_count
        weekly_map[week_key]["normal"] += s.normal_count
        weekly_map[week_key]["suspicious"] += s.suspicious_count
        weekly_map[week_key]["attacks"] += s.malicious_count + s.anomalous_count

    daily_stats = [{"period": k, **v} for k, v in sorted(daily_map.items())[-14:]]
    weekly_stats = [{"period": k, **v} for k, v in sorted(weekly_map.items())[-8:]]

    active_model = get_active_model_version()
    capture = get_capture_status()

    return {
        "kpis": {
            "total_packets_analyzed": total_flows,
            "total_attacks_detected": total_threats,
            "normal_percentage": normal_pct,
            "suspicious_percentage": suspicious_pct,
            "threat_percentage": threat_pct,
            "critical_threats": critical_count,
            "unresolved_alerts": unresolved_alerts,
            "total_scans": len(scans),
        },
        "monitoring_status": capture,
        "active_model": active_model.to_dict() if active_model else None,
        "recent_alerts": [a.to_dict() for a in recent_alerts],
        "attack_distribution": attack_distribution,
        "severity_distribution": severity_distribution,
        "traffic_timeline": traffic_timeline,
        "daily_stats": daily_stats,
        "weekly_stats": weekly_stats,
    }


def get_detailed_analytics(
    days: int | None = None,
    scan_id: int | None = None,
    owner_user_id: int | None = None,
) -> dict[str, Any]:
    """Build detailed analytics with optional date window, scan filter, and user ownership scope."""
    det_query = DetectionResult.query.join(ScanHistory, DetectionResult.scan_id == ScanHistory.id)
    scan_query = ScanHistory.query
    avail_query = ScanHistory.query

    if owner_user_id is not None:
        det_query = det_query.filter(ScanHistory.user_id == owner_user_id)
        scan_query = scan_query.filter(ScanHistory.user_id == owner_user_id)
        avail_query = avail_query.filter(ScanHistory.user_id == owner_user_id)

    if days is not None and days > 0:
        cutoff = utcnow() - timedelta(days=days)
        det_query = det_query.filter(DetectionResult.detection_timestamp >= cutoff)
        scan_query = scan_query.filter(ScanHistory.created_at >= cutoff)
    if scan_id:
        det_query = det_query.filter(DetectionResult.scan_id == scan_id)
        scan_query = scan_query.filter(ScanHistory.id == scan_id)

    scans = scan_query.order_by(ScanHistory.created_at.asc()).all()
    trend_series = [
        {
            "scan_uid": s.scan_uid,
            "date": s.created_at.strftime("%Y-%m-%d %H:%M"),
            "total_flows": s.total_flows,
            "normal": s.normal_count,
            "suspicious": s.suspicious_count,
            "anomalous": s.anomalous_count,
            "malicious": s.malicious_count,
            "avg_anomaly_score": round(s.avg_anomaly_score, 5),
        }
        for s in scans
    ]

    proto_rows = (
        det_query.with_entities(DetectionResult.protocol, func.count(DetectionResult.id))
        .group_by(DetectionResult.protocol)
        .order_by(func.count(DetectionResult.id).desc())
        .limit(10)
        .all()
    )
    protocol_distribution = [{"protocol": str(r[0]).upper(), "count": int(r[1])} for r in proto_rows]

    src_rows = (
        det_query.with_entities(DetectionResult.source_ip, func.count(DetectionResult.id))
        .group_by(DetectionResult.source_ip)
        .order_by(func.count(DetectionResult.id).desc())
        .limit(10)
        .all()
    )
    dst_rows = (
        det_query.with_entities(DetectionResult.destination_ip, func.count(DetectionResult.id))
        .group_by(DetectionResult.destination_ip)
        .order_by(func.count(DetectionResult.id).desc())
        .limit(10)
        .all()
    )
    service_rows = (
        det_query.with_entities(DetectionResult.service, func.count(DetectionResult.id))
        .group_by(DetectionResult.service)
        .order_by(func.count(DetectionResult.id).desc())
        .limit(10)
        .all()
    )

    sev_rows = (
        det_query.with_entities(DetectionResult.severity, func.count(DetectionResult.id))
        .group_by(DetectionResult.severity)
        .all()
    )
    sev_map = {r[0]: int(r[1]) for r in sev_rows}
    severity_comparison = [
        {"severity": s, "count": sev_map.get(s, 0)}
        for s in ("Critical", "High", "Medium", "Low", "Normal")
    ]

    scores = [float(r[0]) for r in det_query.with_entities(DetectionResult.anomaly_score).limit(5000).all()]
    score_histogram = []
    if scores:
        import numpy as np
        arr = np.asarray(scores, dtype=np.float64)
        hi = max(float(np.quantile(arr, 0.98)), float(arr.min()) + 1e-4)
        bins = np.linspace(0.0, hi * 1.1, 16)
        for i in range(len(bins) - 1):
            b0, b1 = float(bins[i]), float(bins[i + 1])
            cnt = int(((arr >= b0) & (arr <= b1 if i == len(bins) - 2 else arr < b1)).sum())
            score_histogram.append({"range": f"{b0:.3f}", "count": cnt})

    active_model = get_active_model_version()
    model_metrics = {}
    if active_model:
        meta_path = Path(active_model.artifact_dir) / "metrics.json"
        if meta_path.exists():
            model_metrics = json.loads(meta_path.read_text(encoding="utf-8"))
        else:
            model_metrics = json.loads(active_model.metrics_json or "{}")

    return {
        "trends": trend_series,
        "protocol_distribution": protocol_distribution,
        "source_ip_analysis": [{"ip": r[0], "count": int(r[1])} for r in src_rows],
        "destination_ip_analysis": [{"ip": r[0], "count": int(r[1])} for r in dst_rows],
        "service_analysis": [{"service": r[0], "count": int(r[1])} for r in service_rows],
        "severity_comparison": severity_comparison,
        "anomaly_score_distribution": score_histogram,
        "model_performance": model_metrics,
        "active_model": active_model.to_dict() if active_model else None,
        "available_scans": [
            {"id": s.id, "scan_uid": s.scan_uid, "created_at": s.created_at.isoformat() + "Z"}
            for s in avail_query.order_by(ScanHistory.created_at.desc()).limit(30).all()
        ],
    }
