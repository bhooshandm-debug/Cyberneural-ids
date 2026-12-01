"""Report generation, CSV/model exports, and scan comparison routes with ownership checks."""
from __future__ import annotations

import json
from pathlib import Path
from flask import Blueprint, Response, current_app, g, jsonify, request, send_file

from app.authentication.security import is_admin, login_required, record_audit_log
from app.extensions import db, limiter
from app.models.entities import Report, ScanHistory
from app.reports.report_service import (
    export_detections_csv,
    generate_pdf_security_report,
    get_model_evaluation_payload,
)

reports_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


@reports_bp.get("")
@login_required
def list_reports():
    rep_q = Report.query
    scan_q = ScanHistory.query
    if not is_admin(g.current_user):
        rep_q = rep_q.filter(Report.created_by_id == g.current_user.id)
        scan_q = scan_q.filter(ScanHistory.user_id == g.current_user.id)
    reports = rep_q.order_by(Report.created_at.desc()).limit(50).all()
    scans = scan_q.order_by(ScanHistory.created_at.desc()).limit(50).all()
    return jsonify({
        "reports": [r.to_dict() for r in reports],
        "scans": [s.to_dict() for s in scans],
    })


@reports_bp.post("/generate")
@login_required
@limiter.limit("30 per hour")
def create_report():
    payload = request.get_json(silent=True) or {}
    scan_id = payload.get("scan_id")
    if scan_id:
        scan = db.session.get(ScanHistory, int(scan_id))
    else:
        q = ScanHistory.query
        if not is_admin(g.current_user):
            q = q.filter(ScanHistory.user_id == g.current_user.id)
        scan = q.order_by(ScanHistory.created_at.desc()).first()
    if not scan:
        return jsonify({"error": "No completed scan found to generate a report."}), 404
    if not is_admin(g.current_user) and scan.user_id != g.current_user.id:
        return jsonify({"error": "Access denied to another user's scan."}), 403

    report = generate_pdf_security_report(
        scan=scan,
        user=g.current_user,
        reports_dir=Path(current_app.config["REPORTS_DIR"]),
    )
    record_audit_log(g.current_user.id, "REPORT_GENERATE", f"report:{report.id}", report.title)
    return jsonify({"report": report.to_dict()}), 201


@reports_bp.get("/<int:report_id>/download")
@login_required
def download_report(report_id: int):
    report = db.session.get(Report, report_id)
    if not report:
        return jsonify({"error": "Report not found."}), 404
    if not is_admin(g.current_user) and report.created_by_id != g.current_user.id:
        return jsonify({"error": "Access denied to another user's report."}), 403
    reports_root = Path(current_app.config["REPORTS_DIR"]).resolve()
    fpath = Path(report.file_path).resolve()
    if not fpath.is_relative_to(reports_root) or not fpath.is_file():
        return jsonify({"error": "Report file missing on disk."}), 404
    return send_file(fpath, as_attachment=True, download_name=fpath.name, mimetype="application/pdf")


@reports_bp.get("/export/csv")
@login_required
def export_csv():
    scan_id = request.args.get("scan_id", type=int)
    if scan_id:
        scan = db.session.get(ScanHistory, scan_id)
    else:
        q = ScanHistory.query
        if not is_admin(g.current_user):
            q = q.filter(ScanHistory.user_id == g.current_user.id)
        scan = q.order_by(ScanHistory.created_at.desc()).first()
    if not scan:
        return jsonify({"error": "No scan available for CSV export."}), 404
    if not is_admin(g.current_user) and scan.user_id != g.current_user.id:
        return jsonify({"error": "Access denied to another user's scan."}), 403
    csv_text = export_detections_csv(scan)
    record_audit_log(g.current_user.id, "REPORT_EXPORT_CSV", f"scan:{scan.scan_uid}", "Exported CSV detections")
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=CyberNeural_{scan.scan_uid}_detections.csv"},
    )


@reports_bp.get("/export/model-evaluation")
@login_required
def export_model_eval():
    payload = get_model_evaluation_payload()
    if not payload:
        return jsonify({"error": "No trained model evaluation available."}), 404
    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=CyberNeural_Model_Evaluation.json"},
    )


@reports_bp.get("/compare")
@login_required
def compare_scans():
    scan_a_id = request.args.get("scan_a", type=int)
    scan_b_id = request.args.get("scan_b", type=int)
    if not scan_a_id or not scan_b_id:
        return jsonify({"error": "Provide scan_a and scan_b query parameters."}), 400
    scan_a = db.session.get(ScanHistory, scan_a_id)
    scan_b = db.session.get(ScanHistory, scan_b_id)
    if not scan_a or not scan_b:
        return jsonify({"error": "One or both selected scans were not found."}), 404
    if not is_admin(g.current_user) and (
        scan_a.user_id != g.current_user.id or scan_b.user_id != g.current_user.id
    ):
        return jsonify({"error": "Access denied to compare another user's scan."}), 403
    return jsonify({
        "scan_a": scan_a.to_dict(),
        "scan_b": scan_b.to_dict(),
        "delta": {
            "total_flows": scan_b.total_flows - scan_a.total_flows,
            "threats": (scan_b.malicious_count + scan_b.anomalous_count) - (scan_a.malicious_count + scan_a.anomalous_count),
            "critical": scan_b.critical_count - scan_a.critical_count,
            "avg_anomaly_score": round(scan_b.avg_anomaly_score - scan_a.avg_anomaly_score, 6),
        },
    })
