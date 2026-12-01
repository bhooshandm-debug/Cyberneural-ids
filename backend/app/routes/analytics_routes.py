"""Dashboard & Threat Analytics REST endpoints."""
from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from app.analytics.analytics_service import get_dashboard_overview, get_detailed_analytics
from app.authentication.security import is_admin, login_required

analytics_bp = Blueprint("analytics", __name__, url_prefix="/api")


@analytics_bp.get("/dashboard/overview")
@login_required
def dashboard_overview():
    owner_id = None if is_admin(g.current_user) else g.current_user.id
    return jsonify(get_dashboard_overview(owner_user_id=owner_id))


@analytics_bp.get("/analytics")
@login_required
def analytics_details():
    days = request.args.get("days", type=int)
    scan_id = request.args.get("scan_id", type=int)
    owner_id = None if is_admin(g.current_user) else g.current_user.id
    return jsonify(get_detailed_analytics(days=days, scan_id=scan_id, owner_user_id=owner_id))
