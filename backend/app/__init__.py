"""Hardened Flask application factory with CSRF, strict CORS, security headers, and safe error handling."""
from __future__ import annotations

from pathlib import Path
from flask import Flask, jsonify, request, send_from_directory

from config import Config
from app.admin.admin_routes import admin_bp
from app.authentication.security import verify_csrf_request
from app.db_init import initialize_database
from app.extensions import cors, db, limiter
from app.routes.analytics_routes import analytics_bp
from app.routes.auth_routes import auth_bp
from app.routes.detection_routes import detection_bp
from app.routes.report_routes import reports_bp


def create_app(config_object: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)

    for folder in (
        app.config["UPLOAD_DIR"],
        app.config["REPORTS_DIR"],
        app.config["DATASETS_DIR"],
        app.config["SAVED_MODELS_DIR"],
    ):
        Path(folder).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    cors.init_app(
        app,
        supports_credentials=True,
        origins=app.config["CORS_ORIGINS"],
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )
    limiter.init_app(app)

    @app.before_request
    def enforce_csrf():
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.path.startswith("/api/"):
            if not verify_csrf_request():
                return jsonify({"error": "Invalid or missing CSRF token or untrusted origin."}), 403
        return None

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-XSS-Protection", "1; mode=block")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    app.register_blueprint(auth_bp)
    app.register_blueprint(detection_bp)
    app.register_blueprint(analytics_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(admin_bp)

    @app.get("/api/health")
    def public_health():
        return jsonify({"status": "ok", "service": app.config["APP_NAME"], "version": app.config["APP_VERSION"]})

    @app.errorhandler(400)
    def bad_request(_err):
        return jsonify({"error": "Bad request."}), 400

    @app.errorhandler(413)
    def payload_too_large(_err):
        return jsonify({"error": f"Uploaded file exceeds {app.config['MAX_UPLOAD_MB']} MB limit."}), 413

    @app.errorhandler(429)
    def rate_limited(_err):
        return jsonify({"error": "Too many requests. Please slow down and try again shortly."}), 429

    @app.errorhandler(500)
    def internal_error(_err):
        db.session.rollback()
        return jsonify({"error": "An unexpected internal server error occurred."}), 500

    @app.errorhandler(404)
    def not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found."}), 404
        dist = Path(app.config["FRONTEND_DIST_DIR"])
        if (dist / "index.html").is_file():
            return send_from_directory(dist, "index.html")
        return jsonify({"error": "Not found."}), 404

    @app.route("/", defaults={"path": ""})
    @app.route("/<path:path>")
    def serve_frontend(path: str):
        dist = Path(app.config["FRONTEND_DIST_DIR"])
        if not dist.is_dir():
            return jsonify({"service": app.config["APP_NAME"], "status": "api_ready"}), 200
        candidate = (dist / path).resolve()
        if path and candidate.is_relative_to(dist.resolve()) and candidate.is_file():
            return send_from_directory(dist, path)
        return send_from_directory(dist, "index.html")

    with app.app_context():
        initialize_database()

    return app
