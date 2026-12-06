from __future__ import annotations

import base64
import hmac
import io
import logging
import secrets
from typing import Any, Callable

import qrcode
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from qrcode.image.svg import SvgPathImage
from werkzeug.exceptions import HTTPException

from securegate.config import APP_CONFIG, SECURITY_CONFIG
from securegate.database import Database
from securegate.security import (
    Passwords,
    SecureGateError,
    SecurityError,
    ValidationError,
)
from securegate.services import Services
from securegate.sessions import SessionManager, load_session, save_session


APP_SESSION_COOKIE = "SECUREGATE_PY_SID"


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="public/assets",
        static_url_path="/assets",
    )
    app.config.update(
        SECRET_KEY=str(APP_CONFIG["app_key"]),
        MAX_CONTENT_LENGTH=int(SECURITY_CONFIG["upload"]["max_bytes"]),
        SESSION_COOKIE_NAME="securegate_flashes",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )
    app.logger.setLevel(logging.INFO)

    bootstrap_db = Database()
    try:
        bootstrap_db.execute(
            """CREATE TABLE IF NOT EXISTS application_sessions (
                session_id_hash CHAR(64) NOT NULL PRIMARY KEY,
                payload MEDIUMTEXT NOT NULL,
                expires_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                KEY idx_application_sessions_expiry (expires_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"""
        )
    finally:
        bootstrap_db.close()

    @app.before_request
    def initialize_request() -> None:
        if request.endpoint == "static":
            return
        g.db = Database()
        g.sg_session = load_session(g.db, request.cookies.get(APP_SESSION_COOKIE))
        g.services = Services(g.db, g.sg_session)

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["X-XSS-Protection"] = "0"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Content-Security-Policy"] = "; ".join(
            [
                "default-src 'self'",
                "script-src 'self' https://cdn.jsdelivr.net",
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com",
                "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com data:",
                "img-src 'self' data:",
                "connect-src 'self'",
                "frame-ancestors 'none'",
                "base-uri 'self'",
                "form-action 'self'",
            ]
        )
        if SECURITY_CONFIG["session"]["enforce_https"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        manager: SessionManager | None = getattr(g, "sg_session", None)
        if manager is not None:
            save_session(manager)
            if manager.cookie_changed:
                response.set_cookie(
                    APP_SESSION_COOKIE,
                    manager.session_id,
                    httponly=True,
                    secure=bool(SECURITY_CONFIG["session"]["enforce_https"] or request.is_secure),
                    samesite="Strict",
                    path="/",
                    max_age=int(SECURITY_CONFIG["session"]["absolute_timeout"]),
                )
        return response

    @app.teardown_request
    def close_database(_error: BaseException | None) -> None:
        db: Database | None = getattr(g, "db", None)
        if db is not None:
            db.close()

    @app.errorhandler(SecureGateError)
    def handle_securegate_error(error: SecureGateError):
        return render_template(
            "error.html",
            title="Request blocked",
            error=error.safe_message,
            status=error.status_code,
        ), error.status_code

    @app.errorhandler(413)
    def handle_upload_too_large(_error):
        return render_template(
            "error.html",
            title="Upload rejected",
            error="Uploaded file exceeds maximum allowed size (5 MB).",
            status=413,
        ), 413

    @app.errorhandler(Exception)
    def handle_unexpected_error(error: Exception):
        if isinstance(error, HTTPException):
            return error
        app.logger.exception("Unhandled request error", exc_info=error)
        return render_template(
            "error.html",
            title="Unexpected error",
            error="An unexpected security or system error occurred. Please check the server log.",
            status=500,
        ), 500

    def services() -> Services:
        return g.services

    def manager() -> SessionManager:
        return g.sg_session

    def csrf_token() -> str:
        token = manager().get("_securegate_csrf_token")
        if not isinstance(token, str) or len(token) < 32:
            token = secrets.token_hex(32)
            manager().set("_securegate_csrf_token", token)
        return token

    def verify_csrf() -> None:
        expected = manager().get("_securegate_csrf_token")
        submitted = request.form.get("csrf_token")
        if not isinstance(expected, str) or not submitted or not hmac.compare_digest(expected, submitted):
            raise SecurityError("Invalid or expired CSRF security token. Please reload and try again.")

    def load_user() -> dict[str, Any] | None:
        if not manager().is_authenticated():
            return None
        user_id = manager().user_id()
        user = services().user_profile(user_id) if user_id else None
        if user is None or user["status"] != "active":
            manager().destroy()
            return None
        return user

    def require_user(allow_enrollment: bool = False) -> dict[str, Any] | Any:
        stage = manager().get("auth_stage")
        if stage == "mfa_pending":
            return redirect(url_for("mfa_verify"))
        if stage == "mfa_enroll_required":
            if not allow_enrollment:
                return redirect(url_for("security_settings", enroll_required=1))
            user_id = manager().user_id()
            enrolled_user = services().user_profile(user_id) if user_id else None
            if enrolled_user is None or enrolled_user["status"] != "active":
                manager().destroy()
                return redirect(url_for("login"))
            return enrolled_user
        user = load_user()
        if user is None:
            return redirect(url_for("login"))
        return user

    def render_app(template: str, title: str, active: str, user: dict[str, Any], **context: Any):
        permissions = set(user.get("permissions", []))
        nav_visible = {
            "dashboard", "resources", "security_settings", "architecture", "test_scenarios",
        }
        if {"user.view", "role.manage", "classification.manage"} & permissions:
            nav_visible.add("access_control")
        if {"policy.view", "policy.manage"} & permissions:
            nav_visible.add("policies")
        if "audit.view" in permissions:
            nav_visible.add("audit_logs")
        if "system.settings" in permissions:
            nav_visible.add("system_settings")
        return render_template(
            template,
            title=title,
            active=active,
            user=user,
            csrf_token=csrf_token(),
            session_data=manager().data,
            nav_visible=nav_visible,
            **context,
        )

    def require_permission(user: dict[str, Any], permission: str) -> None:
        if permission not in user.get("permissions", []):
            raise SecureGateError(f"RBAC Denied: Missing {permission} permission.", 403)

    def handle_post_error(error: Exception, fallback: str) -> Any:
        if isinstance(error, SecureGateError):
            flash(error.safe_message, "danger")
        else:
            app.logger.exception("Failed to process SecureGate form")
            flash("An unexpected security or system error occurred.", "danger")
        return redirect(fallback)

    @app.route("/")
    def index():
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    @app.route("/login.php", methods=["GET", "POST"])
    def login():
        if manager().is_authenticated():
            return redirect(url_for("dashboard"))
        error = None
        error_status = 200
        identifier = ""
        if request.method == "POST":
            identifier = request.form.get("identifier", "")
            try:
                verify_csrf()
                result = services().auth.login(
                    identifier,
                    request.form.get("password", ""),
                    {
                        "device_trusted": request.form.get("device_trusted", "1") == "1",
                        "network_type": request.form.get("network_type", "corporate"),
                    },
                )
                if result["status"] == "mfa_required":
                    return redirect(url_for("mfa_verify"))
                if result["status"] == "mfa_enroll_required":
                    flash("Your role requires MFA enrollment before access.", "warning")
                    return redirect(url_for("security_settings", enroll_required=1))
                return redirect(url_for("dashboard"))
            except SecureGateError as exc:
                error = exc.safe_message
                if isinstance(exc, SecurityError):
                    error_status = exc.status_code
            except Exception:
                app.logger.exception("Login request failed")
                error = "An unexpected security or system error occurred."
        allow_register = services().auth.setting("allow_self_registration", "0") == "1"
        return render_template(
            "login_form.html", title="Sign In", heading="SecureGate Access Portal",
            error=error, identifier=identifier, allow_register=allow_register, csrf_token=csrf_token(),
        ), error_status

    @app.route("/logout", methods=["POST"])
    @app.route("/logout.php", methods=["POST"])
    def logout():
        verify_csrf()
        services().auth.logout()
        flash("You have been signed out.", "info")
        return redirect(url_for("login"))

    @app.route("/mfa", methods=["GET", "POST"])
    @app.route("/mfa_verify.php", methods=["GET", "POST"])
    def mfa_verify():
        if manager().get("auth_stage") != "mfa_pending":
            return redirect(url_for("login"))
        error = None
        if request.method == "POST":
            try:
                verify_csrf()
                user_id = manager().user_id()
                if user_id is None:
                    return redirect(url_for("login"))
                valid = services().auth.verify_mfa(
                    user_id,
                    request.form.get("code", ""),
                    request.form.get("use_recovery") == "1",
                )
                if valid:
                    return redirect(url_for("dashboard"))
                error = "The verification code was not accepted."
            except SecureGateError as exc:
                error = exc.safe_message
        return render_template(
            "mfa_verify.html", title="Verify MFA", heading="Multi-Factor Verification",
            error=error, csrf_token=csrf_token(),
        )

    @app.route("/register", methods=["GET", "POST"])
    @app.route("/register.php", methods=["GET", "POST"])
    def register():
        enabled = services().auth.setting("allow_self_registration", "0") == "1"
        error = None
        if request.method == "POST":
            try:
                verify_csrf()
                services().auth.register(request.form)
                flash("Account created with least-privilege Guest access. You may now sign in.", "success")
                return redirect(url_for("login"))
            except SecureGateError as exc:
                error = exc.safe_message
            except Exception:
                app.logger.exception("Registration request failed")
                error = "An unexpected security or system error occurred."
        return render_template(
            "auth_misc.html", title="Register", heading="Register Account", mode="register",
            enabled=enabled, error=error, old=request.form, csrf_token=csrf_token(),
        )

    @app.route("/forgot-password", methods=["GET", "POST"])
    @app.route("/forgot_password.php", methods=["GET", "POST"])
    def forgot_password():
        error = info = reset_url = None
        if request.method == "POST":
            try:
                verify_csrf()
                token = services().auth.request_password_reset(request.form.get("email", ""))
                info = "If an active account matches that email address, a single-use reset token has been generated."
                if token and APP_CONFIG["env"] == "local":
                    reset_url = url_for("reset_password", token=token, _external=True)
            except SecureGateError as exc:
                error = exc.safe_message
        return render_template(
            "auth_misc.html", title="Password Reset Request", heading="Reset Password",
            mode="forgot", error=error, info=info, reset_url=reset_url, csrf_token=csrf_token(),
        )

    @app.route("/reset-password", methods=["GET", "POST"])
    @app.route("/reset_password.php", methods=["GET", "POST"])
    def reset_password():
        token = request.values.get("token", "")
        error = None
        if request.method == "POST":
            try:
                verify_csrf()
                password = request.form.get("password", "")
                if password != request.form.get("confirm_password", ""):
                    raise ValidationError("Password confirmation does not match.")
                services().auth.complete_password_reset(token, password)
                flash("Password reset succeeded. Prior sessions were revoked. Please sign in.", "success")
                return redirect(url_for("login"))
            except SecureGateError as exc:
                error = exc.safe_message
        return render_template(
            "auth_misc.html", title="Set New Password", heading="Choose New Password",
            mode="reset", error=error, token=token, csrf_token=csrf_token(),
        )

    @app.route("/dashboard")
    @app.route("/dashboard.php")
    def dashboard():
        user = require_user()
        if not isinstance(user, dict):
            return user
        all_resources = services().resources.list_all()
        accessible = []
        denied_count = 0
        for resource in all_resources:
            decision = services().authz.evaluate(user["id"], "read", resource, log_decision=False)
            if decision["allowed"]:
                accessible.append(resource)
            else:
                denied_count += 1
        activity = services().db.fetch_all(
            """SELECT al.*, r.title AS resource_title FROM audit_logs al LEFT JOIN resources r
               ON r.id=al.resource_id WHERE al.user_id=%s ORDER BY al.id DESC LIMIT 8""",
            (user["id"],),
        )
        alerts = services().db.fetch_all(
            """SELECT * FROM security_alerts WHERE is_resolved=0
               AND (user_id=%s OR %s=1) ORDER BY id DESC LIMIT 5""",
            (user["id"], int("alert.manage" in user["permissions"])),
        )
        return render_app(
            "dashboard.html", "Security Dashboard", "dashboard", user,
            all_resources=all_resources, accessible=accessible, denied_count=denied_count,
            activity=activity, alerts=alerts,
        )

    @app.route("/resources", methods=["GET", "POST"])
    @app.route("/resources.php", methods=["GET", "POST"])
    def resources():
        user = require_user()
        if not isinstance(user, dict):
            return user
        actor_id = int(user["id"])
        if request.method == "POST":
            try:
                verify_csrf()
                op = request.form.get("op")
                if op == "create_resource":
                    created_id = services().resources.create(actor_id, request.form, request.files.get("attachment"))
                    flash(f"Protected resource #{created_id} created successfully.", "success")
                    return redirect(url_for("resources"))
                if op == "delete_resource":
                    services().resources.delete(int(request.form.get("resource_id", "0")), actor_id)
                    flash("Resource deleted.", "info")
                    return redirect(url_for("resources"))
                if op in {"dac_grant", "dac_revoke"}:
                    resource_id = int(request.form.get("resource_id", "0"))
                    target_id = int(request.form.get("target_user_id", "0"))
                    if op == "dac_grant":
                        services().dac.grant(
                            resource_id, target_id,
                            {name: request.form.get(name) for name in (
                                "can_read", "can_write", "can_update", "can_delete", "can_download", "can_share"
                            )},
                            actor_id, services().rbac.is_super_admin(actor_id),
                        )
                        flash("Discretionary (DAC) permissions updated.", "success")
                    else:
                        services().dac.revoke(resource_id, target_id, actor_id, services().rbac.is_super_admin(actor_id))
                        flash("Discretionary access revoked.", "info")
                    return redirect(url_for("resources", share_id=resource_id))
                raise ValidationError("Unknown resource operation.")
            except Exception as exc:
                return handle_post_error(exc, url_for("resources"))

        listed = services().resources.list_all()
        for item in listed:
            item["_authz"] = services().authz.evaluate(actor_id, "read", item, log_decision=False)
            item["_can_share"] = services().dac.can_manage_shares(
                actor_id, item, services().rbac.is_super_admin(actor_id)
            )
        all_users = services().db.fetch_all(
            """SELECT u.id, u.username, u.full_name, ua.clearance_label FROM users u
               LEFT JOIN user_attributes ua ON ua.user_id=u.id WHERE u.status='active' ORDER BY u.username"""
        )
        share_id = request.args.get("share_id", type=int)
        share_resource = services().resources.find(share_id) if share_id else None
        share_acl = services().dac.acl(share_id) if share_resource else []
        return render_app(
            "resources.html", "Protected Resources & DAC Sharing", "resources", user,
            resources=listed, users=all_users, share_resource=share_resource, share_acl=share_acl,
            classifications=SECURITY_CONFIG["classifications"],
        )

    @app.route("/resource/<int:resource_id>", methods=["GET", "POST"])
    @app.route("/resource_view.php", methods=["GET", "POST"])
    def resource_view(resource_id: int | None = None):
        resource_id = resource_id or request.args.get("id", type=int) or request.form.get("resource_id", type=int)
        resource_uuid = request.args.get("uuid", "").strip()
        resource = (
            services().resources.find(int(resource_id)) if resource_id
            else services().resources.find_uuid(resource_uuid) if resource_uuid
            else None
        )
        if resource is None:
            abort(404, "Protected resource not found.")
        user_id = manager().user_id() if manager().is_authenticated() else None
        user = load_user() if user_id else None
        if request.method == "POST":
            if user is None:
                return redirect(url_for("login"))
            try:
                verify_csrf()
                services().resources.update(
                    int(resource["id"]), int(user["id"]), request.form.get("title", ""),
                    request.form.get("description", ""), request.form.get("content", ""),
                )
                flash("Resource updated after passing authorization checks.", "success")
            except Exception as exc:
                return handle_post_error(exc, url_for("resource_view", resource_id=resource["id"]))
            return redirect(url_for("resource_view", resource_id=resource["id"]))

        download = request.args.get("download") == "1"
        decision = services().authz.evaluate(user_id, "download" if download else "read", resource)
        if not decision["allowed"]:
            if download:
                return render_template(
                    "error.html", title="Access denied", error=decision["reason"], status=403,
                ), 403
            if user is None:
                return render_template(
                    "resource_denied.html", title="Access denied", resource=resource,
                    decision=decision, csrf_token=csrf_token(),
                ), 403
        elif download:
            path = services().resources.protected_file(resource)
            if path:
                return send_file(path, as_attachment=True, download_name=resource["original_filename"])
            from flask import Response
            filename = re_safe_filename(resource["title"]) + ".txt"
            return Response(
                resource.get("content") or "",
                mimetype="text/plain",
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        if user is None:
            return render_template(
                "resource_denied.html", title="Access denied", resource=resource,
                decision=decision, csrf_token=csrf_token(),
            ), 403
        return render_app(
            "resource_view.html", "Protected Resource Viewer", "resources", user,
            resource=resource, decision=decision,
        ), (200 if decision["allowed"] else 403)

    @app.route("/security-settings", methods=["GET", "POST"])
    @app.route("/security_settings.php", methods=["GET", "POST"])
    def security_settings():
        user = require_user(allow_enrollment=True)
        if not isinstance(user, dict):
            return user
        actor_id = int(user["id"])
        recovery_codes = None
        if request.method == "POST":
            try:
                verify_csrf()
                op = request.form.get("op")
                if op == "begin_mfa":
                    services().auth.begin_mfa_enrollment(actor_id)
                    flash("Scan the QR code and enter the current 6-digit code to activate MFA.", "info")
                elif op == "confirm_mfa":
                    recovery_codes = services().auth.confirm_mfa_enrollment(
                        actor_id, request.form.get("totp_code", "")
                    )
                    user = services().user_profile(actor_id) or user
                    flash("TOTP MFA is enabled. Save your recovery codes now.", "success")
                elif op == "reset_own_mfa":
                    services().auth.reset_mfa(actor_id, actor_id)
                    flash("MFA has been reset for your account.", "warning")
                elif op == "change_password":
                    new_password = request.form.get("new_password", "")
                    if new_password != request.form.get("confirm_password", ""):
                        raise ValidationError("New password confirmation does not match.")
                    services().auth.change_password(actor_id, request.form.get("current_password", ""), new_password)
                    flash("Password changed and other active sessions revoked.", "success")
                elif op == "revoke_other_sessions":
                    manager().revoke_user_sessions(actor_id, manager().session_hash)
                    services().audit.log("sessions_revoked", "auth", "revoke_sessions", "INFO", actor_id,
                                         user["username"], reason="User revoked all other active sessions.")
                    flash("All other active sessions have been terminated.", "info")
                else:
                    raise ValidationError("Unknown account security operation.")
                if recovery_codes is None:
                    return redirect(url_for("security_settings"))
            except Exception as exc:
                if isinstance(exc, SecureGateError):
                    flash(exc.safe_message, "danger")
                else:
                    app.logger.exception("Account security request failed")
                    flash("An unexpected security or system error occurred.", "danger")
                return redirect(url_for("security_settings"))

        pending_secret = str(manager().get("pending_mfa_secret", ""))
        qr_data = None
        if pending_secret:
            image = qrcode.make(
                services().totp.otp_uri(user["email"], pending_secret),
                image_factory=SvgPathImage,
                border=4,
            )
            buffer = io.BytesIO()
            image.save(buffer)
            qr_data = "data:image/svg+xml;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")
        recovery_row = services().db.fetch_one(
            "SELECT COUNT(*) AS c FROM recovery_codes WHERE user_id=%s AND is_used=0", (actor_id,)
        )
        active_sessions = services().db.fetch_all(
            """SELECT id, ip_address, user_agent, device_trusted, network_type, mfa_verified,
                      last_activity_at, expires_at FROM user_sessions
               WHERE user_id=%s AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP() ORDER BY id DESC""",
            (actor_id,),
        )
        return render_app(
            "security_settings.html", "MFA & Account Security", "security_settings", user,
            recovery_codes=recovery_codes, recovery_count=int((recovery_row or {}).get("c", 0)),
            pending_secret=pending_secret, qr_data=qr_data, active_sessions=active_sessions,
            mfa_mandatory=services().auth.is_mfa_mandatory(actor_id),
        )

    @app.route("/access-control", methods=["GET", "POST"])
    @app.route("/access_control.php", methods=["GET", "POST"])
    def access_control():
        user = require_user()
        if not isinstance(user, dict):
            return user
        if not ({"user.view", "role.manage", "classification.manage"} & set(user["permissions"])):
            raise SecureGateError("RBAC Denied: You lack permissions to view Access Control administration.", 403)
        actor_id = int(user["id"])
        if request.method == "POST":
            try:
                verify_csrf()
                op = request.form.get("op")
                if op in {"assign_role", "revoke_role", "create_role", "update_role_perms"}:
                    services().authz.authorize(actor_id, "role.manage")
                elif op in {"update_user_attrs", "reset_user_mfa"}:
                    services().authz.authorize(actor_id, "user.manage")
                elif op == "set_mac_classification":
                    services().authz.authorize(actor_id, "classification.manage")
                else:
                    raise ValidationError("Unknown access control operation.")

                if op == "assign_role":
                    services().rbac.assign_role(int(request.form["user_id"]), int(request.form["role_id"]), actor_id)
                    flash("Role assigned successfully.", "success")
                elif op == "revoke_role":
                    services().rbac.remove_role(int(request.form["user_id"]), int(request.form["role_id"]), actor_id)
                    flash("Role revoked from user.", "info")
                elif op == "create_role":
                    services().rbac.create_role(
                        request.form.get("name", ""), request.form.get("slug", ""),
                        request.form.get("description", ""), request.form.get("hierarchy_level", "10"), actor_id,
                    )
                    flash("New role created.", "success")
                elif op == "update_role_perms":
                    services().rbac.set_role_permissions(
                        int(request.form["role_id"]), request.form.getlist("perm_ids"), actor_id
                    )
                    flash("Role permissions updated.", "success")
                elif op == "update_user_attrs":
                    target = int(request.form["user_id"])
                    status = Validator.enum(request.form.get("status", "active"), ["active", "locked", "suspended", "inactive"], "account status")
                    department = Validator.sanitize_text(request.form.get("department", "General"), 60)
                    designation = Validator.sanitize_text(request.form.get("designation", "Staff"), 80)
                    employment = Validator.enum(request.form.get("employment_status", "full_time"), ["full_time", "contractor", "intern", "terminated"], "employment status")
                    clearance = Validator.int_range(request.form.get("clearance_level", "1"), 1, 5, "clearance")
                    services().db.execute(
                        """UPDATE users SET status=%s,
                           failed_login_attempts=IF(%s='active',0,failed_login_attempts),
                           locked_until=IF(%s='active',NULL,locked_until) WHERE id=%s""",
                        (status, status, status, target),
                    )
                    services().db.execute(
                        """UPDATE user_attributes SET department=%s, designation=%s, employment_status=%s
                           WHERE user_id=%s""",
                        (department, designation, employment, target),
                    )
                    services().mac.set_user_clearance(target, clearance, actor_id, True)
                    services().audit.log("user_attributes_updated", "admin", "user.manage", "GRANTED",
                                         actor_id, reason=f"Updated attributes & clearance for user ID {target}.",
                                         severity="medium")
                    flash("User attributes and clearance updated.", "success")
                elif op == "reset_user_mfa":
                    services().auth.reset_mfa(int(request.form["user_id"]), actor_id)
                    flash("Target user MFA reset.", "warning")
                elif op == "set_mac_classification":
                    services().mac.set_classification(
                        int(request.form["resource_id"]), int(request.form["classification_level"]), actor_id, True
                    )
                    flash("Mandatory resource classification updated.", "success")
                return redirect(url_for("access_control"))
            except Exception as exc:
                return handle_post_error(exc, url_for("access_control"))

        accounts = services().db.fetch_all(
            """SELECT u.*, ua.department, ua.designation, ua.clearance_level, ua.clearance_label,
                      ua.employment_status, ms.is_enabled AS mfa_enabled FROM users u
               LEFT JOIN user_attributes ua ON ua.user_id=u.id
               LEFT JOIN mfa_settings ms ON ms.user_id=u.id ORDER BY u.id"""
        )
        for account in accounts:
            account["roles"] = services().rbac.get_user_roles(int(account["id"]))
        roles = services().rbac.list_roles()
        permissions = services().rbac.list_permissions()
        for role in roles:
            role["permission_ids"] = [int(item["id"]) for item in role["permissions"]]
        resources_list = services().resources.list_all()
        return render_app(
            "access_control.html", "Access Control (RBAC, MAC & DAC)", "access_control", user,
            users=accounts, roles=roles, permissions=permissions, resources=resources_list,
            classifications=SECURITY_CONFIG["classifications"],
        )

    @app.route("/policies", methods=["GET", "POST"])
    @app.route("/policies.php", methods=["GET", "POST"])
    def policies():
        user = require_user()
        if not isinstance(user, dict):
            return user
        if not ({"policy.view", "policy.manage"} & set(user["permissions"])):
            raise SecureGateError("RBAC Denied: Missing policy.view permission.", 403)
        actor_id = int(user["id"])
        if request.method == "POST":
            try:
                verify_csrf()
                services().authz.authorize(actor_id, "policy.manage")
                op = request.form.get("op")
                if op == "create_policy":
                    categories = request.form.getlist("cond_category")
                    attributes = request.form.getlist("cond_attr")
                    operators = request.form.getlist("cond_op")
                    values = request.form.getlist("cond_val")
                    conditions = [
                        {
                            "category": categories[index],
                            "attribute_name": attributes[index],
                            "operator": operators[index] if index < len(operators) else "eq",
                            "attribute_value": values[index],
                        }
                        for index in range(min(len(categories), len(attributes), len(values)))
                        if attributes[index].strip() and values[index].strip()
                    ]
                    services().abac.create_policy(request.form, conditions, actor_id)
                    flash("ABAC policy created and activated.", "success")
                elif op == "toggle_policy":
                    services().abac.toggle_policy(
                        int(request.form["policy_id"]), request.form.get("is_active") == "1", actor_id
                    )
                    flash("Policy status updated.", "info")
                elif op == "delete_policy":
                    services().abac.delete_policy(int(request.form["policy_id"]), actor_id)
                    flash("Policy deleted.", "warning")
                else:
                    raise ValidationError("Unknown policy operation.")
                return redirect(url_for("policies"))
            except Exception as exc:
                return handle_post_error(exc, url_for("policies"))
        return render_app(
            "policies.html", "ABAC Security Policy Engine", "policies", user,
            policies=services().abac.list_policies(),
        )

    @app.route("/audit-logs", methods=["GET", "POST"])
    @app.route("/audit_logs.php", methods=["GET", "POST"])
    def audit_logs():
        user = require_user()
        if not isinstance(user, dict):
            return user
        require_permission(user, "audit.view")
        actor_id = int(user["id"])
        if request.method == "POST":
            try:
                verify_csrf()
                if request.form.get("op") != "resolve_alert":
                    raise ValidationError("Unknown audit operation.")
                services().authz.authorize(actor_id, "alert.manage")
                services().monitoring.resolve_alert(int(request.form.get("alert_id", "0")), actor_id)
                flash("Security alert marked as resolved.", "success")
                return redirect(url_for("audit_logs"))
            except Exception as exc:
                return handle_post_error(exc, url_for("audit_logs"))
        filter_keys = ("username", "category", "decision", "severity", "date_from", "date_to")
        filters = {key: request.args.get(key, "").strip() for key in filter_keys}
        return render_app(
            "audit_logs.html", "Security Audit & Monitoring Dashboard", "audit_logs", user,
            stats=services().monitoring.dashboard_stats(),
            charts=services().monitoring.chart_data(),
            logs=services().monitoring.audit_logs(filters, 150),
            alerts=services().monitoring.alerts(),
            filters=filters,
        )

    @app.route("/system-settings", methods=["GET", "POST"])
    @app.route("/system_settings.php", methods=["GET", "POST"])
    def system_settings():
        user = require_user()
        if not isinstance(user, dict):
            return user
        require_permission(user, "system.settings")
        actor_id = int(user["id"])
        if request.method == "POST":
            try:
                verify_csrf()
                services().authz.authorize(actor_id, "system.settings")
                updates = {
                    "allow_self_registration": "1" if request.form.get("allow_self_registration") else "0",
                    "require_mfa_for_admins": "1" if request.form.get("require_mfa_for_admins") else "0",
                    "require_mfa_for_sensitive": "1" if request.form.get("require_mfa_for_sensitive") else "0",
                    "max_failed_attempts": str(Validator.int_range(request.form.get("max_failed_attempts", 5), 3, 20, "max failed attempts")),
                    "lockout_seconds": str(Validator.int_range(request.form.get("lockout_seconds", 300), 30, 86400, "lockout seconds")),
                    "session_idle_timeout": str(Validator.int_range(request.form.get("session_idle_timeout", 1800), 120, 28800, "session timeout")),
                }
                for key, value in updates.items():
                    services().db.execute(
                        """INSERT INTO system_settings (setting_key, setting_value, updated_by)
                           VALUES (%s, %s, %s) ON DUPLICATE KEY UPDATE
                           setting_value=VALUES(setting_value), updated_by=VALUES(updated_by)""",
                        (key, value, actor_id),
                    )
                services().audit.log("system_settings_updated", "admin", "system.settings", "GRANTED",
                                     actor_id, user["username"],
                                     reason="Updated global authentication, MFA, and lockout policies.",
                                     severity="high")
                flash("System security settings updated.", "success")
                return redirect(url_for("system_settings"))
            except Exception as exc:
                return handle_post_error(exc, url_for("system_settings"))
        rows = services().db.fetch_all("SELECT setting_key, setting_value FROM system_settings")
        settings = {row["setting_key"]: row["setting_value"] for row in rows}
        return render_app(
            "system_settings.html", "System Security Settings", "system_settings", user,
            settings=settings,
        )

    @app.route("/architecture")
    @app.route("/architecture.php")
    def architecture():
        user = require_user()
        if not isinstance(user, dict):
            return user
        body = (
            "Six layers: application entry security, authentication and TOTP, centralized deny-by-default "
            "authorization, protected resource delivery, server-tracked sessions and CSRF protection, "
            "and audit monitoring. Authorization evaluates authentication, MFA, RBAC, ABAC, DAC, MAC, "
            "explicit denies, and security context."
        )
        return render_app("generic_page.html", "Defense-in-Depth Architecture", "architecture", user,
                          heading="Six-layer security architecture", body=body)

    @app.route("/test-scenarios", methods=["GET", "POST"])
    @app.route("/test_scenarios.php", methods=["GET", "POST"])
    def test_scenarios():
        user = require_user()
        if not isinstance(user, dict):
            return user
        results: list[dict[str, Any]] = []
        if request.method == "POST":
            verify_csrf()
            if request.form.get("op") != "run_scenarios":
                raise ValidationError("Unknown scenario operation.")
            results = run_scenarios(services())
        return render_app("test_scenarios.html", "Security Scenario Test Lab (1–10)", "test_scenarios",
                          user, results=results)

    return app


def re_safe_filename(value: str) -> str:
    import re
    safe = re.sub(r"[^a-zA-Z0-9_-]", "_", value)
    return safe or "resource"


def run_scenarios(container: Services) -> list[dict[str, Any]]:
    db, authz = container.db, container.authz
    user_rows = {
        row["username"]: row for row in db.fetch_all(
            "SELECT * FROM users WHERE username IN (%s, %s, %s, %s, %s)",
            ("researcher1", "guest1", "employee1", "mgr_ops", "superadmin"),
        )
    }
    resources = {
        int(row["id"]): row for row in db.fetch_all("SELECT * FROM resources WHERE id IN (3, 4, 5)")
    }
    results: list[dict[str, Any]] = []

    secret = container.totp.generate_secret()
    ciphertext, iv, tag = container.totp.encrypt_secret(secret)
    code = container.totp.code(secret)
    test_password_hash = Passwords.hash("DemoPass#2026")
    encrypted_ok = (
        container.totp.decrypt_secret(ciphertext, iv, tag) == secret
        and container.totp.verify(secret, code)
        and Passwords.verify(test_password_hash, "DemoPass#2026")
    )
    results.append({
        "id": 1, "description": "Password/MFA primitives generate and verify an encrypted RFC 6238 secret.",
        "decision": "VERIFIED" if encrypted_ok else "FAILED",
        "expected": "Verified password + encrypted TOTP",
        "pass": encrypted_ok,
        "reason": "TOTP and AES-256-GCM checks passed." if encrypted_ok else "TOTP verification failed.",
    })

    def evaluate(
        number: int,
        username: str | None,
        action: str,
        resource: dict[str, Any] | None,
        env: dict[str, Any],
        description: str,
        expected: str,
        assertion: Callable[[dict[str, Any]], bool],
    ) -> None:
        row = user_rows.get(username) if username else None
        result = authz.evaluate(int(row["id"]) if row else None, action, resource, env, True)
        results.append({
            "id": number, "description": description, "decision": result["decision"],
            "expected": expected, "pass": assertion(result), "reason": result["reason"],
        })

    evaluate(2, "researcher1", "read", resources.get(3),
             {"authenticated": True, "mfa_verified": True, "device_trusted": True, "network_type": "corporate"},
             "Researcher attempts access to Confidential resource.", "GRANTED",
             lambda result: bool(result["allowed"]))
    evaluate(3, "guest1", "create", {"classification_level": 1, "department": "External"},
             {"authenticated": True, "mfa_verified": False, "device_trusted": True, "network_type": "corporate"},
             "Guest attempts resource creation without the required role.", "DENIED (RBAC)",
             lambda result: not result["allowed"] and result["policy_summary"][2]["status"] == "FAIL")
    evaluate(4, "employee1", "read", resources.get(4),
             {"authenticated": True, "mfa_verified": True, "device_trusted": True, "network_type": "corporate"},
             "Employee attempts to read a Secret resource.", "DENIED (MAC No Read Up)",
             lambda result: not result["allowed"] and result["policy_summary"][5]["status"] == "FAIL")
    evaluate(5, "mgr_ops", "read", resources.get(3),
             {"authenticated": True, "mfa_verified": True, "device_trusted": True, "network_type": "corporate"},
             "Manager attempts access to a shared Confidential resource.", "GRANTED (DAC)",
             lambda result: result["allowed"] and result["policy_summary"][4]["status"] == "PASS")
    evaluate(6, "researcher1", "read", resources.get(3),
             {"authenticated": True, "mfa_verified": True, "device_trusted": False, "network_type": "corporate"},
             "ABAC evaluates a request from an untrusted device.", "DENIED (explicit ABAC deny)",
             lambda result: not result["allowed"] and result["policy_summary"][6]["status"] == "FAIL")
    evaluate(7, "superadmin", "policy.manage", None,
             {"authenticated": True, "mfa_verified": False, "device_trusted": True, "network_type": "corporate"},
             "Administrator attempts a sensitive action without verified MFA.", "DENIED (MFA required)",
             lambda result: not result["allowed"] and result["policy_summary"][1]["status"] == "FAIL")
    evaluate(8, None, "read", resources.get(5),
             {"authenticated": False, "mfa_verified": False, "device_trusted": True, "network_type": "external"},
             "Unauthenticated direct access to a Top Secret resource.", "DENIED (unauthenticated)",
             lambda result: not result["allowed"])

    db.begin()
    try:
        username = f"py_demo_lock_{secrets.token_hex(3)}"
        user_id = db.insert(
            """INSERT INTO users (username,email,full_name,password_hash,status)
               VALUES (%s,%s,'Python lockout demo','unused','active')""",
            (username, f"{username}@securegate.local"),
        )
        test_user = db.fetch_one("SELECT * FROM users WHERE id=%s", (user_id,))
        attempts = 0
        for _ in range(int(container.auth.setting("max_failed_attempts", "5"))):
            attempts = container.rate.record_failure(username, test_user)
            test_user = db.fetch_one("SELECT * FROM users WHERE id=%s", (user_id,))
        locked = bool(test_user and test_user["status"] == "locked")
        results.append({
            "id": 9, "description": "Repeated failed logins trigger a temporary account lockout.",
            "decision": "LOCKED" if locked else "NOT LOCKED", "expected": "LOCKED",
            "pass": locked,
            "reason": f"Lockout status after {attempts} failures: {locked}.",
        })
    finally:
        db.rollback()

    count = db.fetch_one("SELECT COUNT(*) AS c FROM audit_logs WHERE category='authz'")
    results.append({
        "id": 10, "description": "Authorization decisions are persisted to the audit log.",
        "decision": "LOGGED" if int((count or {}).get("c", 0)) > 0 else "EMPTY",
        "expected": "At least one authz event", "pass": int((count or {}).get("c", 0)) > 0,
        "reason": f"{int((count or {}).get('c', 0))} authorization events currently recorded.",
    })
    return results


app = create_app()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(__import__("os").getenv("SECUREGATE_PORT", "5000")),
        debug=bool(APP_CONFIG["debug"]),
    )
