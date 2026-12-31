"""The page on which a person approves a new wall display of sentinel-dashboard (see dashboard_pair.py)."""
import logging

from flask import Blueprint, g, jsonify, make_response, render_template, request, session

from .. import config, dashboard_pair, utils
from ..auth import (_ensure_csrf_token, actor, check_credentials, get_real_ip, local_account_blocked,
                    register_password_failure, requires_auth, shadows_config_account)


def create_blueprint(service):
    bp = Blueprint("dashboard", __name__)

    def _refused():
        """Only an administrator, signed in to the web, who sees everything: the display gets what the key of the
        dashboard sees, which must never be more than the approver does."""
        if not config.DASHBOARD_URL:
            return jsonify({"error": "not configured"}), 404
        if ("user" not in session or request.headers.get("X-API-Key") or g.get("api_key_id") is not None
                or g.get("client_key")):
            return jsonify({"error": "Sign in to the web interface to approve a display"}), 403
        access = getattr(g, "access", None)
        if g.get("user_role") not in ("admin", "superadmin") or (access is not None and not access.unrestricted) \
                or shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "Only an administrator without limits can approve a display"}), 403
        return None

    def _page(status=200, **more):
        lang = request.args.get("lang")
        if lang not in ("cs", "en"):
            lang = request.accept_languages.best_match(["cs", "en"]) or "en"
        r = make_response(render_template("dashboard_approve.html", lang=lang, target=config.DASHBOARD_URL,
                                          csrf=_ensure_csrf_token(), form=request.form, **more), status)
        r.headers["Cache-Control"] = "no-store"
        return r

    def _wrong_password():
        client_ip = get_real_ip()
        if utils.security.is_ip_banned(client_ip) or local_account_blocked():
            return "blocked", 429
        password = request.form.get("password")
        if password:
            role, src = check_credentials(g.username, password, allow_no_role=True)
            if role and src == g.auth_source:       # not the password of a namesake elsewhere
                return None
        register_password_failure(client_ip)
        service.log_event("auth_fail", f"Wrong password of {g.username} when approving a display from {client_ip}",
                          level=logging.WARNING)
        return "password", 403

    @bp.route("/dashboard/approve", methods=["GET", "POST"])
    @requires_auth
    def approve():
        refused = _refused()
        if refused:
            return refused
        if request.method == "GET":
            return _page()
        try:
            chosen = dashboard_pair.options(request.form)
        except dashboard_pair.Refused as e:
            return _page(400, error=str(e))
        wrong = _wrong_password()
        if wrong:
            return _page(wrong[1], error=wrong[0])
        token = dashboard_pair.sign(chosen, g.username, config.DASHBOARD_SECRET)
        service.log_event("dashboard_approve", f"'{actor()}' signed the approval of a {chosen['mode']} display "
                          f"'{chosen['name']}'", user=actor())
        # a link with a fragment: nothing is redirected to an address from the request, and no log sees the assertion
        return _page(link=f"{config.DASHBOARD_URL}/approve#{token}", chosen=chosen)

    return bp
