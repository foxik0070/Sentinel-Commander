"""Wall displays of sentinel-dashboard: a new dashboard gets its Sentinel (dashboard_link.py, dashboard_find.py) and a
further screen is approved (dashboard_pair.py)."""
import hashlib
import logging
import ssl

from flask import Blueprint, g, jsonify, make_response, render_template, request, session

from .. import audit, config, dashboard_find, dashboard_link, dashboard_pair, display_settings, state, utils
from ..auth import (_ensure_csrf_token, actor, check_credentials, get_real_ip, local_account_blocked,
                    register_password_failure, requires_auth, shadows_config_account)


def create_blueprint(service):
    bp = Blueprint("dashboard", __name__)

    def _refused():
        """Only an administrator, signed in to the web (or signing with a phone, where phone_keys.ROUTES says so), who
        sees everything: the display gets what the key of the dashboard sees, never more than the approver does."""
        if (("user" not in session and not g.get("phone_signed")) or request.headers.get("X-API-Key") or g.get("api_key_id") is not None
                or g.get("client_key")):
            return jsonify({"error": "Sign in to the web interface to approve a display"}), 403
        access = getattr(g, "access", None)
        if g.get("user_role") not in ("admin", "superadmin") or (access is not None and not access.unrestricted) \
                or shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "Only an administrator without limits can approve a display"}), 403
        return None

    def _lang():
        # the language of the web interface (its cookie) goes before that of the browser: a Czech interface in an English
        # browser otherwise made an English display
        for lang in (request.args.get("lang"), request.cookies.get("sentinel_lang")):
            if lang in ("cs", "en"):
                return lang
        return request.accept_languages.best_match(["cs", "en"]) or "en"

    def _render(template, status=200, **more):
        r = make_response(render_template(template, lang=_lang(), csrf=_ensure_csrf_token(), **more), status)
        r.headers["Cache-Control"] = "no-store"
        return r

    def _own_fingerprint():
        """Of the certificate this server itself speaks TLS with: a dashboard pins it when nobody vouches for it."""
        try:
            if config.HTTPS_ENABLED and config.HTTPS_CERT_FILE:
                with open(config.HTTPS_CERT_FILE, encoding="ascii") as f:
                    pem = f.read().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
                return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[pem.index("-----BEGIN"):])).hexdigest()
        except (OSError, ValueError):
            pass
        return ""

    def _wrong_password(password=None):
        client_ip = get_real_ip()
        if utils.security.is_ip_banned(client_ip) or local_account_blocked():
            return "blocked", 429
        password = password or request.form.get("password")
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
        targets = dashboard_link.targets()
        if not targets:
            return jsonify({"error": "not configured"}), 404
        refused = _refused()
        if refused:
            return refused
        chosen_id = request.form.get("target", targets[0][0])
        url, secret = next(((u, s) for i, u, s in targets if i == chosen_id), ("", ""))

        def _page(status=200, **more):
            return _render("dashboard_approve.html", status, targets=targets, target=url, form=request.form, **more)

        if request.method == "GET":
            return _page()
        if not url:
            return _page(400, error="target")
        try:
            chosen = dashboard_pair.options(request.form)
        except dashboard_pair.Refused as e:
            return _page(400, error=str(e))
        wrong = _wrong_password()
        if wrong:
            return _page(wrong[1], error=wrong[0])
        token = dashboard_pair.sign(chosen, g.username, secret)
        service.log_event("dashboard_approve", f"'{actor()}' signed the approval of a {chosen['mode']} display "
                          f"'{chosen['name']}'", user=actor())
        # a link with a fragment: nothing is redirected to an address from the request, and no log sees the assertion
        return _page(link=f"{url}/approve#{token}", chosen=chosen)

    # ── settings of the displays ───────────────────────────────────────────
    @bp.route("/api/dashboard/displays", methods=["GET"])
    @requires_auth
    def displays():
        refused = _refused()
        if refused:
            return refused
        superadmin = g.user_role == "superadmin"
        return jsonify({"displays": [{**d, "removable": superadmin or d["owner"] == g.username}      # as the key itself
                                     for d in display_settings.listing()]})

    @bp.route("/api/dashboard/displays/<int:key_id>", methods=["PUT"])
    @requires_auth
    def display_save(key_id):
        refused = _refused()
        if refused:
            return refused
        data = request.get_json(silent=True)
        # as with removing its key: the one who approved it, or a superadmin
        shown = next((d for d in display_settings.listing() if d["id"] == key_id), None)
        if not shown:
            return jsonify({"error": "Not found"}), 404
        if g.user_role != "superadmin" and shown["owner"] != g.username:
            return jsonify({"error": "Only its owner or a superadmin can change this display"}), 403
        try:
            saved = display_settings.save(key_id, data)
        except ValueError as e:
            return jsonify({"error": f"bad value: {e}"}), 400
        if not saved:
            return jsonify({"error": "Not found"}), 404
        audit.record("user", "display_settings", f"#{key_id}", f"of {shown['owner']}, changed: {', '.join(sorted(map(str, data)))[:200]}")
        service.log_event("display_settings", f"'{actor()}' changed the settings of display #{key_id}", user=actor())
        return jsonify({"status": "ok"})

    # ── a new dashboard ────────────────────────────────────────────────────
    @bp.route("/api/dashboard/display-key", methods=["POST"])
    @requires_auth
    def display_key():
        """For the application, which carries the key to the dashboard itself. The password comes with the request (Basic),
        or in the body of a signed-in web session."""
        if not config.DASHBOARD_PAIRING:
            return jsonify({"error": "not available"}), 404
        access = getattr(g, "access", None)
        if request.headers.get("X-API-Key") or g.get("api_key_id") is not None or g.get("client_key"):
            return jsonify({"error": "Sign in with your password to add a display"}), 403
        if g.get("user_role") not in ("admin", "superadmin") or (access is not None and not access.unrestricted) \
                or shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "Only an administrator without limits can add a display"}), 403
        data = request.get_json(silent=True)
        data = data if isinstance(data, dict) else {}
        url = str(data.get("url") or "").rstrip("/")
        days = data.get("days", dashboard_link.EXPIRY_DAYS[0])
        if not url.startswith("https://") or len(url) > 200 or not url.isascii() or not dashboard_pair.address_ok(url) \
                or days not in dashboard_link.EXPIRY_DAYS:
            return jsonify({"error": "bad request"}), 400
        if "user" in session:
            wrong = _wrong_password(str(data.get("password") or ""))
            if wrong:
                return jsonify({"error": wrong[0]}), wrong[1]
        got = dashboard_link.grant(url, g.username, days)
        if not got:
            return jsonify({"error": "no key"}), 500
        service.log_event("dashboard_link", f"'{actor()}' made a display key for {url}, {days} days", user=actor())
        r = jsonify(got)
        r.headers["Cache-Control"] = "no-store"
        return r

    @bp.route("/dashboard/link", methods=["GET", "POST"])
    def link():
        if not config.DASHBOARD_PAIRING:
            return jsonify({"error": "not available"}), 404
        # A phone that scans a code is mostly not signed in, and signing in does not come back here.
        if request.method == "GET" and "user" not in session and not request.headers.get("X-API-Key"):
            return _render("dashboard_link.html", signin=True)
        return requires_auth(_link)()

    def _link():
        refused = _refused()
        if refused:
            return refused
        form = request.form

        def _page(status=200, **more):
            return _render("dashboard_link.html", status, form=form, code=(form.get("code") or request.args.get("code") or "")[:11],
                           days=dashboard_link.EXPIRY_DAYS, **more)

        if request.method == "GET":
            return _page()
        days = form.get("days", type=int)
        if days not in dashboard_link.EXPIRY_DAYS:
            return _page(400, error="days")
        wrong = _wrong_password()
        if wrong:
            return _page(wrong[1], error=wrong[0])
        # the address of this Sentinel as the browser of the administrator has it
        own = (form.get("own") or "https://" + request.host).rstrip("/")
        if not own.startswith("https://") or not dashboard_pair.address_ok(own):
            return _page(400, error="https")
        try:
            dashboard, code = dashboard_find.find(form.get("code"), form.get("address", ""))
        except dashboard_find.Refused as e:
            return _page(400, error=str(e))
        try:
            url = f"https://{dashboard.netloc}"
            got = dashboard_link.grant(url, g.username, days)
            if not got:
                return _page(500, error="answer")
            try:
                dashboard_find.hand_over(dashboard, code, own, got["key"], got["secret"], _own_fingerprint(),
                                         config.INSTANCE_NAME or "Sentinel",
                                         # the language of the web interface of who adds it, not only of the browser
                                         form.get("ui_lang") if form.get("ui_lang") in ("cs", "en") else _lang())
            except dashboard_find.Refused as e:
                state.delete_api_key(got["id"])          # nothing stays behind of an attempt that failed
                return _page(502, error=str(e))
        finally:
            dashboard.close()
        service.log_event("dashboard_link", f"'{actor()}' added the dashboard {url}, key for {days} days", user=actor())
        return _page(done=url)

    return bp
