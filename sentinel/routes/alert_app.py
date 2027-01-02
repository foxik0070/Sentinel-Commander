"""Sentinel Alert inside the phone application: a ticket for the globe and read-only numbers (see alert_view.py)."""
from urllib.parse import quote, urlsplit

from flask import Blueprint, Response, g, jsonify, request

from .. import aegis_block, alert_view, config, sso
from ..auth import actor, requires_auth
from .sso import _ready


def _access_refusal():
    """"not_allowed" or "": Alert has no per-machine limits to honour; without them it belongs to the infrastructure."""
    access = getattr(g, "access", None)
    return "not_allowed" if access is not None and (access.scope is not None or not access.has("infra")) else ""


def sees_traps():
    """Is the entry "traps in detail" offered to this account."""
    return aegis_block.router_configured() and not _access_refusal()


def _refusal():
    """Why this account cannot see Alert here, the same rule as for Alert in the browser: "off", "not_allowed" or ""."""
    return "off" if not _ready() else _access_refusal()


def _error(code):
    status, text = {"off": (404, "Alert is not set up here"),
                    "not_allowed": (403, "An account or key limited to some machines or windows cannot open Alert"),
                    "unknown_view": (404, "No such view"),
                    "bad_request": (400, "A parameter of the view is not valid")}[code]
    return jsonify({"code": code, "error": text}), status


def create_blueprint(service):
    bp = Blueprint("alert_app", __name__)

    @bp.route("/api/alert/status")
    @requires_auth
    def alert_status():
        code = _refusal()
        return jsonify({"globe": not code, "views": not code and aegis_block.router_configured(), "code": code or None})

    @bp.route("/api/alert/ticket", methods=["POST"])
    @requires_auth
    def alert_ticket():
        """A one-time address of the globe. The audience is its own: Alert gives for it a short session that only reads the
        globe, whatever the role here, so a key may ask too; an Alert that does not know it refuses."""
        code = _refusal()
        if code:
            return _error(code)
        body = request.get_json(silent=True)
        body = body if isinstance(body, dict) else {}
        look = "light" if body.get("look") == "light" else "dark"
        lang = "cs" if body.get("lang") == "cs" else "en"
        key_id = getattr(g, "api_key_id", None)
        who = g.username if key_id is None else sso.key_account(key_id, g.username.partition(":")[2])
        ticket = sso.issue(who, "", config.SSO_SECRET, ttl=config.SSO_TTL, aud=sso.GLOBE_AUDIENCE)
        service.log_event("sso_alert", f"Globe of Alert opened in the application by '{actor()}' (reading only)", user=actor())
        p = urlsplit(config.ALERT_URL)
        r = jsonify({"url": f"{config.ALERT_URL}/sso/globe?ticket={quote(ticket, safe='')}&look={look}&lang={lang}",
                     "origin": f"{p.scheme}://{p.netloc}", "expires_in": config.SSO_TTL})
        r.headers["Cache-Control"] = "no-store"
        return r

    @bp.route("/api/alert/traps/<view>")
    @requires_auth
    def alert_traps(view):
        """The traps of Alert in detail for the web interface (no single sign-on needed: the browser does not go to Alert).
        What the attackers typed (names, passwords, commands, paths) is asked for administrators only."""
        name = "traps-" + view
        code = _access_refusal() or ("" if aegis_block.router_configured() else "off") or ("" if name in alert_view.PARAMS else "unknown_view")
        query = None if code else alert_view.question(name, request.args)
        if query is None:
            return _error(code or "bad_request")
        if g.get("user_role") in ("admin", "superadmin"):
            query += "&raw=1" if query else "raw=1"
        return _answer(name, query)

    def _answer(name, query):
        try:
            r = Response(alert_view.get(name, query), mimetype="application/json")
        except alert_view.Unavailable as e:
            r = jsonify({"code": e.code, "error": "Alert does not answer now"})
            r.status_code = 503
            r.headers["Retry-After"] = str(e.retry)
        r.headers["Cache-Control"] = "no-store"
        return r

    @bp.route("/api/alert/view/<name>")
    @requires_auth
    def alert_view_get(name):
        code = _refusal() or ("" if aegis_block.router_configured() else "off") or ("" if name in alert_view.VIEWS else "unknown_view")
        query = None if code else alert_view.question(name, request.args)
        if query is None:
            return _error(code or "bad_request")
        return _answer(name, query)

    return bp
