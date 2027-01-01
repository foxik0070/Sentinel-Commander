"""Routes of the integrations blueprint: the phone application (settings of a superadmin, phones of each person)."""
from flask import g, jsonify, request

from .. import notify_app
from ..auth import requires_auth


def register(bp, service):
    def _refused(code, status=400):
        """`error` is a word the page has a text for."""
        return jsonify({"status": "error", "error": code}), status

    def _body():
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    # ── settings of the instance ──────────────────────────────────────────────
    @bp.route('/api/integrations/app', methods=['GET'])
    @requires_auth
    def api_notify_app_get():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        return jsonify(notify_app.settings_view())

    @bp.route('/api/integrations/app', methods=['POST'])
    @requires_auth
    def api_notify_app_save():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        data = _body()
        try:
            out = notify_app.save(data)
        except ValueError as e:
            return _refused(str(e))
        service.log_event("user_notify_save", "Settings of the phone application saved: %s, %s%s" % (
            "on" if out["on"] else "off", out["url"], ", new source key" if data.get("source_key") else ""), user=g.username)
        return jsonify({"status": "ok", "settings": out})

    @bp.route('/api/integrations/app/stats', methods=['GET'])
    @requires_auth
    def api_notify_app_stats():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        return jsonify(notify_app.statistics())

    @bp.route('/api/integrations/app/check', methods=['POST'])
    @requires_auth
    def api_notify_app_check():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        try:
            notify_app.check(_body())
        except ValueError as e:
            return _refused(str(e))
        except notify_app.ServiceError as e:
            return _refused(e.code, 502)
        return jsonify({"status": "ok"})

    # ── phones of the signed-in person ────────────────────────────────────────
    def _may_not():
        """Also refuses API keys and the shared key of clients, which only says a name: a phone belongs to a person."""
        if g.get("client_key") or g.get("api_key_id") is not None or not notify_app.may_have(g.username):
            return jsonify({"error": "Forbidden"}), 403
        return None

    @bp.route('/api/me/phones', methods=['GET'])
    @requires_auth
    def api_me_phones():
        no = _may_not()
        return no or jsonify({"available": notify_app.why_not() or "yes", "phones": notify_app.phones_of(g.username)})

    @bp.route('/api/me/phones/pair', methods=['POST', 'GET', 'DELETE'])
    @requires_auth
    def api_me_phones_pair():
        no = _may_not()
        if no:
            return no
        if request.method == 'DELETE':
            notify_app.pair_cancel(g.username)
            return jsonify({"status": "ok"})
        try:
            return jsonify(notify_app.pair_start(g.username) if request.method == 'POST' else notify_app.pair_state(g.username))
        except notify_app.ServiceError as e:
            return _refused(e.code, 409 if e.code in ("busy", "phones_many") else 502)

    @bp.route('/api/me/phones/pair/finish', methods=['POST'])
    @requires_auth
    def api_me_phones_pair_finish():
        no = _may_not()
        if no:
            return no
        data = _body()
        if not isinstance(data.get("same"), bool):
            return _refused("bad_request")
        try:
            added = notify_app.pair_finish(g.username, str(data.get("id") or ""), data["same"])
        except notify_app.ServiceError as e:
            return _refused(e.code, 409 if e.code == "gone" else 502)
        service.log_event("user_notify_save", f"User {g.username} {'added a phone' if added else 'refused a phone: another fingerprint'}",
                          user=g.username)
        return jsonify({"status": "ok"})

    @bp.route('/api/me/phones/<phone_id>', methods=['DELETE'])
    @requires_auth
    def api_me_phones_disconnect(phone_id):
        no = _may_not()
        if no:
            return no
        try:
            told = notify_app.disconnect(g.username, phone_id)
        except LookupError:
            return _refused("not_found", 404)
        service.log_event("user_notify_save", f"User {g.username} disconnected a phone", user=g.username)
        return jsonify({"status": "ok", "service_told": told})

    @bp.route('/api/me/phones/<phone_id>/test', methods=['POST'])
    @requires_auth
    def api_me_phones_test(phone_id):
        no = _may_not()
        if no:
            return no
        try:
            notify_app.test(g.username, phone_id)
        except LookupError:
            return _refused("not_found", 404)
        except Exception as e:                    # noqa: BLE001 - the reason is in the history of sent notifications
            return _refused(getattr(e, "code", "no_answer"), 502)
        return jsonify({"status": "ok"})
