"""Enrolment, one-time numbers and the list of phone keys (phone_keys.py, docs/phone-signature.md)."""
import logging

from flask import Blueprint, g, jsonify, request

from .. import audit, phone_keys, state, utils
from ..auth import (NO_ROLE, address_refused, check_credentials, get_real_ip, ldap_name, local_account_blocked,
                    register_password_failure, requires_auth, second_factor_due, shadows_config_account)


def create_blueprint(service):
    bp = Blueprint("phone_keys", __name__)

    def _refused(code, status):
        return jsonify({"error": code}), status

    def _failed(name, what):
        client_ip = get_real_ip()
        register_password_failure(client_ip)
        service.log_event("auth_fail", f"{what} of {name} when registering a phone key from {client_ip}", level=logging.WARNING)

    @bp.route("/api/me/phone-keys", methods=["POST"])
    def enrol():
        """A full sign-in with this request: name, password and the code where the account has a second factor."""
        client_ip = get_real_ip()
        if utils.security.is_ip_banned(client_ip) or local_account_blocked():
            return _refused("too_many", 429)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return _refused("bad_request", 400)
        name, password, code = (str(data.get(k) or "")[:200] for k in ("username", "password", "code"))
        role, source = check_credentials(name, password, allow_no_role=True) if name and password else (None, None)
        if not role:
            _failed(name[:64], "Wrong password")
            return _refused("password", 403)
        if source == "ldap":
            name = ldap_name(name)
        if role == NO_ROLE or role not in ("admin", "superadmin") or shadows_config_account(name, source) \
                or address_refused(role, client_ip):
            return _refused("notallowed", 403)
        if second_factor_due(name, role, source):           # a password alone must not make a key past the deadline
            return _refused("notallowed", 403)
        totp = state.totp_get(name)
        if totp and totp.get("enabled"):
            if not code:
                return _refused("code_needed", 403)
            if utils.security.code_attempts_used_up(name.lower()):
                return _refused("too_many", 429)
            if not state.totp_verify(name, code.strip()):
                utils.security.register_wrong_code(name.lower())
                _failed(name, "Wrong TOTP code")
                return _refused("code", 403)
        try:
            key_id, gone = phone_keys.add(name, source, data.get("name"), data.get("public_key"),
                                          str(data.get("replaces") or "")[:64])
        except phone_keys.Refused as e:
            return _refused(e.code, e.status)
        for r in gone:
            audit.record("user", "phone_key_delete", r["name"], f"of {r['username']} {r['id']} (a new key)",
                         actor=name, role=role, ip=client_ip)
        audit.record("user", "phone_key_add", phone_keys.get(key_id)["name"], key_id, actor=name, role=role, ip=client_ip)
        service.log_event("phone_key_added", f"Phone key '{phone_keys.get(key_id)['name']}' added for {name}", user=name)
        return jsonify({"status": "ok", "id": key_id})

    @bp.route("/api/me/phone-keys/challenge", methods=["POST"])
    def challenge():
        data = request.get_json(silent=True)
        client_ip = get_real_ip()
        if utils.security.is_ip_banned(client_ip):
            return _refused("too_many", 429)
        try:
            nonce, expires = phone_keys.challenge(str(data.get("key_id") or "") if isinstance(data, dict) else "", client_ip)
        except phone_keys.Refused as e:
            return _refused(e.code, e.status)
        return jsonify({"nonce": nonce, "expires": expires})

    def _person():
        """Whose keys this request is about, None when it is nobody's."""
        if g.api_key_id is not None:
            return g.key_owner or None if g.user_role != "viewer" else None
        if g.client_key or shadows_config_account(g.username, g.auth_source):
            return None
        return g.username

    @bp.route("/api/me/phone-keys", methods=["GET"])
    @requires_auth
    def listing():
        me, everybody = _person(), g.user_role == "superadmin"
        if me is None and not everybody:
            return _refused("forbidden", 403)
        return jsonify({"me": me, "keys": [{k: r[k] for k in ("id", "username", "name", "created_at", "last_used")}
                                           for r in phone_keys.of(None if everybody else me)]})

    @bp.route("/api/me/phone-keys/<key_id>", methods=["DELETE"])
    @requires_auth
    def revoke(key_id):
        me, record = _person(), phone_keys.get(key_id)
        mine = record and me is not None and record["username"].lower() == me.lower()
        if not record or not (mine or g.user_role == "superadmin"):
            return _refused("not_found", 404)
        phone_keys.delete(key_id)
        audit.record("user", "phone_key_delete", record["name"], f"of {record['username']} {key_id}")
        return jsonify({"status": "ok"})

    return bp
