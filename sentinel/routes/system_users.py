"""Routes of the system blueprint: users. Registered from routes/system.py."""
import logging
import json
from flask import request, jsonify, g, Response, session
from ..auth import actor, account_role, requires_auth, _REVOKED_SESSIONS, CLIENT_OWNER, shadows_config_account
from .. import audit, state, config, notify_app, socket_scope

logger = logging.getLogger("sentinel.chat")


def _in_alert(uname):
    """The names the account and its API keys have in Alert."""
    from .. import sso
    return [uname] + [sso.key_account(k["id"], k["name"]) for k in state.list_api_keys()
                      if str(k.get("created_by") or "").lower() == uname.lower()]


def register(bp, service):
    # ── Session Management ──────────────────────────────────────────────────

    @bp.route('/api/sessions', methods=['GET'])
    @requires_auth
    def api_sessions_list():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        sessions = state.list_sessions()
        # Mark own session
        my_uuid = session.get('_suuid', '')
        from .. import address_info as _adr
        for s in sessions:
            s['is_current'] = (s.get('session_uuid') == my_uuid)
            s['ip_info'] = _adr.describe(s.get('ip') or '', request.args.get('lang', 'cs'))
            del s['session_uuid']  # Do not share the UUID with the client
        return jsonify({"sessions": sessions})

    @bp.route('/api/sessions/<int:sid>', methods=['DELETE'])
    @requires_auth
    def api_sessions_revoke(sid):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        revoked_uuid = state.revoke_session(sid)
        if revoked_uuid:
            _REVOKED_SESSIONS.add(revoked_uuid)
            logger.info(f"[session_revoke] {actor()} revoked session #{sid}")
            from .. import audit
            audit.record("session", "session_revoke", f"#{sid}", "")
            return jsonify({"status": "ok"})
        return jsonify({"status": "error", "message": "Session not found"}), 404

    @bp.route('/api/sessions/revoke_user', methods=['POST'])
    @requires_auth
    def api_sessions_revoke_user():
        """Log a person out everywhere (every session of the account except the one asking)."""
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        uname = str((request.get_json(silent=True) or {}).get('username') or '')
        if not uname:
            return jsonify({"status": "error", "message": "username required"}), 400
        mine = session.get('_suuid', '')
        n = 0
        for x in state.list_sessions() or []:
            if x.get('username') == uname and x.get('session_uuid') != mine:
                u = state.revoke_session(x['id'])
                if u:
                    _REVOKED_SESSIONS.add(u)
                    n += 1
        from .. import audit
        from .. import sso
        sso.end_alert_sessions(*_in_alert(uname))
        audit.record("session", "session_revoke_user", uname, f"{n} session(s)")
        return jsonify({"status": "ok", "revoked": n})

    @bp.route('/api/sessions/revoke_others', methods=['POST'])
    @requires_auth
    def api_sessions_revoke_others():
        """Log everybody else out (after a suspected leak); the asking session stays."""
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        mine = session.get('_suuid', '')
        n = 0
        for x in state.list_sessions() or []:
            if x.get('session_uuid') != mine:
                u = state.revoke_session(x['id'])
                if u:
                    _REVOKED_SESSIONS.add(u)
                    n += 1
        from .. import audit
        audit.record("session", "session_revoke_others", "", f"{n} session(s)")
        return jsonify({"status": "ok", "revoked": n})

    # ── Permissions and machine scope per user (superadmin only) ─────────
    def _close_live(uname):
        """The page reconnects by itself, with the rights that apply now."""
        for x in state.list_sessions() or []:
            if str(x.get("username")).lower() == uname.lower():
                socket_scope.disconnect_session(x.get("session_uuid"))

    @bp.route('/api/users/perms', methods=['GET'])
    @requires_auth
    def api_user_perms_list():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import permissions, gdpr, scope_policy
        from ..auth import _role_for_user
        rows = permissions.listing()
        users = []
        for u in gdpr.known_users():
            role = _role_for_user(u) or 'viewer'
            users.append({"username": u, "role": role, "row": rows.get(u), "restrictable": permissions.role_allows_restriction(role)})
        return jsonify({"enabled": permissions.enabled(), "complete": scope_policy.COMPLETE, "perms": list(permissions.PERMS),
                        "sets": {k: list(v) for k, v in permissions.SETS.items()}, "users": users})

    @bp.route('/api/users/perms', methods=['POST'])
    @requires_auth
    def api_user_perms_set():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import permissions, audit, sso
        from ..auth import _role_for_user
        d = request.get_json(silent=True) or {}
        uname = str(d.get('username') or '').strip()
        if not uname:
            return jsonify({"status": "error", "message": "username required"}), 400
        role = _role_for_user(uname) or 'viewer'
        if not permissions.role_allows_restriction(role) or uname.lower() == str(getattr(config, 'WEB_USER', '')).lower():
            return jsonify({"status": "error", "message": "a superadmin cannot be restricted"}), 409
        perms = d.get('perms')
        if isinstance(d.get('set'), str) and d['set'] in permissions.SETS:
            perms = list(permissions.SETS[d['set']])
        if not isinstance(perms, list) or not isinstance(d.get('scope', []), list):
            return jsonify({"status": "error", "message": "perms and scope must be lists"}), 400
        res = permissions.put(uname, perms, d.get('scope', []), by=actor())
        sso.end_alert_sessions(*_in_alert(uname))
        socket_scope.disconnect_keys(owner=uname)
        _close_live(uname)
        audit.record("user", "user_perms_set", uname, "perms=%s scope=%s" % (",".join(res["perms"]), ",".join(res["scope"])))
        return jsonify({"status": "ok", **res})

    @bp.route('/api/users/perms/<username>', methods=['DELETE'])
    @requires_auth
    def api_user_perms_delete(username):
        """Back to the behaviour before the feature (no row: everything the role allows)."""
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import permissions, audit, sso
        permissions.delete(username)
        sso.end_alert_sessions(*_in_alert(username))
        socket_scope.disconnect_keys(owner=username)
        _close_live(username)
        audit.record("user", "user_perms_reset", username, "")
        return jsonify({"status": "ok"})

    # ── Personal data of Sentinel users: access and erasure (superadmin only) ──
    @bp.route('/api/gdpr/users', methods=['GET'])
    @requires_auth
    def api_gdpr_users():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import gdpr
        return jsonify({"users": gdpr.known_users()})

    @bp.route('/api/gdpr/export', methods=['GET'])
    @requires_auth
    def api_gdpr_export():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import gdpr, audit
        uname = (request.args.get('username') or '').strip()
        if not uname:
            return jsonify({"error": "username required"}), 400
        audit.record("read", "gdpr_export", uname, "")
        data = gdpr.export(uname)
        return Response(json.dumps(data, ensure_ascii=False, indent=1, default=str), mimetype='application/json',
                        headers={'Content-Disposition': 'attachment; filename=personal_data.json'})

    @bp.route('/api/gdpr/erase', methods=['POST'])
    @requires_auth
    def api_gdpr_erase():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import gdpr, audit
        body = request.get_json(silent=True) or {}
        uname = str(body.get('username') or '').strip()
        if not uname or uname != str(body.get('confirm') or ''):
            return jsonify({"status": "error", "message": "the confirmation does not match the username"}), 400
        try:
            gdpr._guard(uname, g.username)
        except gdpr.Refused as e:
            return jsonify({"status": "error", "message": str(e)}), 409
        _logout_user_sessions(uname)
        socket_scope.disconnect_keys(owner=uname)
        notify_app.disconnect_user(uname)                  # before their rows are gone: the service has to delete them too
        res = gdpr.erase(uname, by=actor())
        audit.record("user", "user_erase", res["pseudonym"], "deleted=%s anonymized=%s" % (sum(res["deleted"].values()), sum(res["anonymized"].values())))
        return jsonify({"status": "ok", **res})

    # ── Local accounts (superadmin only) ─────────────────────────────────────
    def _logout_user_sessions(uname):
        """Logs out all sessions of the account (after a password reset, disabling, deletion)."""
        from .. import sso
        sso.end_alert_sessions(*_in_alert(uname))
        n = 0
        for x in state.list_sessions() or []:
            if x.get("username") == uname:
                u = state.revoke_session(x["id"])
                if u:
                    _REVOKED_SESSIONS.add(u)
                    n += 1
        return n

    def _local_user_error(e, code=400):
        return jsonify({"status": "error", "message": str(e)}), code

    @bp.route('/api/local_users', methods=['GET'])
    @requires_auth
    def api_local_users_list():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import local_users as lu
        return jsonify({"users": lu.list_users(), "config_account": config.WEB_USER,
                        "min_length": lu.MIN_LENGTH, "roles": list(lu.ROLE)})

    @bp.route('/api/local_users', methods=['POST'])
    @requires_auth
    def api_local_users_create():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import local_users as lu
        d = request.json or {}
        uname = str(d.get("username") or "").strip()
        try:
            removed = lu.create(uname, str(d.get("password") or ""), str(d.get("role") or "viewer"), actor(),
                                str(d.get("note") or ""))
        except ValueError as e:
            return _local_user_error(e)
        service.log_event("local_user", f"Local account '{uname}' created ({d.get('role')})"
                          + (f"; removed API keys made under that name before: {', '.join(removed)}" if removed else ""),
                          user=actor())
        return jsonify({"status": "ok", "removed_keys": removed})

    @bp.route('/api/local_users/<username>/password', methods=['POST'])
    @requires_auth
    def api_local_users_password(username):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import local_users as lu
        try:
            lu.change_password(username, str((request.json or {}).get("password") or ""))
        except ValueError as e:
            return _local_user_error(e)
        except LookupError as e:
            return _local_user_error(e, 404)
        n = _logout_user_sessions(username)
        service.log_event("local_user", f"Password of account '{username}' changed, sessions logged out: {n}", user=actor())
        return jsonify({"status": "ok", "sessions_revoked": n})

    @bp.route('/api/local_users/<username>/enabled', methods=['POST'])
    @requires_auth
    def api_local_users_enabled(username):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import local_users as lu
        enable = bool((request.json or {}).get("enabled"))
        if not enable and username == g.username:
            return _local_user_error("cannot disable your own account")
        try:
            lu.set_enabled(username, enable)
        except LookupError as e:
            return _local_user_error(e, 404)
        n = 0 if enable else _logout_user_sessions(username)
        if not enable:
            socket_scope.disconnect_keys(owner=username)
            notify_app.access_changed(username)
        service.log_event("local_user", f"Account '{username}' {'enabled' if enable else 'disabled'}", user=actor())
        return jsonify({"status": "ok", "sessions_revoked": n})

    @bp.route('/api/local_users/<username>', methods=['DELETE'])
    @requires_auth
    def api_local_users_delete(username):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import local_users as lu
        if username == g.username:
            return _local_user_error("cannot delete your own account")
        try:
            lu.delete(username)
        except LookupError as e:
            return _local_user_error(e, 404)
        n = _logout_user_sessions(username)
        socket_scope.disconnect_keys(owner=username)
        notify_app.access_changed(username)
        keys = state.delete_api_keys_of(username)
        service.log_event("local_user", f"Local account '{username}' deleted, API keys removed: {keys}", user=actor())
        return jsonify({"status": "ok", "sessions_revoked": n})

    # ── Users & Roles ──────────────────────────────────────────────────────

    def _role_refused(username, role):
        """Why the role of this account must stay: somebody always has to be able to administer the instance."""
        if username == config.WEB_USER:
            # an older version could store a lower role for it: that one may be put right
            return None if role in (None, 'superadmin') else "The account from config.yaml (web.username) is always superadmin"
        if username == g.username and role != 'superadmin':
            return "Your own role can only be lowered by another superadmin"
        return None

    @bp.route('/api/users/roles', methods=['GET'])
    @requires_auth
    def api_users_roles_get():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        users = []
        users.append({"username": config.WEB_USER, "role": account_role(config.WEB_USER, 'config'), "source": "config"})
        users.append({"username": config.WEB_VIEWER_USER, "role": "viewer", "source": "config"})
        if config.LDAP_ENABLED:
            for u in config.LDAP_SUPERADMINS:
                users.append({"username": u, "role": "superadmin", "source": "ldap"})
            for u in config.LDAP_ADMINS:
                users.append({"username": u, "role": "admin", "source": "ldap"})
            for u in getattr(config, 'LDAP_OPERATORS', []):
                users.append({"username": u, "role": "operator", "source": "ldap"})
            for u in config.LDAP_VIEWERS:
                users.append({"username": u, "role": "viewer", "source": "ldap"})
        db_roles = state.get_all_user_roles()
        users.extend(db_roles)

        # Audit: who actually logged in and when. Without it the list showed only
        # those in the config or whose role someone set manually — a user actually
        # logged in via LDAP was missing from it.
        audit = {a['username']: a for a in state.get_user_audit()}
        seen = set()
        for u in users:
            a = audit.get(u['username'])
            if a:
                u.update({k: a[k] for k in
                          ('first_seen', 'last_login', 'last_ip', 'login_count',
                           'online_seconds', 'active_sessions')})
                if a.get('auth_source'):
                    u['auth_source'] = a['auth_source']
            seen.add(u['username'])
        for name, a in audit.items():
            if name in seen:
                continue
            users.append({
                "username": name,
                "role": a.get('role') or '—',
                "source": a.get('auth_source') or 'ldap',
                "auth_source": a.get('auth_source'),
                **{k: a[k] for k in ('first_seen', 'last_login', 'last_ip',
                                     'login_count', 'online_seconds', 'active_sessions')},
            })
        from .. import address_info as _adr
        for u in users:
            if u.get('last_ip'):
                u['last_ip_info'] = _adr.describe(u['last_ip'], request.args.get('lang', 'cs'))
        return jsonify({"users": users})

    @bp.route('/api/users/roles', methods=['POST'])
    @requires_auth
    def api_users_roles_set():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        d = request.json or {}
        username = d.get('username', '').strip()
        role = d.get('role', '').strip()
        if not username or role not in ('viewer', 'operator', 'admin', 'superadmin'):
            return jsonify({"error": "Invalid params"}), 400
        if why := _role_refused(username, role):
            return jsonify({"error": why}), 409
        state.set_user_role(username, role)
        _logout_user_sessions(username)          # the new role applies at once
        socket_scope.disconnect_keys(owner=username)
        notify_app.access_changed(username)
        service.log_event("role_change", f"User {username} set to role {role}", user=actor())
        return jsonify({"status": "ok"})

    @bp.route('/api/users/roles/<username>', methods=['DELETE'])
    @requires_auth
    def api_users_roles_delete(username):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        if why := _role_refused(username, None):
            return jsonify({"error": why}), 409
        state.delete_user_role(username)
        _logout_user_sessions(username)
        socket_scope.disconnect_keys(owner=username)
        notify_app.access_changed(username)
        service.log_event("role_change", f"Role of user {username} removed", user=actor())
        return jsonify({"status": "ok"})

    @bp.route('/api/users/list', methods=['GET'])
    @requires_auth
    def api_users_list():
        """Returns the list of users for the assignee picker."""
        try:
            conn = state._get_conn()
            rows = conn.execute("SELECT username, role FROM user_roles ORDER BY username ASC").fetchall()
            conn.close()
            users = [{"username": r[0], "role": r[1]} for r in rows]
            # Add local admin/viewer if they are not in the DB
            local_users = [
                {"username": getattr(config, 'WEB_USER', 'admin'), "role": "admin"},
                {"username": getattr(config, 'WEB_VIEWER_USER', 'viewer'), "role": "viewer"},
            ]
            existing = {u['username'] for u in users}
            for lu in local_users:
                if lu['username'] not in existing:
                    users.append(lu)
            return jsonify({"users": users})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    # ── API Keys ──────────────────────────────────────────────────────────

    @bp.route('/api/apikeys', methods=['GET'])
    @requires_auth
    def api_keys_list():
        if g.user_role not in ('admin', 'superadmin') or shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "Forbidden"}), 403
        all_keys = state.list_api_keys()
        if g.user_role == 'superadmin':
            return jsonify({"keys": all_keys})
        return jsonify({"keys": [k for k in all_keys if k.get('created_by') == g.username]})

    @bp.route('/api/apikeys', methods=['POST'])
    @requires_auth
    def api_keys_create():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if shadows_config_account(g.username, g.auth_source):     # the key would count as the config account's
            return jsonify({"error": "This name belongs to an account of config.yaml"}), 403
        if g.api_key_id is not None:          # a key could outlive itself through the keys it made
            return jsonify({"error": "API keys are managed by a signed-in person"}), 403
        d = request.json or {}
        name = d.get('name', '').strip()
        scope = d.get('scope', 'read').strip()
        expires_at = d.get('expires_at') or None
        if not name:
            return jsonify({"error": "Name must not be empty"}), 400
        if expires_at:
            until = state.parse_expiry(expires_at)
            if until is None:
                return jsonify({"error": "The expiry must be a date (2027-01-31) or a time in ISO format"}), 400
            expires_at = until.isoformat()
        if state.api_key_name_taken(name):
            return jsonify({"error": "The name belongs to a user account"}), 400
        _admin_scopes = ('read', 'read:issues', 'read:root')
        _super_scopes = ('read', 'read:issues', 'read:root', 'write', 'write:actions',
                         'admin', 'admin:users')
        allowed_scopes = _super_scopes if g.user_role == 'superadmin' else _admin_scopes
        if scope not in allowed_scopes:
            return jsonify({"error": "Invalid scope — you do not have permission"}), 403
        hosts = d.get('hosts') or []
        if not isinstance(hosts, list):
            return jsonify({"error": "hosts must be a list"}), 400
        owner = CLIENT_OWNER if g.client_key else g.username
        raw = state.create_api_key(name, scope, expires_at, owner, hosts=hosts)
        if not raw:
            return jsonify({"error": "Error creating the key"}), 500
        audit.record("user", "api_key_create", name, f"scope={scope} hosts={','.join(str(h) for h in hosts[:20])} expires={expires_at or 'never'}")
        return jsonify({"status": "ok", "token": raw, "note": "Zkopírujte token — zobrazí se jen jednou!"})

    @bp.route('/api/apikeys/<int:key_id>', methods=['DELETE'])
    @requires_auth
    def api_keys_delete(key_id):
        if g.user_role not in ('admin', 'superadmin') or g.api_key_id is not None \
                or shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "Forbidden"}), 403
        if g.user_role != 'superadmin':
            all_keys = state.list_api_keys()
            own = [k for k in all_keys if k.get('id') == key_id and k.get('created_by') == g.username]
            if not own:
                return jsonify({"error": "Forbidden"}), 403
        gone = next((k.get('name') for k in state.list_api_keys() if k.get('id') == key_id), '')
        ok = state.delete_api_key(key_id)
        if ok:
            audit.record("user", "api_key_delete", gone, f"#{key_id}")
            from .. import sso
            sso.end_alert_sessions(sso.key_account(key_id, gone))
        socket_scope.disconnect_keys(key_id=key_id)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/user/theme', methods=['GET'])
    @requires_auth
    def api_user_theme_get():
        """User theme: preset, custom colours and the list of presets."""
        from .. import theme
        t = theme.load(g.username)
        return jsonify({**t, "theme": "light" if theme.is_light(t) else "dark",
                        "light": theme.is_light(t), "auto": theme.is_auto(t), "css": theme.css_for(t),
                        "presets": theme.PRESETS, "vars": list(theme.THEME_VARIABLES)})

    @bp.route('/api/user/theme', methods=['POST'])
    @requires_auth
    def api_user_theme_set():
        """Stores the theme: {preset, custom} or the old {theme: dark|light}."""
        from .. import theme
        data = request.get_json(silent=True) or {}
        if "preset" not in data and data.get("theme") in ("light", "dark"):
            data = {"preset": data["theme"]}
        if data.get("preset") not in theme.PRESETS:
            return jsonify({"error": "Invalid theme"}), 400
        t = theme.save(g.username, data)
        return jsonify({"status": "ok", **t, "theme": "light" if theme.is_light(t) else "dark",
                        "light": theme.is_light(t), "auto": theme.is_auto(t), "css": theme.css_for(t)})
