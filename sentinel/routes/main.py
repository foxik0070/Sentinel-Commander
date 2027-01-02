import hashlib
import ipaddress
import threading
import time
import logging
import os
import secrets
from flask import Blueprint, request, jsonify, render_template, g, session, redirect, url_for, make_response
from ..auth import NO_ROLE, needs_second_factor, second_factor_due, second_factor_deadline, account_role, ldap_name, role_request_link, start_no_role_session, requires_auth, int_param, check_credentials, shadows_config_account, get_real_ip, local_account_blocked, register_password_failure, _REVOKED_SESSIONS, global_active_clients, global_active_clients_lock, _ensure_csrf_token, client_device_id, client_name
from .. import new_sign_in, state, config, utils, passkeys, dashboard_link, pulse
from .alert_app import sees_traps

# 346: 2FA pending — session key for the state "logged in locally, waiting for TOTP"
_TOTP_PENDING_KEY = '_totp_pending_user'
_PASSKEY_LOGIN, _PASSKEY_NEW = '_passkey_login', '_passkey_new'       # ticket of the challenge (passkeys.py)
_code_lock = threading.Lock()                # one code at a time: parallel ones would all pass the limit before it counts
HEALTH_CACHE_S = 5
_health = {"at": float("-inf"), "ok": False}


def _healthy():
    """The main loops turn and the database answers. Kept for a few seconds: anybody may ask, without a login."""
    now = time.monotonic()
    if now - _health["at"] < HEALTH_CACHE_S:
        return _health["ok"]
    ok = not pulse.stopped() and not pulse.late()
    if ok:
        try:
            conn = state._get_conn()
            try:
                conn.execute("SELECT 1 FROM problems LIMIT 1").fetchall()
            finally:
                conn.close()
        except Exception as e:
            logger.error(f"healthz: database: {e}")
            ok = False
    _health.update(at=now, ok=ok)
    return ok

logger = logging.getLogger("sentinel.chat")


def create_blueprint(service, socketio):
    bp = Blueprint('main', __name__)

    @bp.route('/healthz')
    def healthz():
        """For a watcher outside: ok or not, nothing else."""
        ok = _healthy()
        resp = jsonify({"ok": ok})
        resp.headers['Cache-Control'] = 'no-store'
        return resp, 200 if ok else 503

    # PWA: manifest and service worker without login — the browser downloads the manifest
    # without cookies and the SW must live at the root to control the whole application.
    # They contain nothing sensitive apart from the instance name.
    @bp.route('/manifest.webmanifest')
    def pwa_manifest():
        from flask import Response
        import json as _json
        app_name = "Sentinel" + (f" — {config.INSTANCE_NAME}" if getattr(config, 'INSTANCE_NAME', '') else "")
        m = {
            "name": app_name, "short_name": "Sentinel",
            "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": "#0f0f0f", "theme_color": "#0f0f0f",
            "icons": [
                {"src": url_for('static', filename='icons/icon-192.png'), "sizes": "192x192", "type": "image/png"},
                {"src": url_for('static', filename='icons/icon-512.png'), "sizes": "512x512", "type": "image/png"},
                {"src": url_for('static', filename='icons/maskable-512.png'), "sizes": "512x512",
                 "type": "image/png", "purpose": "maskable"},
            ],
        }
        r = Response(_json.dumps(m, ensure_ascii=False), mimetype='application/manifest+json')
        r.headers['Cache-Control'] = 'no-cache'
        return r

    @bp.route('/sw.js')
    def pwa_sw():
        from flask import send_from_directory
        import os as _os
        r = send_from_directory(_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), 'static'), 'sw.js',
                                mimetype='application/javascript', max_age=0)
        r.headers['Cache-Control'] = 'no-cache'
        return r

    def _switched_off():
        """Functions this installation does not have set up: the page says so instead of letting a click fail."""
        off = []
        if not str(config.OLLAMA_URL or '').strip():
            off.append('ai')
        if not (config.SSH_AUTH_SOCK or os.path.exists(str(config.SSH_KEY_PATH or ''))):
            off.append('ssh')
        if not (config.RT_CONFIG or {}).get('enabled'):
            off.append('rt')
        return off

    @bp.route('/')
    @requires_auth
    def index():
        if g.username: service.metrics["active_users"].add(g.username)
        _ensure_csrf_token()
        from .. import theme as _theme
        _t = _theme.load(g.username) if g.username else _theme.normalize("dark")
        _acc = getattr(g, 'access', None)
        _user_access = {"restricted": bool(_acc and not _acc.unrestricted),
                        "perms": sorted(_acc.perms) if _acc and _acc.perms is not None else None,
                        "scoped": bool(_acc and _acc.scope is not None),
                        "scope": _acc.scope if _acc else None}
        try:
            _remind = 'user' in session and needs_second_factor(g.username, g.user_role, g.auth_source)
        except Exception:                            # the page matters more than the reminder
            _remind = False
        try:
            _due = second_factor_due(g.username, g.user_role, g.auth_source)
        except Exception:
            _due = False
        _day = second_factor_deadline()
        return render_template(
            'index.html',
            remind_2fa=_remind,
            require_2fa=_due,
            require_2fa_day=_day.isoformat() if _day and _remind else '',
            theme_css=_theme.css_for(_t),
            theme_light=_theme.is_light(_t),
            theme_auto=_theme.is_auto(_t),
            log_groups=config.LOG_GROUPS if not _acc or (_acc.scope is None and _acc.has("admin")) else {},
            version=config.VERSION,
            subversion=config.SUBVERSION,
            instance_name=config.INSTANCE_NAME,
            teams_enabled=config.TEAMS_ENABLED,
            switched_off=_switched_off(),
            autonomy_enabled=getattr(config, 'AUTONOMY_ENABLED', False),
            ai_proposals_enabled=getattr(config, 'AUTO_REMEDIATION_ENABLED', True),
            role=g.user_role,
            user_access=_user_access,
            username=g.username,
            default_creds_warning=getattr(service, '_default_creds_warning', False),
            documentation_url=config.DOCUMENTATION_URL,
            alert_url=config.ALERT_URL,
            alert_traps=sees_traps(),
            dashboard_approve=bool(dashboard_link.targets()),
            dashboard_add=config.DASHBOARD_PAIRING,
            duty=bool(config.DUTY),
            sso_alert=bool(config.SSO_ENABLED and config.ALERT_URL and len(config.SSO_SECRET or '') >= 32),
        )

    @bp.route('/api/duty')
    @requires_auth
    def api_duty():
        """Who is on duty now and the plan of one month (?month=2026-12). 404 without the section duty in config.yaml."""
        if not config.DUTY:
            return jsonify({"error": "not configured"}), 404
        from .. import duty
        try:
            return jsonify(duty.view(g.get("key_owner") or g.username or "", request.args.get("month", ""),
                                     mapping=g.user_role == 'superadmin' and g.get("api_key_id") is None and not g.get("client_key")))
        except (ValueError, OverflowError):
            return jsonify({"error": "month must look like 2026-12"}), 400

    @bp.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            # 281: Brute-force protection
            client_ip = get_real_ip()
            if request.headers.get('Sec-Fetch-Site') == 'cross-site':      # another site's page: not an attempt of the visitor
                return render_template('login.html', error="Přihlaste se zde."), 403
            if utils.security.is_ip_banned(client_ip) or local_account_blocked():
                service.log_event("auth_banned", f"Banned IP {client_ip} attempted login", level=logging.WARNING)
                return render_template('login.html', error="Příliš mnoho pokusů. Zkuste to později."), 429
            u, p = request.form.get('username'), request.form.get('password')
            role, src = check_credentials(u, p, allow_no_role=True)
            if src == 'ldap':
                u = ldap_name(u)
            if role:
                # 346: Zkontrolovat 2FA
                try:
                    second = state.totp_get(u)
                except Exception:                   # logged there; the password alone must not be enough
                    return render_template('login.html', error="Přihlášení teď nejde ověřit. Zkuste to za chvíli."), 503
                if second and second.get('enabled'):
                    session[_TOTP_PENDING_KEY] = {'user': u, 'role': role, 'src': src, 'since': time.time()}
                    _offer_passkey(u)
                    return render_template('login.html', totp_required=True)
                return _sign_in(u, role, src)
            register_password_failure(client_ip)
            service.log_event("auth_fail", f"Failed login attempt for {u} from {client_ip}", level=logging.WARNING)
            return render_template('login.html', error="Neplatné údaje")
        if session.get('no_role_user'):
            return redirect(url_for('main.no_role'))
        return render_template('login.html')

    def _sign_in(u, role, src):
        """After the password (and the code): the application, or the page for an account without a role."""
        if role == NO_ROLE:
            start_no_role_session(u)
            state.user_audit_seen(u, get_real_ip(), 'ldap')      # so that a superadmin finds it in Role management
            service.log_event("auth_no_role", f"User {u} signed in without a role")
            return redirect(url_for('main.no_role'))
        _complete_login(u, role, src, service)
        return redirect(url_for('main.index'))

    @bp.route('/no-role')
    def no_role():
        u = session.get('no_role_user')
        if not u or time.time() - session.get('no_role_since', 0) > 3600:
            session.pop('no_role_user', None)
            return redirect(url_for('main.login'))
        role = account_role(u, 'ldap')
        if role:                          # a superadmin has added it meanwhile
            _complete_login(u, role, 'ldap', service)
            return redirect(url_for('main.index'))
        contact = getattr(config, 'LDAP_ROLE_REQUEST_CONTACT', '')
        r = make_response(render_template('no_role.html', username=u, link=role_request_link(contact, u)))
        r.headers['Cache-Control'] = 'no-store'
        return r

    @bp.route('/login/totp', methods=['POST'])
    def login_totp():
        """346: Second login step — TOTP code verification."""
        pending = session.get(_TOTP_PENDING_KEY)
        if not pending or not pending.get('src') or time.time() - pending.get('since', 0) > 300:     # the password step is good for 5 minutes
            session.pop(_TOTP_PENDING_KEY, None)
            return redirect(url_for('main.login'))
        # 346: brute-force protection — without it the 6-digit code could be guessed without limit
        # (valid_window=1 additionally makes 3 codes valid). /login has this protection.
        with _code_lock:
            return _check_code(pending)

    def _offer_passkey(u):
        """For the template: the origins this person has a passkey for (the page shows the button only there)."""
        try:
            g.passkey_origins = sorted({p['origin'] for p in state.passkey_list(u)})
        except Exception as e:                      # the code still works
            logger.error(f"passkey_list: {e}")

    def _second_step(pending):
        """What both ways through the second step check first. -> (role, None) or (None, the page to answer with)."""
        client_ip = get_real_ip()
        if utils.security.is_ip_banned(client_ip) or local_account_blocked():
            service.log_event("auth_banned", f"Banned IP {client_ip} trying the second factor",
                              level=logging.WARNING)
            session.pop(_TOTP_PENDING_KEY, None)
            return None, (render_template('login.html', error="Příliš mnoho pokusů. Zkuste to později."), 429)
        u = pending['user']
        # The account as it is now, not as the cookie says: its role, and that it has a second factor at all.
        role = account_role(u, pending['src']) or (NO_ROLE if pending['src'] == 'ldap' else None)
        record = state.totp_get(u)
        if not role or not record or not record.get('enabled'):
            session.pop(_TOTP_PENDING_KEY, None)
            return None, redirect(url_for('main.login'))
        _offer_passkey(u)
        account = u.lower()
        # an address the person is signed in from is not shut out by somebody else's guesses (its own limit applies)
        if utils.security.code_attempts_used_up(account) and not state.session_from_address(u, client_ip):
            service.log_event("auth_banned", f"Too many wrong TOTP codes for '{u}', refused from {client_ip}",
                              level=logging.WARNING)
            return None, (render_template('login.html', totp_required=True, error="Příliš mnoho pokusů. Zkuste to později."), 429)
        return role, None

    def _wrong_second_factor(u, event, what):
        """A refused code or passkey counts the same: toward the account and toward the address."""
        client_ip = get_real_ip()
        utils.security.register_wrong_code(u.lower())
        register_password_failure(client_ip)
        service.log_event(event, f"{what} for '{u}' from {client_ip}", level=logging.WARNING)

    def _check_code(pending):
        role, refused = _second_step(pending)
        if refused:
            return refused
        code = (request.form.get('totp_code') or '').strip()
        u = pending['user']
        if state.totp_verify(u, code):
            session.pop(_TOTP_PENDING_KEY, None)
            return _sign_in(u, role, pending['src'])
        # Wrong code — count the attempt and stay on the TOTP form
        _wrong_second_factor(u, "auth_totp_fail", "Invalid TOTP code")
        return render_template('login.html', totp_required=True, error="Neplatný nebo už použitý kód. Zkuste další.")

    # ── Passkey in place of the TOTP code (second step of the sign-in) ────────────

    def _pending_second_step():
        pending = session.get(_TOTP_PENDING_KEY)
        if not pending or not pending.get('src') or time.time() - pending.get('since', 0) > 300:
            session.pop(_TOTP_PENDING_KEY, None)
            return None
        return pending

    def _login_again():
        return jsonify({"next": url_for('main.login')}), 401

    def _refused_json(refused):
        """A refusal of _second_step for the script of the page: back to the password, or wait."""
        if session.get(_TOTP_PENDING_KEY):          # too many wrong tries of this account: the step stays open
            return jsonify({"error": "too many attempts"}), 429
        return jsonify({"next": url_for('main.login')}), refused[1] if isinstance(refused, tuple) else 401

    @bp.route('/login/passkey/options', methods=['POST'])
    def login_passkey_options():
        pending = _pending_second_step()
        if not pending:
            return _login_again()
        with _code_lock:
            _, refused = _second_step(pending)
        if refused:
            return _refused_json(refused)
        u = pending['user']
        # the origin the browser says it is on only picks which keys to ask for; verification uses the stored one
        origin = str((request.get_json(silent=True) or {}).get('origin') or '')
        mine = [p for p in state.passkey_list(u) if p['origin'] == origin]
        if not mine:
            return jsonify({"error": "no passkey for this address"}), 404
        session[_PASSKEY_LOGIN], challenge = passkeys.new_challenge('login', u)
        return jsonify({"challenge": passkeys.b64(challenge), "rpId": passkeys.rp_id(origin),
                        "allow": [p['cred_id'] for p in mine]})

    @bp.route('/login/passkey', methods=['POST'])
    def login_passkey():
        pending = _pending_second_step()
        data = request.get_json(silent=True)            # JSON only: another site cannot send it without asking first
        if not pending or not isinstance(data, dict):
            return _login_again()
        with _code_lock:
            role, refused = _second_step(pending)
            if refused:
                return _refused_json(refused)
            u = pending['user']
            try:
                challenge = passkeys.take_challenge(session.pop(_PASSKEY_LOGIN, None), 'login', u)
                # among the keys of this person only: somebody else's credential is unknown here
                stored = next((p for p in state.passkey_list(u) if p['cred_id'] == data.get('id')), None)
                if not stored:
                    raise passkeys.Refused("unknown passkey")
                count = passkeys.verify_assertion(data, challenge, stored)
                if not state.passkey_used(stored['cred_id'], stored['sign_count'], count):
                    raise passkeys.Refused("the passkey changed meanwhile")
            except passkeys.Refused as e:
                _wrong_second_factor(u, "auth_passkey_fail", f"Refused passkey ({e})")
                return jsonify({"error": "passkey refused"}), 403
            session.pop(_TOTP_PENDING_KEY, None)
            return jsonify({"next": _sign_in(u, role, pending['src']).location})

    def _complete_login(u, role, src, svc):
        """Finalises the login — writes the session to the DB."""
        session.pop('no_role_user', None)
        session.pop('no_role_since', None)
        session['user'], session['role'], session['src'] = u, role, src
        session['_born'] = time.time()  # 348: absolute timeout marker
        _suuid = secrets.token_hex(16)
        session['_suuid'] = _suuid
        _ip = get_real_ip()
        state.session_register(_suuid, u, role, _ip,
                               request.headers.get('User-Agent', ''))
        if state.user_audit_login(u, _ip, 'ldap' if src == 'ldap' else 'local') and role not in ('admin', 'superadmin'):
            from .. import permissions
            permissions.ensure_minimal(u)         # only with user_scope.new_users: minimal
        svc.log_event("auth_login", f"User {u} logged in as {role}")
        new_sign_in.note(u, _ip, request.headers.get('User-Agent', ''), svc.log_event)

    @bp.route('/logout')
    def logout():
        if request.headers.get('Sec-Fetch-Site') == 'cross-site':      # a link on another site signs nobody out
            return redirect(url_for('main.index'))
        u = session.get('user', 'unknown')
        _suuid = session.get('_suuid')
        if _suuid:
            state.session_remove(_suuid)
            _REVOKED_SESSIONS.add(_suuid)
        service.log_event("auth_logout", f"User {u} logged out")
        session.clear()
        return redirect(url_for('main.login'))

    # ── 346: 2FA / TOTP management ───────────────────────────────────────────────

    @bp.route('/api/2fa/status', methods=['GET'])
    @requires_auth
    def api_2fa_status():
        """Returns the 2FA status for the logged-in user."""
        record = state.totp_get(g.username)
        return jsonify({"enabled": bool(record and record.get('enabled'))})

    @bp.route('/api/2fa/setup', methods=['POST'])
    @requires_auth
    def api_2fa_setup():
        """Generates a new TOTP secret, returns the provisioning URI + QR code (base64 PNG)."""
        if shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "This name belongs to an account of config.yaml"}), 403
        if 'user' not in session or request.headers.get('X-API-Key'):
            return jsonify({"error": "Sign in to the web interface to change 2FA"}), 403
        record = state.totp_get(g.username)
        if record and record.get('enabled'):     # a new secret starts disabled: only `disable` (with a code) may
            return jsonify({"error": "2FA is enabled — disable it first"}), 409
        import pyotp
        import qrcode
        import io
        import base64
        secret = state.totp_setup(g.username)
        instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
        totp = pyotp.TOTP(secret)
        uri = totp.provisioning_uri(name=g.username, issuer_name=f"Sentinel {instance}")
        # QR code as base64 PNG
        img = qrcode.make(uri)
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        qr_b64 = base64.b64encode(buf.getvalue()).decode()
        return jsonify({"secret": secret, "uri": uri, "qr_png_b64": qr_b64})

    def _wrong_2fa_code(what):
        client_ip = get_real_ip()
        utils.security.register_wrong_code(g.username.lower())
        register_password_failure(client_ip)
        service.log_event("auth_fail", f"Wrong TOTP code of {g.username} when {what} from {client_ip}",
                          level=logging.WARNING)

    @bp.route('/api/2fa/enable', methods=['POST'])
    @requires_auth
    def api_2fa_enable():
        """Enables 2FA after verifying the first TOTP code."""
        if shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "This name belongs to an account of config.yaml"}), 403
        if 'user' not in session or request.headers.get('X-API-Key'):
            return jsonify({"error": "Sign in to the web interface to change 2FA"}), 403
        code = (request.json or {}).get('code', '').strip()
        if not code:
            return jsonify({"error": "Code is required"}), 400
        if utils.security.code_attempts_used_up(g.username.lower()):
            return jsonify({"error": "Too many attempts. Try again later."}), 429
        if state.totp_enable(g.username, code):
            service.log_event("2fa_enabled", f"2FA enabled for {g.username}", user=g.username)
            return jsonify({"status": "ok"})
        _wrong_2fa_code("turning 2FA on")
        return jsonify({"error": "Invalid code"}), 400

    @bp.route('/api/2fa/disable', methods=['POST'])
    @requires_auth
    def api_2fa_disable():
        """Disables 2FA. Signed-in browser only; the own account needs the current code, another one a superadmin."""
        if 'user' not in session or request.headers.get('X-API-Key'):
            return jsonify({"error": "Sign in to the web interface to change 2FA"}), 403
        if shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "This name belongs to an account of config.yaml"}), 403
        data = request.get_json(silent=True) or {}
        target = str(data.get('username') or g.username)
        if target.lower() == g.username.lower():
            record = state.totp_get(g.username)
            if record and record.get('enabled'):
                # a stolen session must not guess the code: wrong ones count like at the sign-in
                if utils.security.code_attempts_used_up(g.username.lower()):
                    return jsonify({"error": "Too many attempts. Try again later."}), 429
                if not state.totp_verify(g.username, str(data.get('code') or '').strip()):
                    _wrong_2fa_code("turning 2FA off")
                    return jsonify({"error": "Invalid TOTP code"}), 403
        elif g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        state.totp_disable(target)
        service.log_event("2fa_disabled", f"2FA disabled for {target}", user=g.username)
        return jsonify({"status": "ok"})

    # ── Passkeys of the signed-in person ─────────────────────────────────────────

    def _passkey_refusal():
        """The same people as for TOTP: signed in to the web interface, with an account of their own."""
        if 'user' not in session or request.headers.get('X-API-Key'):
            return jsonify({"error": "Sign in to the web interface to change 2FA"}), 403
        if shadows_config_account(g.username, g.auth_source):
            return jsonify({"error": "This name belongs to an account of config.yaml"}), 403
        return None

    def _password_refusal(data):
        """The password again before a passkey is added or removed; wrong ones count like at the sign-in."""
        client_ip = get_real_ip()
        if utils.security.is_ip_banned(client_ip) or local_account_blocked():
            return jsonify({"error": "Too many attempts. Try again later."}), 429
        password = data.get('password')
        if isinstance(password, str) and password:
            role, src = check_credentials(g.username, password, allow_no_role=True)
            if role and src == g.auth_source:       # not the password of a namesake elsewhere
                return None
        register_password_failure(client_ip)
        service.log_event("auth_fail", f"Wrong password of {g.username} when confirming it from {client_ip}",
                          level=logging.WARNING)
        return jsonify({"error": "Invalid password"}), 403

    @bp.route('/api/reauth', methods=['POST'])
    @requires_auth
    def api_reauth():
        """The password again before an action that asks for it (auth.reauth_refusal)."""
        if 'user' not in session or request.headers.get('X-API-Key'):
            return jsonify({"error": "Only a signed-in person"}), 403
        refused = _password_refusal(request.get_json(silent=True) or {})
        if refused:
            return refused
        session['_reauth'] = time.time()
        return jsonify({"status": "ok"})

    @bp.route('/api/2fa/passkeys', methods=['GET'])
    @requires_auth
    def api_passkeys():
        refused = _passkey_refusal()
        if refused:
            return refused
        return jsonify({"passkeys": [{k: p[k] for k in ('cred_id', 'name', 'origin', 'created_at', 'last_used')}
                                     for p in state.passkey_list(g.username)]})

    @bp.route('/api/2fa/passkeys/options', methods=['POST'])
    @requires_auth
    def api_passkey_options():
        data = request.get_json(silent=True) or {}
        refused = _passkey_refusal() or _password_refusal(data)
        if refused:
            return refused
        record = state.totp_get(g.username)
        if not record or not record.get('enabled'):
            return jsonify({"error": "Turn on the authenticator app (TOTP) first"}), 409
        have = state.passkey_list(g.username)
        # a new second factor needs the current one, like turning 2FA off: a stolen session and password are not enough
        client_ip = get_real_ip()
        if utils.security.code_attempts_used_up(g.username.lower()):
            return jsonify({"error": "Too many attempts. Try again later."}), 429
        if not state.totp_verify(g.username, str(data.get('code') or '').strip()):
            utils.security.register_wrong_code(g.username.lower())
            register_password_failure(client_ip)
            service.log_event("auth_fail", f"Wrong TOTP code of {g.username} when adding a passkey from {client_ip}",
                              level=logging.WARNING)
            return jsonify({"error": "Invalid TOTP code"}), 403
        if len(have) >= passkeys.MAX_PER_USER:
            return jsonify({"error": "Too many passkeys, remove one first"}), 409
        origin = str(data.get('origin') or '')
        try:
            host = passkeys.rp_id(origin)
        except passkeys.Refused as e:
            return jsonify({"error": str(e)}), 400
        session[_PASSKEY_NEW], challenge = passkeys.new_challenge('register:' + session.get('_suuid', ''), g.username)
        instance = getattr(config, 'INSTANCE_NAME', '')
        return jsonify({"challenge": passkeys.b64(challenge), "rp": {"id": host, "name": f"Sentinel {instance}".strip()},
                        "user": {"id": passkeys.b64(hashlib.sha256(g.username.lower().encode()).digest()),
                                 "name": g.username, "displayName": g.username},
                        "algorithms": list(passkeys.ALGORITHMS),
                        "exclude": [p['cred_id'] for p in have if p['origin'] == origin]})

    @bp.route('/api/2fa/passkeys', methods=['POST'])
    @requires_auth
    def api_passkey_add():
        refused = _passkey_refusal()
        if refused:
            return refused
        data = request.get_json(silent=True) or {}
        try:
            # the ticket exists only after the password was given, in this session
            challenge = passkeys.take_challenge(session.pop(_PASSKEY_NEW, None), 'register:' + session.get('_suuid', ''),
                                                g.username)
            record = passkeys.verify_registration(data.get('credential'), challenge)
        except passkeys.Refused as e:
            return jsonify({"error": str(e)}), 400
        totp = state.totp_get(g.username)
        if not totp or not totp.get('enabled') or len(state.passkey_list(g.username)) >= passkeys.MAX_PER_USER:
            return jsonify({"error": "Not possible now"}), 409
        name = str(data.get('name') or '').strip()[:60] or 'passkey'
        if not state.passkey_add(g.username, name, record):
            return jsonify({"error": "This passkey is registered already"}), 409
        service.log_event("passkey_added", f"Passkey '{name}' added for {g.username} ({record['origin']})", user=g.username)
        return jsonify({"status": "ok"})

    @bp.route('/api/2fa/passkeys/delete', methods=['POST'])
    @requires_auth
    def api_passkey_delete():
        data = request.get_json(silent=True) or {}
        refused = _passkey_refusal() or _password_refusal(data)
        if refused:
            return refused
        if not state.passkey_delete(g.username, str(data.get('id') or '')):
            return jsonify({"error": "Not found"}), 404
        service.log_event("passkey_removed", f"Passkey removed for {g.username}", user=g.username)
        return jsonify({"status": "ok"})

    @bp.route('/api/get_status_html')
    @requires_auth
    def get_status_html_api():
        return jsonify({"html": service.get_status_html(g.user_role)})

    @bp.route('/api/root_audit', methods=['GET'])
    @requires_auth
    def get_root_audit():
        # Same rule as the ROOT channel in the lists: admin, superadmin
        # or a read key with the read:root scope.
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        with state.db_lock:
            conn = state._get_conn()
            try:
                # A global limit gave the whole window to a single busy cluster —
                # the others did not make it into the listing at all. So we take the last
                # N per cluster; the per-server window keeps the query bounded even on a table
                # with hundreds of thousands of rows.
                per_cluster = int(getattr(config, 'ROOT_AUDIT_HISTORY_PER_CLUSTER', 30))
                from .. import root_audit as _ra
                c = conn.execute(
                    "SELECT " + _ra.COLUMNS + " FROM ("
                    "  SELECT *, ROW_NUMBER() OVER (PARTITION BY server, origin = 'journal'"
                    "                            ORDER BY is_active DESC, connected_at DESC) AS rn"
                    "  FROM root_audit"
                    ") WHERE rn <= ? ORDER BY is_active DESC, connected_at DESC",
                    (per_cluster,)
                )
                from .. import api as _api
                from .. import scope_policy as _spol
                rows, _per_cluster_seen, _journal_seen = [], {}, {}
                for r in c.fetchall():
                    d = _ra.row_to_dict(r)
                    origin = d["origin"]
                    # The detector writes the cluster name straight into `server`, so
                    # there is nothing to derive it from — deriving it would also mangle it:
                    # a domain rule does not match a bare cluster name and it would fall into INFRA.
                    cluster = d["server"] if origin == 'detector' else _api.get_cluster_from_host(d["server"])
                    if not _spol.allow_row(d["server"], cluster):
                        continue                       # a user with a machine scope sees only their machines
                    # Active sessions always pass — they are why people look here.
                    if not d["is_active"]:
                        # the daily counts of the journal must not push the sessions out
                        _kept = _per_cluster_seen if origin != 'journal' else _journal_seen
                        if _kept.get(cluster, 0) >= per_cluster:
                            continue
                        _kept[cluster] = _kept.get(cluster, 0) + 1
                    d["cluster"] = cluster
                    rows.append(_ra.enrich(d))
                total = conn.execute("SELECT COUNT(*) FROM root_audit").fetchone()[0]
                # The list above is capped per machine; the machine view shows the real count.
                totals = {r[0]: r[1] for r in conn.execute("SELECT server, COUNT(*) FROM root_audit GROUP BY server")
                          if _spol.allow_row(r[0], r[0] if r[0] in _per_cluster_seen or r[0] in _journal_seen else None)}
                if _spol.allow_fn():
                    total = sum(totals.values())          # a machine scope: the count of their machines only
            finally:
                conn.close()
        if request.args.get('format') == 'v2':
            return jsonify({"rows": rows, "total": total, "server_totals": totals})
        return jsonify(rows)

    def _root_history_rows(a):
        """Root sessions matching the history filters, enriched (person, ip_info, cluster).
        Filters: server, ip, osoba (substring of key owner / fingerprint / VPN user),
        person (exact person key "kind|label"), od, do (ISO date), aktivni=1, externi=1,
        q (search in everything)."""
        from .. import root_audit as _ra
        from .. import api as _api
        where, par = [], []
        for column, param in (("server", "server"), ("ip", "ip")):
            if a.get(param):
                where.append(f"{column} = ?"); par.append(a[param])
        if a.get("od"):
            where.append("connected_at >= ?"); par.append(a["od"])
        if a.get("do"):
            where.append("connected_at <= ?"); par.append(a["do"] + "T23:59:59" if len(a["do"]) == 10 else a["do"])
        if a.get("aktivni") == "1":
            where.append("is_active = 1")
        sql = "SELECT " + _ra.COLUMNS + " FROM root_audit" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY is_active DESC, connected_at DESC LIMIT 20000"
        with state.db_lock:
            conn = state._get_conn()
            try:
                all_rows = [_ra.row_to_dict(r) for r in conn.execute(sql, par).fetchall()]
            finally:
                conn.close()
        person, q = (a.get("osoba") or "").lower(), (a.get("q") or "").lower()
        exact = a.get("person")
        out = []
        for d in all_rows:
            d = _ra.enrich(d)
            if a.get("externi") == "1" and not d["external"]:
                continue
            if person and person not in (d["osoba"]["label"] or d["osoba"]["kind"]).lower():
                continue
            if exact is not None and exact != _ra.person_key(d["osoba"]):
                continue
            if q:
                ii = d.get("ip_info") or {}
                txt = " ".join(str(x) for x in (d["server"], d["ip"], d["tty"], d["osoba"]["label"], d["jump"],
                                                ii.get("ptr"), ii.get("vpn_user"), d.get("key_fp"))).lower()
                if q not in txt:
                    continue
            d["cluster"] = d["server"] if d["origin"] == 'detector' else _api.get_cluster_from_host(d["server"])
            from .. import scope_policy as _spol
            if not _spol.allow_row(d["server"], d["cluster"]):
                continue
            out.append(d)
        return out

    @bp.route('/api/root_audit/learned', methods=['GET', 'POST'])
    @requires_auth
    def root_audit_learned():
        """Pairs of address and key the first days of the machines taught (root_logins.py). POST {ip, who, rejected}: an administrator
        says that a pair is not ours, its next login is then a finding."""
        from .. import audit, root_logins, scope_policy
        admin = g.user_role in ('admin', 'superadmin')
        if not (admin or request.method == 'GET' and g.root_scope):
            return jsonify({"error": "Forbidden"}), 403
        rows = []
        for r in root_logins.learned():
            r["hosts"] = [h for h in r["hosts"] if scope_policy.allow_row(h)]
            if r["hosts"]:
                rows.append({**r, "host": r["host"] if r["host"] in r["hosts"] else r["hosts"][0]})
        if request.method == 'GET':
            return jsonify({"rows": rows, "days": config.ROOT_LOGIN_LEARN_DAYS})
        d = request.get_json(silent=True)
        d = d if isinstance(d, dict) else {}
        ip, who, rejected = str(d.get("ip") or ""), str(d.get("who") or ""), d.get("rejected", True) is True
        if not any(r["ip"] == ip and r["who"] == who for r in rows) or not root_logins.reject(ip, who, rejected):
            return jsonify({"error": "Not found"}), 404
        audit.record("user", "root_login_reject" if rejected else "root_login_accept", ip, who)
        return jsonify({"status": "ok"})

    @bp.route('/api/root_audit/history', methods=['GET'])
    @requires_auth
    def get_root_audit_history():
        """Full history of root sessions with filters and paging (see _root_history_rows)."""
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        from .. import audit
        audit.record("read", "root_audit_history", "", "")
        a = request.args
        out = _root_history_rows(a)
        try:
            limit = max(1, min(500, int(a.get("limit", 50))))
            offset = max(0, int(a.get("offset", 0)))
        except ValueError:
            limit, offset = 50, 0
        return jsonify({"total": len(out), "rows": out[offset:offset + limit], "limit": limit, "offset": offset})

    @bp.route('/api/root_audit/people', methods=['GET'])
    @requires_auth
    def get_root_audit_people():
        """Session history grouped by person: active sessions + the last `recent`
        ended ones per person, the rest only counted (full list: history?person=)."""
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        from .. import root_audit as _ra
        a = request.args
        recent = int_param(a.get("recent"), default=3, min_val=0, max_val=50)
        groups = {}
        for d in _root_history_rows(a):
            k = _ra.person_key(d["osoba"])
            grp = groups.setdefault(k, {"key": k, "osoba": d["osoba"], "total": 0, "active": 0,
                                        "servers": set(), "last": "", "first": "", "rows": [], "ended_shown": 0})
            grp["total"] += 1
            grp["servers"].add(d["server"])
            at = d.get("connected_at") or ""
            grp["last"] = max(grp["last"], at)
            grp["first"] = min(grp["first"] or at, at)
            if d["is_active"]:
                grp["active"] += 1
                grp["rows"].append(d)
            elif grp["ended_shown"] < recent:
                grp["ended_shown"] += 1
                grp["rows"].append(d)
        people = []
        for grp in groups.values():
            grp["servers"] = sorted(grp["servers"])
            grp["hidden"] = grp["total"] - len(grp["rows"])
            del grp["ended_shown"]
            people.append(grp)
        people.sort(key=lambda x: (x["active"], x["last"]), reverse=True)
        return jsonify({"people": people, "total": sum(p["total"] for p in people), "recent": recent})

    @bp.route('/api/ai_sessions', methods=['GET'])
    @requires_auth
    def get_ai_sessions():
        """Captured AI sessions for the modal: active always, ended ones capped per machine."""
        # Who runs what on a machine, root included: the same rule as /api/root_audit.
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        per_host = int(getattr(config, 'AI_SESSIONS_HISTORY_PER_HOST', 30))
        with state.db_lock:
            conn = state._get_conn()
            try:
                # The cap applies ONLY to ended sessions. When the partition included
                # active ones too, a machine with hundreds of running processes returned 30
                # and the badge (which counts all active ones) then matched nothing
                # that was visible in the modal.
                c = conn.execute(
                    "SELECT host, username, tool, category, model, pid, cwd, cmdline,"
                    "       remote, started_at, first_seen, last_seen, ended_at, is_active FROM ("
                    "  SELECT *, ROW_NUMBER() OVER (PARTITION BY host, is_active"
                    "                               ORDER BY last_seen DESC) AS rn"
                    "  FROM ai_sessions"
                    ") WHERE is_active = 1 OR rn <= ? ORDER BY is_active DESC, last_seen DESC",
                    (per_host,))
                from .. import api as _api
                rows = []
                from .. import scope_policy as _spol
                for r in c.fetchall():
                    if not _spol.allow_row(r[0]):
                        continue
                    rows.append({
                        "host": r[0], "user": r[1], "tool": r[2], "category": r[3],
                        "model": r[4], "pid": r[5], "cwd": r[6], "cmdline": r[7],
                        "remote": r[8], "started_at": r[9], "first_seen": r[10],
                        "last_seen": r[11], "ended_at": r[12], "is_active": bool(r[13]),
                        "cluster": _api.get_cluster_from_host(r[0]),
                    })
            finally:
                conn.close()
        return jsonify(rows)

    # Who is logged in on which Socket.IO connection (sid -> (user, role)).
    _socket_users = {}
    _socket_since = {}                  # sid -> time of the connection, for the log of its end

    @socketio.on('connect')
    def handle_connect(auth=None):
        # The connection carries alert text — rejected without login.
        from flask import request as _rq
        from ..auth import socket_identity
        ident = socket_identity(auth)
        if not ident:
            logger.info("socket refused: not signed in or no right (%s)", get_real_ip())
            return False
        _socket_users[_rq.sid] = ident
        _socket_since[_rq.sid] = time.time()
        from flask_socketio import join_room
        from .. import socket_scope as _ss
        from ..auth import socket_key_tag
        _tag = socket_key_tag(auth)
        if _tag:
            _ss.remember(socketio, _rq.sid, _tag)
        elif session.get('_suuid') and session.get('user') == ident[0]:
            _ss.remember(socketio, _rq.sid, session['_suuid'])
        from ..auth import socket_access, socket_check
        _ss.watch(_rq.sid, socket_check(ident, auth))
        from .. import socket_scope
        access = socket_access(ident, auth)
        if access.unrestricted:
            join_room('auth')
            if ident[1] in ('admin', 'superadmin'):
                join_room('root')
        else:
            socket_scope.register(_rq.sid, access)       # a restricted connection gets events one by one (socket_scope.emit)
        from .. import people_messages
        from ..auth import socket_person
        person = socket_person(ident, auth)
        if person:
            people_messages.connected(_rq.sid, *person)

    @socketio.on('people_viewing')
    def handle_people_viewing(data):
        from flask import request as _rq
        from .. import people_messages
        people_messages.looks_at(_rq.sid, data.get('talk') if isinstance(data, dict) else None)

    @socketio.on('disconnect')
    def handle_disconnect(reason=None):
        from flask import request as _rq
        ident = _socket_users.pop(_rq.sid, None)
        since = _socket_since.pop(_rq.sid, None)
        if since:                           # why connections end cannot be told from the proxy's log
            logger.info("socket closed: %s after %.0f s (%s, %s)", reason, time.time() - since, ident[0], get_real_ip())
        from .. import socket_scope
        socket_scope.unregister(_rq.sid)
        from .. import people_messages
        people_messages.disconnected(_rq.sid)

    def _own_device(room_id, ident, client_ip):
        """The caller's address, or a device that is theirs (or not yet seen)."""
        if ident[1] == 'superadmin' or room_id == client_ip:
            return True
        try:
            ipaddress.ip_address(room_id)
            return False
        except ValueError:
            pass
        with global_active_clients_lock:
            seen = global_active_clients.get(room_id)
        return not seen or client_name(seen.get('user')) == ident[0]

    @socketio.on('ping_presence')
    def handle_ping_presence(data):
        from flask import request as _rq3
        room_id = client_device_id(str(data.get('room_id') or '').strip()) if isinstance(data, dict) else None
        ident = _socket_users.get(_rq3.sid)          # the name comes from the login, never from the message

        if room_id and ident and _own_device(room_id, ident, get_real_ip()):
            user = ident[0]
            client_ip = get_real_ip()
            now = time.time()
            # Record the background mobile connection among active clients
            with global_active_clients_lock:
                global_active_clients[room_id] = {
                    "user": f"{user} (Mobil)",
                    "ip": client_ip,
                    "device_id": room_id,
                    "connected_since": global_active_clients.get(room_id, {}).get("connected_since", now),
                    "last_seen": now,
                    "is_mobile": True
                }

    return bp
