import secrets as _secrets
import threading
import time
import hmac as _hmac
import hashlib as _hashlib
import urllib.parse as _urlparse
from functools import wraps
from flask import Blueprint, request, jsonify, g
from ..auth import get_real_ip, int_param, requires_auth
from .. import config_file, scope_policy, state, config, utils
from .system_tools import is_private_url
import logging
from datetime import datetime, timezone
from .errors import api_failure


_MASK = '***'      # what anyone but a superadmin sees instead of a server, account or webhook; saved back it changes nothing


def _secret(value) -> str:
    value = value or ''
    return value if not value or g.user_role == 'superadmin' else _MASK


_used_nonces: dict = {}  # 243: replay protection
_nonce_lock = threading.Lock()
_WARNED_NO_TOKEN = False  # log the missing inbound token warning only once


def _validate_outbound_webhook_url(url: str) -> str | None:
    """V2 (BEZPECNOST-2026-12): the Teams webhook URL is attacker-controlled input
    (any `admin`, see the superadmin gate below) that the server itself POSTs to —
    without this, it is an SSRF primitive against the internal network. Returns an
    error message if the URL must not be used, otherwise None."""
    if _urlparse.urlparse(url).scheme != 'https':
        return "Webhook URL musí používat https://"
    if is_private_url(url):
        return "Webhook URL nesmí mířit na privátní/interní adresu"
    return None

def _verify_signed_once(secret) -> bool:
    """inbound_webhook.require_signed: time, one-time number and body signed together, each number accepted once.
    The token alone is not enough. Used numbers are kept in memory, so a restart forgets them."""
    ts = request.headers.get('X-Webhook-Timestamp', '')
    nonce = request.headers.get('X-Webhook-Nonce', '')
    now = time.time()
    try:
        if not 8 <= len(nonce) <= 128 or abs(now - int(ts)) > 300:
            return False
    except ValueError:
        return False
    signed = f"{ts}.{nonce}.".encode("utf-8", "replace") + request.get_data()
    expected = 'sha256=' + _hmac.new(secret.encode(), signed, _hashlib.sha256).hexdigest()
    if not _secrets.compare_digest(request.headers.get('X-Webhook-Signature', '').encode("utf-8", "replace"), expected.encode()):
        return False
    with _nonce_lock:
        for k, seen in list(_used_nonces.items()):
            if now - seen > 600:                       # its time stamp is refused by now
                _used_nonces.pop(k, None)
        if "n:" + nonce in _used_nonces:
            return False
        _used_nonces["n:" + nonce] = now
    return True


def _verify_webhook_auth(source: str = '') -> bool:
    """237+243: Token/HMAC auth + replay protection via timestamp."""
    import time as _t
    # a source with a token of its own takes no other, so that one can be replaced or closed alone
    own = getattr(config, 'INBOUND_WEBHOOK_TOKENS', {})
    expected_token = own[source] if source in own else getattr(config, 'INBOUND_WEBHOOK_TOKEN', '')
    if source in own and not expected_token:
        return False
    if not expected_token:
        # SECURITY: this used to return True → 4 inbound endpoints (/api/inbound/
        # webhook|grafana|alertmanager|zabbix) were COMPLETELY open without a token and
        # anyone could insert fully controlled data into the problems table (an entry
        # point for stored XSS). Without a configured token intake is disabled.
        global _WARNED_NO_TOKEN
        if not _WARNED_NO_TOKEN:
            logger.warning(
                "Inbound webhooks rejected: inbound_webhook.token is missing in config.yaml. "
                "Set it and send it as ?token=<token> in the URL, or sign the body with "
                "HMAC-SHA256 (header X-Hub-Signature-256)."
            )
            _WARNED_NO_TOKEN = True
        return False

    if getattr(config, 'INBOUND_WEBHOOK_REQUIRE_SIGNED', False):
        return _verify_signed_once(expected_token)

    # 243: Replay protection — X-Webhook-Timestamp must not be older than 5 min
    ts_header = request.headers.get('X-Webhook-Timestamp', '')
    if ts_header:
        try:
            ts = int(ts_header)
            if abs(_t.time() - ts) > 300:
                return False
        except ValueError:
            return False
        # The nonce must distinguish two DIFFERENT alerts in the same second — the key
        # used to be only token+timestamp, so Grafana/Alertmanager sending two alerts
        # at once got a 401 on the second and the alert was silently dropped. A body
        # fingerprint solves that while keeping protection against replaying an identical request.
        import hashlib as _hl
        _body_fp = _hl.sha256(request.get_data() or b'').hexdigest()[:16]
        nonce_key = f"{expected_token[:8]}:{ts_header}:{_body_fp}"
        now = _t.time()
        if nonce_key in _used_nonces:
            return False
        _used_nonces[nonce_key] = now
        for k, seen in list(_used_nonces.items()):
            if now - seen > 600:
                _used_nonces.pop(k, None)              # another request may have removed it already

    # 1. The token in a header, or in the address for senders that cannot send one (it then stays in the logs of a reverse proxy)
    sent = request.headers.get('Authorization', '')
    for token in (sent[7:].strip() if sent[:7].lower() == 'bearer ' else '', request.args.get('token', '')):
        if token and _secrets.compare_digest(token.encode("utf-8", "replace"), expected_token.encode()):
            return True
    # 2. HMAC-SHA256 (GitHub / Alertmanager styl)
    sig_header = request.headers.get('X-Hub-Signature-256', '')
    if sig_header.startswith('sha256='):
        body = request.get_data()
        expected_sig = 'sha256=' + _hmac.new(
            expected_token.encode(), body, _hashlib.sha256
        ).hexdigest()
        if _secrets.compare_digest(sig_header.encode("utf-8", "replace"), expected_sig.encode()):
            return True
    return False

logger = logging.getLogger("sentinel.chat")

_INBOUND_BYTES = 4 << 20
_INBOUND_ALERTS = 1000        # in one request


_inbound_seen = {}     # source -> what came last; in memory only, at most one entry per webhook


def _note_inbound(source, error=None):
    seen = _inbound_seen.setdefault(source, {"count": 0, "last": None, "errors": 0, "last_error": None, "last_error_at": None})
    now = datetime.now(timezone.utc).isoformat()
    if error:
        seen.update(errors=seen["errors"] + 1, last_error=error, last_error_at=now)
    else:
        seen.update(count=seen["count"] + 1, last=now)


def _inbound(f):
    """What the four webhooks have in common: a limit of requests, the token, and a body that is what it should be."""
    @wraps(f)
    def inner():
        source = f.__name__.rsplit('_', 1)[-1]
        if not utils.security.check_rate_limit(get_real_ip(), 'webhook'):
            _note_inbound(source, "too many requests")
            return jsonify({"status": "too many requests"}), 429
        if (request.content_length or 0) > _INBOUND_BYTES:
            _note_inbound(source, "body too large")
            return jsonify({"status": "body too large"}), 413
        if not _verify_webhook_auth(source):
            _note_inbound(source, "unauthorized")
            return jsonify({"status": "unauthorized"}), 401
        data = utils.request_json(request)
        alerts = data.get('alerts') if isinstance(data, dict) else None
        if not isinstance(data, dict) or (isinstance(alerts, list) and len(alerts) > _INBOUND_ALERTS):
            _note_inbound(source, "invalid body")
            return jsonify({"status": "invalid body"}), 400
        try:
            answer = f(data)
            _note_inbound(source)
            return answer
        except (AttributeError, TypeError, KeyError, ValueError) as e:       # a text where an object should be
            logger.warning("Inbound webhook %s: a body that cannot be read (%s)", request.path, type(e).__name__)
            _note_inbound(source, "invalid body")
            return jsonify({"status": "invalid body"}), 400
    return inner


def _key_part(value, limit):
    """A value in an issue key: whole, or cut with a digest of the whole so that two long ones never meet."""
    if len(value) <= limit:
        return value
    return "%s~%s" % (value[:limit], _hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12])


def _severity(value):
    """Severity words of Grafana and AlertManager rules, mapped as those of Zabbix: a warning is medium, info is low."""
    value = value.lower()                 # not a text: the body is refused as unreadable
    return {'warning': 'medium', 'info': 'low'}.get(value, value)


def create_blueprint(service):
    bp = Blueprint('integrations', __name__)
    from . import notify_app as _phone_routes
    _phone_routes.register(bp, service)

    @bp.route('/api/inbound/status', methods=['GET'])
    @requires_auth
    def api_inbound_status():
        """When each incoming webhook was last heard from, so that a source gone quiet shows."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        return jsonify({"sources": [{"source": s, **_inbound_seen.get(s, {"count": 0, "errors": 0})}
                                    for s in ('grafana', 'alertmanager', 'webhook', 'zabbix')]})

    @bp.route('/api/integrations/<name>/status', methods=['GET'])
    @requires_auth
    def api_integration_status(name):
        allowed = {'teams', 'mqtt', 'smtp'}
        if name not in allowed:
            return jsonify({"error": "Unknown integration"}), 400
        if name == 'mqtt':
            connected = utils.mqtt_manager.connected if hasattr(utils, 'mqtt_manager') else False
            return jsonify({
                "enabled": getattr(config, 'MQTT_ENABLED', False),
                "connected": connected,
                # Without this a missing library looks the same as an
                # unreachable broker — and is fixed in a completely different way.
                "library_available": getattr(utils, 'MQTT_AVAILABLE', False),
                "host": _secret(getattr(config, 'MQTT_HOST', '')),
                "port": getattr(config, 'MQTT_PORT', 1883),
                "user": _secret(getattr(config, 'MQTT_USER', '')),
                "topic_prefix": getattr(config, 'MQTT_TOPIC_PREFIX', 'sentinel'),
            })
        elif name == 'teams':
            channels = getattr(config, 'TEAMS_CHANNELS', {})
            channel_names = [k for k, v in channels.items() if k not in ('enabled',) and isinstance(v, str) and v]
            general_wh = channels.get('general', '') if isinstance(channels, dict) else ''
            return jsonify({
                "enabled": getattr(config, 'TEAMS_ENABLED', False),
                "channels": channel_names,
                "channels_count": len(channel_names),
                "general_webhook": _secret(general_wh),
            })
        elif name == 'smtp':
            # SMTP is the instance server for users' personal e-mails, not a channel.
            return jsonify({
                "enabled": bool(getattr(config, 'SMTP_HOST', '')),
                "host": _secret(getattr(config, 'SMTP_HOST', '')),
                "port": getattr(config, 'SMTP_PORT', 587),
                "user": _secret(getattr(config, 'SMTP_USER', '')),
                "from": getattr(config, 'SMTP_FROM', ''),
            })

    @bp.route('/api/integrations/<name>/toggle', methods=['POST'])
    @requires_auth
    def api_integration_toggle(name):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        var_map = {
            'teams': 'TEAMS_ENABLED',
            'mqtt': 'MQTT_ENABLED',
        }
        if name not in var_map:
            return jsonify({"error": "Unknown integration"}), 400
        try:
            var = var_map[name]
            current = bool(getattr(config, var, False))
            new_val = not current
            # Apply in-memory — no /etc write needed
            setattr(config, var, new_val)
            # Persist to DB so the toggle survives restarts
            state.set_setting(f"integration.{name}", '1' if new_val else '0')
            service.log_event("integration_toggle", f"Integration {name} set to {new_val}", user=g.username)
            return jsonify({"status": "ok", "enabled": new_val})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/integrations/<name>/save', methods=['POST'])
    @requires_auth
    def api_integration_save(name):
        """Save configuration for an integration directly to memory + YAML."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        allowed = {'teams', 'mqtt', 'smtp'}
        if name not in allowed:
            return jsonify({"error": "Unknown integration"}), 400

        data = request.json or {}

        def _s(k): v = data.get(k); return str(v).strip() if v is not None and str(v).strip() != _MASK else None
        def _b(k): v = data.get(k); return bool(v) if v is not None else None
        def _i(k):
            try: return int(data[k]) if k in data else None
            except Exception: return None

        # (config_attr, value, yaml_path_list)
        updates = []

        if name == 'mqtt':
            if _b('enabled') is not None: updates.append(('MQTT_ENABLED', _b('enabled'), ['mqtt','enabled']))
            if _s('host'): updates.append(('MQTT_HOST', _s('host'), ['mqtt','host']))
            if _i('port'): updates.append(('MQTT_PORT', _i('port'), ['mqtt','port']))
            if _s('user') is not None: updates.append(('MQTT_USER', _s('user'), ['mqtt','user']))
            if _s('topic_prefix'): updates.append(('MQTT_TOPIC_PREFIX', _s('topic_prefix'), ['mqtt','topic_prefix']))
            if _s('pass'): updates.append(('MQTT_PASS', _s('pass'), ['mqtt','pass']))
        elif name == 'teams':
            if _b('enabled') is not None: updates.append(('TEAMS_ENABLED', _b('enabled'), ['teams_channels','enabled']))
            if _s('webhook_url'):
                _err = _validate_outbound_webhook_url(_s('webhook_url'))
                if _err:
                    return jsonify({"status": "error", "message": _err}), 400
                updates.append(('_TEAMS_GENERAL', _s('webhook_url'), ['teams_channels','general']))
            elif _s('webhook_url') == '':
                # Clearing the field back out is always allowed.
                updates.append(('_TEAMS_GENERAL', '', ['teams_channels','general']))
        elif name == 'smtp':
            if _s('host') is not None: updates.append(('SMTP_HOST', _s('host'), ['smtp','host']))
            if _i('port'): updates.append(('SMTP_PORT', _i('port'), ['smtp','port']))
            if _s('user') is not None: updates.append(('SMTP_USER', _s('user'), ['smtp','user']))
            if _s('password') is not None: updates.append(('SMTP_PASS', _s('password'), ['smtp','pass']))
            if _s('from') is not None: updates.append(('SMTP_FROM', _s('from'), ['smtp','from']))

        if not updates:
            return jsonify({"status": "error", "message": "Žádné změny k uložení"}), 400

        # A new server with the stored name and password would hand the credentials to
        # whoever runs that server; a changed Teams webhook URL hands the server's own
        # outbound requests (SSRF) to whoever controls that URL. Both are superadmin only.
        # V2 (BEZPECNOST-2026-12): _TEAMS_GENERAL used to be settable by plain `admin`.
        _creds = {'MQTT_HOST', 'MQTT_USER', 'MQTT_PASS', 'SMTP_HOST', 'SMTP_USER', 'SMTP_PASS',
                  '_TEAMS_GENERAL'}

        def _current(attr):
            # _TEAMS_GENERAL has no real config attribute (see "Apply in-memory" below);
            # its current value lives in TEAMS_CHANNELS['general'].
            if attr == '_TEAMS_GENERAL':
                tc = getattr(config, 'TEAMS_CHANNELS', {})
                return tc.get('general') if isinstance(tc, dict) else None
            return getattr(config, attr, None)

        if g.user_role != 'superadmin':
            denied = [a for a, v, _ in updates if a in _creds and v != _current(a)]
            if denied:
                return jsonify({"error": "superadmin required to change server or credentials"}), 403

        # Apply in-memory
        for attr, val, _ in updates:
            if attr == '_TEAMS_GENERAL':
                tc = getattr(config, 'TEAMS_CHANNELS', {})
                if isinstance(tc, dict): tc['general'] = val
                config.TEAMS_CHANNELS = tc
            else:
                setattr(config, attr, val)

        # Persist to YAML
        def _change(cfg_yaml):
            for _, val, path in updates:
                node = cfg_yaml
                for p in path[:-1]:
                    if p not in node or not isinstance(node[p], dict):
                        node[p] = {}
                    node = node[p]
                node[path[-1]] = val

        try:
            config_file.update(_change)
        except Exception as e:
            return jsonify({"status": "warning", "message": f"Uloženo v paměti, soubor selhal: {e}"})

        service.log_event("integration_save", f"Integration {name} config saved", user=g.username)
        return jsonify({"status": "ok"})

    @bp.route('/api/integrations/<name>/test', methods=['POST'])
    @requires_auth
    def api_integration_test(name):
        """Send a real test notification through the given integration (bypasses enabled flag)."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        allowed = {'teams', 'mqtt', 'smtp'}
        if name not in allowed:
            return jsonify({"error": "Unknown integration"}), 400

        test_msg = f"✅ Sentinel test — integrace {name} funguje. ({config.INSTANCE_NAME})"
        try:
            if name == 'teams':
                channels = getattr(config, 'TEAMS_CHANNELS', {})
                import requests as _req
                sent_to = []
                failed = []
                for ch, url in channels.items():
                    if ch == 'enabled' or not isinstance(url, str) or not url:
                        continue
                    # V2 (BEZPECNOST-2026-12): re-validate at send time too (not just
                    # on save) in case an older/edited config holds an unsafe URL, and
                    # never follow a redirect to a different (possibly internal) target.
                    if _validate_outbound_webhook_url(url):
                        failed.append(ch)
                        continue
                    try:
                        r = _req.post(url, json={"poster": "Sentinel", "location": "Channel",
                                                 "body": {"messageBody": test_msg}},
                                      headers={"Content-Type": "application/json"},
                                      timeout=10, allow_redirects=False)
                        if r.status_code >= 300:
                            failed.append(ch)
                        else:
                            sent_to.append(ch)
                    except Exception:
                        # Do NOT return str(e) here: DNS failure vs. connection refused
                        # vs. timeout vs. HTTP status on an attacker-chosen URL is an
                        # oracle for probing the internal network (V2).
                        failed.append(ch)
                if not sent_to and not failed:
                    return jsonify({"status": "error", "reply": "Žádné nakonfigurované kanály."})
                if not sent_to:
                    return jsonify({"status": "error", "reply": "Odeslání selhalo pro všechny nakonfigurované kanály."})
                reply = f"Odesláno do: {', '.join(sent_to)}"
                if failed:
                    reply += f" (selhalo: {', '.join(failed)})"
                return jsonify({"status": "ok", "reply": reply})

            elif name == 'mqtt':
                mgr = getattr(utils, 'mqtt_manager', None)
                if not mgr or not mgr.connected:
                    return jsonify({"status": "error", "reply": "MQTT není připojeno."})
                mgr.publish("test", {"message": test_msg, "source": "sentinel-test"})
                return jsonify({"status": "ok", "reply": f"Zpráva publikována na {config.MQTT_TOPIC_PREFIX}/…/test"})

            # SMTP: test e-mail to the address of the logged-in user.
            elif name == 'smtp':
                from .. import user_notify
                address = user_notify.load_settings(g.username).get("email")
                if not address:
                    return jsonify({"status": "error",
                                    "reply": "Nejdřív si v Moje notifikace nastav e-mail — test jde na něj."})
                user_notify.send_email(address, "Sentinel Test", test_msg)
                return jsonify({"status": "ok", "reply": f"Email odeslán na {address}"})

        except Exception as e:
            return jsonify({"status": "error", "reply": str(e)})

    # ── Autonomie ─────────────────────────────────────────────────────────
    @bp.route('/api/autonomy', methods=['GET'])
    @requires_auth
    def api_autonomy():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import autonomy
        if not autonomy.is_enabled():
            return jsonify({"error": "Autonomy is not enabled in the configuration"}), 404
        u = autonomy._updates_cfg()
        return jsonify({
            "enabled": True,
            "updates": {"enabled": autonomy.updates_enabled(),
                        "exclude_hosts": u.get("exclude_hosts") or [],
                        "cooldown_hours": u.get("cooldown_hours", 6),
                        "max_hosts_per_run": u.get("max_hosts_per_run", 10)},
            "history": autonomy.history(int_param(request.args.get("limit"), 200, 1, 1000)),
        })

    # ── Personal notifications (per user) ─────────────────────────────────
    # They replace the global channel switches: those applied to everyone, so when
    # anyone toggled them, they toggled them for everyone else.
    def _may_use_notifications():
        """Everybody signed in, for messages of people; a key only when it has the rights of an administrator."""
        from .. import user_notify
        key = g.get("api_key_id") is not None or g.get("client_key")
        return g.user_role in (user_notify.NOTIFY_ROLES if key else user_notify.MESSAGE_ROLES)

    def _messages_only():
        from .. import user_notify
        return g.user_role not in user_notify.NOTIFY_ROLES

    def _may_not_change_own():
        """None, or why this caller may not change the ways of a person: a stolen key must not redirect them."""
        if g.get("api_key_id") is not None or g.get("client_key"):
            return jsonify({"status": "error", "code": "key", "error": "Personal notifications cannot be changed with an API key. "
                            "Sign in with your name and password."}), 403
        return None if _may_use_notifications() else (jsonify({"error": "Forbidden"}), 403)

    def _way_error(ex, lang):
        from ..notify_web import WayError
        return ex.text(lang) if isinstance(ex, WayError) else str(ex)

    @bp.route('/api/me/notify', methods=['GET'])
    @requires_auth
    def api_me_notify_get():
        if not _may_use_notifications():
            return jsonify({"error": "Forbidden"}), 403
        from .. import notify_app, user_notify
        me = g.get("key_owner") or g.username          # a key reads the settings of its owner
        s = user_notify.load_settings(me)
        # the application is offered once a superadmin has set its service up
        ways = [w for w in user_notify.WAYS if w != "app" or notify_app.ready()]
        ready = user_notify.ready_ways(me)
        lang = request.args.get("lang") or s["lang"]
        s["smtp_ready"] = bool(getattr(config, 'SMTP_HOST', ''))
        s["crypto_ready"] = user_notify._fernet() is not None
        only = s["messages_only"] = _messages_only()
        if only:
            s["ha_hosts"] = list(user_notify.ha_hosts())          # the servers these roles may send to
        s["root_visible"] = not only and not scope_policy.root_hidden()
        s["options"] = {"categories": ["messages"] if only else list(user_notify.CATEGORIES),
                        "severities": [] if only else list(user_notify.SEVERITIES),
                        "reports": [] if only else list(user_notify.REPORTS),
                        "ways": ways,
                        # for a client that does not know the ways: only a ready one can be chosen in the table
                        "way_list": [{"id": w, "name": user_notify.WAY_NAMES[w][lang == "en"], "ready": w in ready} for w in ways]}
        from .. import aegis_block, permissions
        # The category of the attacks that go to Home Assistant with the Block button, "" when they do not
        s["attacks"] = (user_notify.channel_category(utils.channel_for_plugin("aegis_ids"))
                        if aegis_block.ha_takes_over(g.user_role)
                        and permissions.resolve(me, g.user_role).scope is None else "")
        return jsonify(s)

    @bp.route('/api/notify_log', methods=['GET'])
    @requires_auth
    def api_notify_log():
        """Sent notifications: admin sees their own and the instance channel, superadmin everything (?all=1). An operator, a
        viewer and a person limited to machines see only their messages: the rest may name what they may not see."""
        if not _may_use_notifications():
            return jsonify({"error": "Forbidden"}), 403
        from .. import notify_log
        show_all = request.args.get('all') == '1' and g.user_role == 'superadmin'
        try:
            limit = int(request.args.get('limit', 200))
        except ValueError:
            limit = 200
        return jsonify({"items": notify_log.list_entries(None if show_all else g.username,
                                                  errors_only=request.args.get('failed') == '1', limit=limit,
                                                  messages_only=_messages_only() or bool(g.get("access") and g.access.scope is not None)),
                        "can_all": g.user_role == 'superadmin'})

    @bp.route('/api/me/notify', methods=['POST'])
    @requires_auth
    def api_me_notify_save():
        no = _may_not_change_own()
        if no:
            return no
        from .. import user_notify
        data = request.get_json(silent=True) or {}
        normal = user_notify._normalize(data)
        e = user_notify.validation_errors(normal)
        if e:
            return jsonify({"status": "error", "errors": e}), 400
        try:
            out = user_notify.save_settings(g.username, g.user_role, data)
        except (ValueError, RuntimeError) as ex:
            return jsonify({"status": "error", "errors": [_way_error(ex, normal["lang"])]}), 400
        service.log_event("user_notify_save", f"Notification settings of user {g.username} saved",
                          user=g.username)
        return jsonify({"status": "ok", "undo": out.pop("undo"), "settings": out})

    @bp.route('/api/me/notify/undo', methods=['POST'])
    @requires_auth
    def api_me_notify_undo():
        no = _may_not_change_own()
        if no:
            return no
        from .. import user_notify
        data = request.get_json(silent=True)
        if not user_notify.undo_save(g.username, g.user_role, data.get("undo") if isinstance(data, dict) else ""):
            return jsonify({"status": "error", "error": "There is nothing to undo any more"}), 409
        service.log_event("user_notify_save", f"Notification settings of user {g.username} put back", user=g.username)
        return jsonify({"status": "ok"})

    @bp.route('/api/me/notify/detectors', methods=['GET'])
    @requires_auth
    def api_me_notify_detectors():
        if not _may_use_notifications() or _messages_only():
            return jsonify({"error": "Forbidden"}), 403
        from .. import user_notify
        return jsonify(user_notify.reporting_detectors(g.user_role))

    @bp.route('/api/me/notify/test', methods=['POST'])
    @requires_auth
    def api_me_notify_test():
        no = _may_not_change_own()
        if no:
            return no
        from .. import user_notify
        target = (request.get_json(silent=True) or {}).get("target", "")
        try:
            return jsonify({"status": "ok", "reply": user_notify.test(g.username, target)})
        except Exception as ex:
            return jsonify({"status": "error", "reply": _way_error(ex, user_notify.load_settings(g.username)["lang"])[:300]})

    @bp.route('/api/inbound/grafana', methods=['POST'])
    @_inbound
    def api_inbound_grafana(data):
        """184: Intake of Grafana alert webhooks (legacy and unified alerting)."""
        processed = 0

        # Unified alerting (Grafana v8+) — has an "alerts" field
        alerts = data.get('alerts')
        if isinstance(alerts, list):
            for alert in alerts:
                labels = alert.get('labels', {})
                annotations = alert.get('annotations', {})
                fingerprint = alert.get('fingerprint', '')
                alertname = labels.get('alertname', 'grafana_alert')
                instance = labels.get('instance', labels.get('job', 'grafana'))
                severity = _severity(labels.get('severity', 'warning'))
                summary = annotations.get('summary', annotations.get('description', alertname))
                status = alert.get('status', 'firing').lower()
                key = f"GRAFANA|{instance}|{alertname}|{fingerprint[:8] or 'x'}"
                channel = 'security' if severity in ('critical', 'error') else 'agent'
                if status == 'resolved':
                    state.mark_resolved(key, reason='source_recovered')
                else:
                    state.save_problem(key, {
                        "status": "active", "channel_type": channel,
                        "host": instance, "plugin_name": f"grafana_{alertname.lower()}",
                        "last_line": f"[Grafana] {summary}"[:300],
                        "severity": severity if severity in ('low','medium','high','critical') else None,
                        "missing_count": 0, "last_seen": datetime.now(timezone.utc).isoformat(),
                    })
                processed += 1
        else:
            # Legacy Grafana webhook
            state_str = data.get('state', 'alerting').lower()
            rule = data.get('ruleName', data.get('title', 'grafana_alert'))
            msg = data.get('message', '') or ', '.join(
                f"{m['metric']}={m['value']}" for m in data.get('evalMatches', [])
            ) or rule
            key = f"GRAFANA|grafana|{rule}"
            if state_str == 'ok':
                state.mark_resolved(key, reason='source_recovered')
            elif state_str not in ('paused', 'pending', 'no_data'):      # the rule itself says nothing is wrong yet
                state.save_problem(key, {
                    "status": "active", "channel_type": "agent",
                    "host": "grafana", "plugin_name": "grafana_alert",
                    "last_line": f"[Grafana] {msg}"[:300],
                    "missing_count": 0, "last_seen": datetime.now(timezone.utc).isoformat(),
                })
            processed = 1

        service.log_event("grafana_inbound", f"alerts={processed}", level=logging.DEBUG)
        return jsonify({"status": "ok", "processed": processed})

    @bp.route('/api/inbound/alertmanager', methods=['POST'])
    @_inbound
    def api_inbound_alertmanager(data):
        """194: Intake of Prometheus AlertManager webhooks."""
        alerts = data.get('alerts', [])
        processed = 0
        for alert in alerts:
            labels = alert.get('labels', {})
            annotations = alert.get('annotations', {})
            alertname = labels.get('alertname', 'am_alert')
            instance = labels.get('instance', labels.get('job', 'alertmanager'))
            severity = _severity(labels.get('severity', 'warning'))
            summary = annotations.get('summary', annotations.get('description', alertname))
            fingerprint = alert.get('fingerprint', '')
            status = alert.get('status', 'firing').lower()
            key = f"AM|{instance}|{alertname}|{fingerprint[:8] or 'x'}"
            channel = 'security' if severity in ('critical', 'error') else 'agent'
            if status == 'resolved':
                state.mark_resolved(key, reason='source_recovered')
            else:
                state.save_problem(key, {
                    "status": "active", "channel_type": channel,
                    "host": instance, "plugin_name": f"am_{alertname.lower()}",
                    "last_line": f"[AlertManager] {summary}"[:300],
                    "severity": severity if severity in ('low','medium','high','critical') else None,
                    "missing_count": 0, "last_seen": datetime.now(timezone.utc).isoformat(),
                })
            processed += 1
        service.log_event("alertmanager_inbound", f"alerts={processed}", level=logging.DEBUG)
        return jsonify({"status": "ok", "processed": processed})

    @bp.route('/api/inbound/webhook', methods=['POST'])
    @_inbound
    def api_inbound_webhook(data):
        # Mapping: source, title/message, severity, host, plugin
        host = str(data.get('host') or data.get('labels', {}).get('instance', 'external') or 'external')
        plugin = str(data.get('plugin') or data.get('labels', {}).get('alertname', 'inbound_webhook') or 'inbound_webhook')
        msg = str(data.get('message') or data.get('annotations', {}).get('summary', '') or data.get('title', '') or 'Inbound alert')
        severity = str(data.get('severity') or data.get('labels', {}).get('severity', '') or '').lower()
        channel = 'security' if severity in ('critical', 'error') else 'agent'
        key = f"INBOUND|{host}|{plugin}"
        status = str(data.get('status', 'active')).lower()
        if status in ('resolved', 'ok'):
            state.mark_resolved(key, reason='source_recovered')
            return jsonify({"status": "ok", "action": "resolved"})
        state.save_problem(key, {
            "status": "active",
            "last_line": msg[:300],
            "channel_type": channel,
            "plugin_name": plugin,
            "host": host,
            "severity": severity if severity in ('low', 'medium', 'high', 'critical') else None,
            "missing_count": 0,
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "source": "inbound_webhook",
            "raw_payload": __import__('json').dumps(data)[:500],
        })
        return jsonify({"status": "ok", "key": key})

    @bp.route('/api/inbound/zabbix', methods=['POST'])
    @_inbound
    def api_inbound_zabbix(data):
        """325: Intake of Zabbix alert webhooks (JSON format of the Zabbix Media Type Webhook)."""

        # The Zabbix webhook sends flat JSON with keys: host, hostname, trigger_name,
        # trigger_status, trigger_severity, trigger_description, event_value (1=PROBLEM, 0=OK)
        host = str(data.get('hostname') or data.get('host') or 'zabbix')
        trigger = str(data.get('trigger_name') or data.get('name') or 'zabbix_alert')
        status = str(data.get('trigger_status') or data.get('event_value') or 'PROBLEM').upper()
        severity = str(data.get('trigger_severity') or data.get('severity') or '').lower()
        desc = str(data.get('trigger_description') or data.get('message') or trigger)
        event_id = str(data.get('event_id') or data.get('eventid') or 'z')
        key = f"ZABBIX|{host}|{_key_part(trigger, 40)}|{_key_part(event_id, 40)}"
        # A finding opened under the former short key (8 characters of the event) keeps it until it is closed.
        former = f"ZABBIX|{host}|{trigger[:40]}|{event_id[:8]}"
        if former != key and (state.get_problem(former) or {}).get("status") in ("active", "validating", "acknowledged"):
            key = former

        sev_map = {'disaster': 'critical', 'high': 'high', 'average': 'medium',
                   'warning': 'low', 'information': 'low', 'not classified': 'low'}
        norm_sev = sev_map.get(severity, None)
        channel = 'security' if norm_sev == 'critical' else 'agent'

        if status in ('OK', '0', 'RESOLVED'):
            state.mark_resolved(key, reason='source_recovered')
            return jsonify({"status": "ok", "action": "resolved"})

        state.save_problem(key, {
            "status": "active", "channel_type": channel,
            "host": host, "plugin_name": f"zabbix_{trigger[:30].lower().replace(' ', '_')}",
            "last_line": f"[Zabbix] {trigger}: {desc}"[:300],
            "severity": norm_sev, "missing_count": 0,
            "last_seen": datetime.now(timezone.utc).isoformat(),
        })
        service.log_event("zabbix_inbound", f"host={host} trigger={trigger}", level=logging.DEBUG)
        return jsonify({"status": "ok", "key": key})

    return bp
