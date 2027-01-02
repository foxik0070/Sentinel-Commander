"""Working together: what one person on duty leaves to the next, and to their calendar."""
import base64
import re
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, g, jsonify, request

from .. import config, config_file, host_notes, monthly_report, scope_policy, state, user_notify, utils
from ..auth import account_role, actor, int_param, requires_auth
from .errors import api_failure
from .issues_helpers import _text_issue

CALENDAR_PATH = "/duty/calendar.ics"


def _person() -> str:
    """The login of the person signed in; "" for any key, which must not make another way in."""
    return "" if g.get("api_key_id") is not None or g.get("client_key") else str(g.get("username") or "")


_ORDER = ("critical", "high", "medium", "low")
HANDOVER_ROWS = 100
AGENT_COLUMNS = ("hostname", "category", "agent_group", "cluster", "os_name", "os_id", "agent_version", "status",
                 "last_seen", "registered_at", "privilege", "labels", "maintenance_until")


def _brief(issue) -> dict:
    return {"key": base64.urlsafe_b64encode(str(issue.get("key")).encode()).decode(), "host": issue.get("host") or "",
            "severity": user_notify.derive_severity(issue.get("channel_type"), issue.get("severity"), issue.get("status")),
            "text": _text_issue(issue)[:200], "first_seen": issue.get("first_seen"), "until": issue.get("snoozed_until"),
            "by": issue.get("acknowledged_by") or ""}


def handover(hours: int) -> dict:
    """What is open, what came in the last hours and what is put off: for whoever takes over."""
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    hidden = scope_policy.root_hidden()
    everything = [i for i in state.get_active_issues(include_snoozed=True) if not (hidden and scope_policy.is_root(i))]

    def after(stamp, limit):
        try:
            t = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        except ValueError:
            return False
        return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)) > limit
    later = [i for i in everything if i.get("snoozed_until") and after(i["snoozed_until"], now)]
    current = [i for i in everything if i not in later]
    parts = {"new": [i for i in current if after(i.get("first_seen"), since)],
             "open": [i for i in current if not after(i.get("first_seen"), since)], "snoozed": later}
    out = {"hours": hours, "counts": {k: len(v) for k, v in parts.items()}}
    for name, rows in parts.items():
        rows = sorted((_brief(i) for i in rows), key=lambda r: (_ORDER.index(r["severity"]) if r["severity"] in _ORDER else 9,
                                                                 str(r["first_seen"] or "")))
        out[name] = rows[:HANDOVER_ROWS]
    return out


_DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")
_DOMAIN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_-]{1,63})*\.?$")
MAX_WATCHED = 100


def watched_entries(data: dict):
    """(heartbeat_urls, dns_checks) from the request, checked. ValueError names the wrong entry. Keys of an entry the
    page does not edit stay as they are."""
    old = {str(e.get("name")): e for e in config.HEARTBEAT_URLS if isinstance(e, dict)}
    urls, domains, seen = [], [], set()
    for field in ("heartbeat_urls", "dns_checks"):       # refused rather than cut: saving must not lose entries
        if len(data.get(field) or []) > MAX_WATCHED:
            raise ValueError("%s: more than %d" % (field, MAX_WATCHED))
    for entry in data.get("heartbeat_urls") or []:
        name, url = str(entry.get("name") or "").strip(), str(entry.get("url") or "").strip()
        parsed = urllib.parse.urlsplit(url)
        if not name or len(name) > 60 or "|" in name or name in seen or len(url) > 500 \
                or parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(name or url or "?")
        seen.add(name)
        kept = {**old.get(name, {}), "name": name, "url": url}
        for field, top in (("timeout_s", 120), ("failures", 100)):
            if entry.get(field) in (None, ""):
                kept.pop(field, None)
                continue
            value = int(entry[field])
            if not 1 <= value <= top:
                raise ValueError(name)
            kept[field] = value
        urls.append(kept)
    for entry in data.get("dns_checks") or []:
        domain = str(entry.get("domain") or "").strip()
        types = [str(t).strip().upper() for t in entry.get("types") or ["A"]]
        if not _DOMAIN.match(domain) or any(t not in _DNS_TYPES for t in types):
            raise ValueError(domain or "?")
        domains.append({"domain": domain, "types": types})
    return urls, domains


def _watched() -> dict:
    # "heartbeat" is the name the checks give an entry without one
    return {"heartbeat_urls": [{"name": "heartbeat", **e} for e in config.HEARTBEAT_URLS if isinstance(e, dict)],
            "dns_checks": [e if isinstance(e, dict) else {"domain": str(e), "types": ["A"]} for e in config.DNS_CHECKS]}


def create_blueprint(service):
    bp = Blueprint('team', __name__)

    @bp.route('/api/duty/calendar', methods=['GET', 'POST', 'DELETE'])
    @requires_auth
    def api_duty_calendar():
        """The key of one's own duty calendar: POST makes one (shown once), DELETE revokes it."""
        from .. import duty
        user = _person()
        if not config.DUTY:
            return jsonify({"error": "not configured"}), 404
        if not user:
            return jsonify({"error": "Forbidden"}), 403
        if request.method == 'GET':
            return jsonify({"exists": duty.calendar_exists(user)})
        if request.method == 'DELETE':
            duty.calendar_revoke(user)
            service.log_event("duty_calendar", "Calendar key revoked", user=actor())
            return jsonify({"status": "ok"})
        key = duty.calendar_new(user)
        service.log_event("duty_calendar", "Calendar key created", user=actor())
        return jsonify({"status": "ok", "path": CALENDAR_PATH + "?key=" + key})

    @bp.route(CALENDAR_PATH)
    def duty_calendar():
        from .. import duty
        user = duty.calendar_owner(request.args.get("key", "")) if config.DUTY else None
        if not user or not account_role(user, default=False):
            return Response("Forbidden", 403)
        english = user_notify.load_settings(user).get("lang") == "en"
        return Response(duty.calendar(user, english), mimetype="text/calendar",
                        headers={"Cache-Control": "private, no-store"})

    @bp.route('/api/hosts/<host>/note', methods=['GET', 'POST'])
    @requires_auth
    def api_host_note(host):
        """The note of one machine. POST {text, until: "YYYY-MM-DD"}; an empty text removes it."""
        if request.method == 'GET':
            return jsonify({"note": host_notes.get(host)})
        if g.user_role not in ('operator', 'admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        data = request.get_json(silent=True) or {}
        try:
            host_notes.save(host, data.get('text'), data.get('until'), actor())
        except ValueError as e:
            return jsonify({"error": "until must be a day from today, at most a year ahead" if str(e) == "until"
                            else "too many notes"}), 400
        service.log_event("host_note", f"Note of {host[:100]} changed", user=actor())
        return jsonify({"status": "ok", "note": host_notes.get(host)})

    @bp.route('/api/handover')
    @requires_auth
    def api_handover():
        return jsonify(handover(int_param(request.args.get('hours'), 12, 1, 168)))

    @bp.route('/api/export/agents.csv')
    @requires_auth
    def export_agents_csv():
        """The inventory of machines; no tokens."""
        import csv
        import io
        from .. import api
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(AGENT_COLUMNS)
        for agent in state.get_all_agents():
            host = str(agent.get('hostname') or '')
            labels = state.get_agent_labels(host)
            row = {**agent, "cluster": api.get_cluster_from_host(host, fallback=''),
                   "labels": "; ".join("%s=%s" % kv for kv in sorted(labels.items()))}
            writer.writerow(utils.csv_row([row.get(c) if row.get(c) is not None else '' for c in AGENT_COLUMNS]))
        service.log_event("export", "Inventory of machines exported", user=actor())
        return Response(out.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=machines.csv'})

    @bp.route('/api/export/monthly.html')
    @requires_auth
    def export_monthly():
        try:
            month = monthly_report.month_of(request.args.get('month', ''))
        except ValueError:
            return jsonify({"error": "month must look like 2026-12"}), 400
        try:
            return Response(monthly_report.page(month, request.args.get('lang', 'cs')), mimetype='text/html')
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/issues/manual', methods=['POST'])
    @requires_auth
    def api_manual_finding():
        """A finding a person saw: told about like any other, closed only by a person."""
        if g.user_role not in ('operator', 'admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        data = request.get_json(silent=True) or {}
        host = str(data.get('host') or '').strip()
        text = " ".join(str(data.get('text') or '').split())[:1000]
        severity, channel = str(data.get('severity') or 'medium'), str(data.get('channel') or 'infra')
        if not host or len(host) > 100 or '|' in host or not text or severity not in _ORDER or channel not in ('infra', 'security'):
            return jsonify({"error": "host, text, severity (low-critical) and channel (infra, security) are needed"}), 400
        key = "MANUAL|%s|%s" % (host, uuid.uuid4().hex[:12])
        state.save_problem(key, {"status": "active", "channel_type": channel, "host": host, "severity": severity,
                                 "plugin_name": "manual", "last_line": text, "author": actor(),
                                 "last_seen": datetime.now(timezone.utc).isoformat()})
        if not state.get_problem(key):
            return jsonify({"error": "The finding was not stored (ignored or suppressed?)"}), 409
        service.log_event("manual_finding", f"Finding entered by hand: {host}", user=actor())
        return jsonify({"status": "ok", "key": base64.urlsafe_b64encode(key.encode()).decode()})

    @bp.route('/api/config/watched', methods=['GET', 'POST'])
    @requires_auth
    def api_config_watched():
        """The watched addresses and domains (heartbeat_urls, dns_checks of config.yaml). The server opens them itself,
        so only a superadmin."""
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        if request.method == 'GET':
            return jsonify(_watched())
        try:
            urls, domains = watched_entries(request.get_json(silent=True) or {})
        except (ValueError, TypeError, AttributeError) as e:
            return jsonify({"error": "invalid entry: %s" % str(e)[:100]}), 400
        try:
            config_file.update(lambda cfg: cfg.update(heartbeat_urls=urls, dns_checks=domains))
        except Exception as e:
            return api_failure(e)
        config.HEARTBEAT_URLS, config.DNS_CHECKS = urls, domains
        service.log_event("config", "Watched addresses and domains changed", user=actor())
        return jsonify({"status": "ok", **_watched()})

    return bp
