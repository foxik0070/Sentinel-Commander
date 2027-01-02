"""Issue routes: modal list, comments, tags, acknowledge, resolve, ignore, bulk actions, export."""
import base64
import hashlib
import os
import logging
import json
from datetime import datetime, timedelta, timezone
from flask import request, jsonify, g, Response
from ..auth import actor, requires_auth, int_param, can_read_logs, shadows_config_account
from .. import planned_changes, timeline_match
from ..scope_policy import decode_key
from .. import (state, config, utils, ai_guard)

logger = logging.getLogger("sentinel.chat")
from .issues_helpers import (_detector_name, _text_issue, _view_issue)

from .issues_render import make_modal_renderer
from .errors import api_failure
from .. import ai_runtime


def _own_comments():
    """The person whose comments are "mine" in this request, "" for a key of nobody and for a namesake from the directory."""
    from .. import people_messages
    if g.get("api_key_id") is not None:
        name = g.get("key_owner")
    else:
        name = "" if g.get("client_key") or shadows_config_account(g.username, g.get("auth_source")) else g.username
    return people_messages.canonical(name) if name else ""


def register(bp, service):
    generate_modal_issues_html = make_modal_renderer(service)

    @bp.route('/api/modal_issues/<channel>')
    @requires_auth
    def get_modal_issues_html(channel):
        if channel not in ['agent', 'root', 'security', 'infra', 'rt', 'all']:
            return jsonify({"html": "Invalid channel"}), 400
        include_snoozed = request.args.get('snoozed', '0') == '1'
        snoozed_count = state.get_snoozed_count()
        html_content = generate_modal_issues_html(channel, include_snoozed=include_snoozed)
        # the page names the version it shows; an unchanged list is not sent and not drawn again
        version = hashlib.sha256(("%s\n%s" % (snoozed_count, html_content)).encode("utf-8", "replace")).hexdigest()[:16]
        if request.args.get('v') == version:
            return Response(status=304)
        return jsonify({"html": html_content, "snoozed_count": snoozed_count, "version": version})

    @bp.route('/api/issues/reorder', methods=['POST'])
    @requires_auth
    def api_issues_reorder():
        data = request.json or {}
        channel = data.get('channel', '')
        keys = data.get('order', [])
        if channel not in ['agent', 'root', 'security', 'infra'] or not isinstance(keys, list):
            return jsonify({"error": "Invalid input"}), 400
        # keys are base64-encoded — store as-is (they identify issues)
        state.set_issue_user_order(g.username, channel, keys)
        return jsonify({"status": "ok"})

    @bp.route('/api/issues/delete_all/<channel>', methods=['POST'])
    @requires_auth
    def api_issues_delete_all(channel):
        """Delete all active problems in the given channel category."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        if channel not in ('agent', 'root', 'security', 'infra'):
            return jsonify({"status": "error", "message": "Invalid channel"}), 400
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    c = conn.execute(
                        "SELECT key FROM problems WHERE LOWER(channel_type)=? AND status='active'",
                        (channel,)
                    )
                    keys = [r[0] for r in c.fetchall()]
                    for key in keys:                      # closed by a person: the same past event stays closed
                        state.remember_closed_event(conn, key)
                    conn.execute(
                        "DELETE FROM problems WHERE LOWER(channel_type)=? AND status='active'",
                        (channel,)
                    )
                    conn.execute(
                        "UPDATE actions SET status='resolved_auto' WHERE problem_key IN ({}) AND status='pending'".format(
                            ','.join('?' * len(keys))
                        ),
                        keys
                    ) if keys else None
                    conn.commit()
                finally:
                    conn.close()
            return jsonify({"status": "ok", "deleted": len(keys)})
        except Exception as e:
            logger.error(f"delete_all error: {e}")
            return api_failure(e, "message", status="error")

    @bp.route('/api/issues/meta')
    @requires_auth
    def api_issues_meta():
        issues = state.get_active_issues(include_snoozed=True)
        channels = sorted({i.get('channel_type', '').upper() for i in issues if i.get('channel_type')})
        plugins  = sorted({i.get('plugin_name', '') for i in issues if i.get('plugin_name')})
        statuses = sorted({i.get('status', '') for i in issues if i.get('status')})
        return jsonify({"channels": channels, "plugins": plugins, "statuses": statuses, "total": len(issues)})

    @bp.route('/api/issues/snooze', methods=['POST'])
    @requires_auth
    def api_issues_snooze():
        if g.user_role not in ['admin', 'superadmin']:
            return jsonify({"error": "Forbidden"}), 403
        data = request.json or {}
        key_b64 = data.get('key')
        try:
            hours = int(data.get('hours', 4))
        except (TypeError, ValueError):
            hours = 0
        if not key_b64 or not 1 <= hours <= 168:        # the menu also offers "until morning" and "until Monday"
            return jsonify({"error": "Invalid params"}), 400
        try:
            key = decode_key(key_b64)
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        ok = state.snooze_problem(key, hours)
        if ok:
            service.log_event("issue_snooze", f"{key} put off for {hours} h by user {actor()}", user=actor())
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/channel_trend', methods=['GET'])
    @requires_auth
    def api_channel_trend():
        """New findings of each channel for the last 7 days, the oldest first: the small graphs in the menu."""
        from .. import scope_policy
        today, seen, out = datetime.now(timezone.utc).date(), set(), {}
        conn = state._get_conn()
        try:
            rows = conn.execute("SELECT key, host, channel_type, first_seen FROM problems WHERE first_seen > :d UNION ALL "
                                "SELECT key, host, channel_type, first_seen FROM issue_history WHERE first_seen > :d",
                                {"d": (today - timedelta(days=6)).isoformat()}).fetchall()
        finally:
            conn.close()
        for key, host, channel, first in rows:
            channel = str(channel or '').lower()
            if (key, first) in seen or not scope_policy.item_ok({"key": key, "host": host, "channel_type": channel}) \
                    or (channel == 'root' and scope_policy.root_hidden()):
                continue
            seen.add((key, first))
            try:
                day = 6 - (today - datetime.fromisoformat(str(first)[:10]).date()).days
            except ValueError:
                continue
            if 0 <= day <= 6:
                out.setdefault(channel, [0] * 7)[day] += 1
        return jsonify(out)

    @bp.route('/api/snoozed', methods=['GET'])
    @requires_auth
    def api_snoozed():
        """Everything that is put off, the first to return first."""
        from .. import scope_policy
        awake = {i['key'] for i in state.get_active_issues()}
        items = []
        for i in state.get_active_issues(include_snoozed=True):
            if i['key'] in awake or not i.get('snoozed_until') or not scope_policy.item_ok(i):
                continue
            if str(i.get('channel_type') or '').lower() == 'root' and scope_policy.root_hidden():
                continue
            items.append({"key": base64.b64encode(i['key'].encode()).decode(), "host": i.get('host'),
                          "title": _view_issue(i)['title'], "until": i['snoozed_until']})
        return jsonify({"items": sorted(items, key=lambda x: x["until"])})

    @bp.route('/api/issues/unsnooze', methods=['POST'])
    @requires_auth
    def api_issues_unsnooze():
        if g.user_role not in ['admin', 'superadmin']:
            return jsonify({"error": "Forbidden"}), 403
        data = request.json or {}
        key_b64 = data.get('key')
        if not key_b64:
            return jsonify({"error": "Missing key"}), 400
        try:
            key = decode_key(key_b64)
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        ok = state.unsnooze_problem(key)
        if ok:
            service.log_event("issue_unsnooze", f"{key} no longer put off, by user {actor()}", user=actor())
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/comment_counts', methods=['GET'])
    @requires_auth
    def api_comment_counts():
        from .. import scope_policy
        return jsonify({k: v for k, v in state.get_comment_counts().items() if scope_policy.key_ok(k)})

    @bp.route('/api/issues/<key_b64>/detail', methods=['GET'])
    @requires_auth
    def api_issue_detail(key_b64):
        """Issue detail and its timeline (side panel in the UI). The older
        /timeline (only comments and actions) stays for the original windows."""
        from .. import finding_advice, host_notes, issue_timeline, scope_policy
        try:
            key = decode_key(key_b64)
        except Exception:
            return jsonify({"error": "bad key"}), 400
        d = issue_timeline.data(key)
        if not d["issue"] and not d["events"]:
            return jsonify({"error": "not found"}), 404
        ch = (d["issue"] or {}).get("channel", "")
        if ch == "root" and scope_policy.root_hidden():
            return jsonify({"error": "Forbidden"}), 403
        past = d.get("resolved")
        if past and not scope_policy.item_ok(past):
            return jsonify({"error": "Forbidden"}), 403
        if past:
            stored = {"last_line": past["text"], "plugin_name": past["plugin"], "key": key}
            past["text"] = _text_issue(stored)
            past["title"] = _view_issue(stored, past["text"])["title"]
            past["plugin_label"] = _detector_name(past["plugin"])
        if d["issue"]:
            # finding text in the UI language (finding_text catalog)
            p = state.get_problem(key) or {}
            stored = {"last_line": d["issue"].get("text"), "details": p.get("details"), "plugin_name": d["issue"].get("plugin"), "key": key}
            d["issue"]["text"] = _text_issue(stored)
            d["issue"]["view"] = _view_issue(stored, d["issue"]["text"])
            d["issue"]["plugin_label"] = _detector_name(d["issue"].get("plugin"))
            d["issue"]["source_silent_since"] = state.offline_since(d["issue"].get("host"), d["issue"].get("plugin"),
                                                                    state.offline_hosts())
            d["advice"] = finding_advice.advice(d["issue"].get("plugin"), request.args.get("lang") or "cs", key)
            d["host_note"] = host_notes.get(d["issue"].get("host"))
        return jsonify(d)

    @bp.route('/api/issues/<key_b64>/comments', methods=['GET'])
    @requires_auth
    def api_get_comments(key_b64):
        try:
            key = decode_key(key_b64)
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        from .. import people_messages
        mine, admin = _own_comments(), g.user_role in ('admin', 'superadmin')
        return jsonify({"comments": [{**c, "me": me, "can_delete": admin or me} for c in state.get_issue_comments(key)
                                     for me in [bool(mine) and people_messages.comment_author(c["author"]) == mine]]})

    @bp.route('/api/issues/<key_b64>/comments', methods=['POST'])
    @requires_auth
    def api_add_comment(key_b64):
        from .. import scope_policy as _spa
        # An operator with no assigned permissions keeps commenting by role; assigned permissions replace the role.
        access = getattr(g, "access", None)
        if not (_spa.may_act() or (g.user_role == 'operator' and (access is None or access.perms is None))):
            return jsonify({"error": "Forbidden"}), 403
        try:
            key = decode_key(key_b64)
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        from .. import people_messages, people_notify
        data, me = request.get_json(silent=True), _own_comments()
        try:
            text = people_messages.clean((data if isinstance(data, dict) else {}).get('text', ''))
            people_messages.slow_down(me or actor())
        except people_messages.Refused as e:
            return jsonify(e.body), e.status
        cid = state.add_issue_comment(key, actor(), text)
        if not cid:
            return jsonify({"status": "error"})
        named, readers = people_messages.comment_added(key, me, text)
        talk = people_messages.finding_talk(key)
        people_messages.tell_live(service.socketio, readers, talk, cid, "new")
        people_notify.tell(named, talk, "c", cid)
        return jsonify({"status": "ok", "id": cid, "mentions": named})

    @bp.route('/api/issues/comments/<int:comment_id>', methods=['DELETE'])
    @requires_auth
    def api_delete_comment(comment_id):
        from .. import people_messages, people_notify, scope_policy
        comment = state.get_issue_comment(comment_id)
        if not comment or not scope_policy.key_ok(comment["problem_key"]):
            return jsonify({"error": "Not found"}), 404
        mine = _own_comments()
        if g.user_role not in ('admin', 'superadmin') and not (mine and people_messages.comment_author(comment["author"]) == mine):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_issue_comment(comment_id)
        if ok:
            people_notify.withdraw("c", comment_id)
        return jsonify({"status": "ok" if ok else "error"})

    # ── Issue Tags ──────────────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/tags', methods=['GET'])
    @requires_auth
    def api_get_tags(key_b64):
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        return jsonify({"tags": state.get_issue_tags(key)})

    @bp.route('/api/issues/<key_b64>/tags', methods=['POST'])
    @requires_auth
    def api_add_tag(key_b64):
        from .. import scope_policy as _spa
        if not _spa.may_act():
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        tag = (request.json or {}).get('tag', '').strip()
        if not tag:
            return jsonify({"error": "Tag must not be empty"}), 400
        ok = state.add_issue_tag(key, tag, actor())
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/tags/<int:tag_id>', methods=['DELETE'])
    @requires_auth
    def api_delete_tag(tag_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_issue_tag(tag_id)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/tags/all', methods=['GET'])
    @requires_auth
    def api_all_tags():
        from .. import scope_policy
        if scope_policy.allow_fn() or scope_policy.root_hidden():      # the tag cloud of the findings they may see
            cnt = {}
            for k, tags in state.get_tag_counts().items():
                if scope_policy.key_ok(k):
                    for t_ in tags:
                        cnt[t_] = cnt.get(t_, 0) + 1
            return jsonify({"tags": [{"tag": t_, "count": n} for t_, n in sorted(cnt.items(), key=lambda x: -x[1])]})
        return jsonify({"tags": state.get_all_tags()})

    @bp.route('/api/issues/tags/counts', methods=['GET'])
    @requires_auth
    def api_tag_counts():
        from .. import scope_policy
        counts = state.get_tag_counts()
        return jsonify({k: v for k, v in counts.items() if scope_policy.key_ok(k)} if isinstance(counts, dict) else counts)

    # ── Issue Acknowledge ───────────────────────────────────────────────────

    def _note_wait(key):
        """Why it waits, said when acknowledging: a comment, so that the others see it at the finding."""
        body = request.get_json(silent=True)
        reason = str(body.get('reason') or '').strip()[:200] if isinstance(body, dict) else ''
        if reason:
            state.add_issue_comment(key, actor(), '⏳ ' + reason)

    @bp.route('/api/issues/bulk_preview', methods=['POST'])
    @requires_auth
    def api_bulk_preview():
        """What a bulk action would touch: how many findings on how many machines, and which it cannot change."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        body = request.get_json(silent=True)
        keys_b64 = body.get('keys') if isinstance(body, dict) else None
        if not isinstance(keys_b64, list) or not keys_b64:
            return jsonify({"error": "no findings selected"}), 400
        open_now = {i['key']: i for i in state.get_active_issues(include_snoozed=True)}
        count, hosts, blocked = 0, set(), []
        for kb64 in keys_b64[:200]:
            try:
                issue = open_now.get(decode_key(kb64))
            except Exception:
                issue = None
            if issue is None:
                blocked.append({"title": "", "why": "gone"})
            elif body.get('action') == 'ack' and issue.get('status') == 'acknowledged':
                blocked.append({"title": "%s: %s" % (issue.get('host') or '', _view_issue(issue)['title']), "why": "acked"})
            else:
                count += 1
                hosts.add(str(issue.get('host') or '').lower())
        return jsonify({"count": count, "hosts": len(hosts), "blocked": blocked})

    @bp.route('/api/issues/<key_b64>/acknowledge', methods=['POST'])
    @requires_auth
    def api_acknowledge_issue(key_b64):
        from .. import scope_policy as _spa
        if not _spa.may_act():
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        ok = state.acknowledge_issue(key, actor())
        if ok:
            _note_wait(key)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/<key_b64>/unacknowledge', methods=['POST'])
    @requires_auth
    def api_unacknowledge_issue(key_b64):
        from .. import scope_policy as _spa
        if not _spa.may_act():
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        ok = state.unacknowledge_issue(key)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/<key_b64>/delete', methods=['POST'])
    @requires_auth
    def api_delete_issue(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        state.delete_problem(key)
        return jsonify({"status": "ok"})

    @bp.route('/api/correlate', methods=['POST'])
    @requires_auth
    def api_correlate():
        """Compares a foreign attack timeline with what Sentinel has.

        Accepts either an uploaded file (`file`) or text in the body (`text`).
        The input is FOREIGN and untrusted: nothing from it is executed, no
        reaction is created, addresses are only compared.

        Even an empty result is meaningful: an indicator we have nothing for
        is a GAP IN COVERAGE, not good news.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403

        text = ''
        file_name = ''
        f = request.files.get('file')
        if f is not None:
            file_name = os.path.basename(f.filename or 'nahrany-soubor')
            data = f.read(timeline_match.MAX_CHARS + 1)
            try:
                text = data.decode('utf-8', errors='replace')
            except Exception:
                return jsonify({"error": "file cannot be read as text"}), 400
        else:
            req_body = request.get_json(silent=True) or {}
            text = req_body.get('text') or ''
            file_name = req_body.get('name') or 'vlozeny text'
        if not (text or '').strip():
            return jsonify({"error": "empty input"}), 400

        window_minutes = int_param(request.args.get('window'), default=30, min_val=1, max_val=1440)
        try:
            result_data = timeline_match.correlate(text, window_minutes=window_minutes)
        except Exception as e:
            logger.error("[correlate] failed: %s", e)
            return jsonify({"error": "correlation failed: %s" % e}), 500

        result_data['zdroj'] = file_name
        service.log_event(
            "correlate",
            "%s: %d indicators, %d matched, %d unmatched (window %d min), user %s"
            % (file_name, result_data['souhrn']['indikatoru'],
               result_data['souhrn']['se_shodou'], result_data['souhrn']['bez_shody'],
               window_minutes, actor()))
        return jsonify(result_data)

    @bp.route('/api/correlate/explain', methods=['POST'])
    @requires_auth
    def api_correlate_explain():
        """Summary of the correlation by the model. The input is foreign, so it goes
        in as untrusted data."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        req_body = request.get_json(silent=True) or {}
        summary_data = req_body.get('result')
        if not isinstance(summary_data, dict):
            return jsonify({"error": "missing correlation result"}), 400

        try:
            dump = json.dumps(summary_data, ensure_ascii=False)[:9000]
        except Exception:
            return jsonify({"error": "result cannot be processed"}), 400

        block = ai_guard.untrusted(dump, "vysledek korelace cizi osy", max_len=9500)
        prompt = (
            "Jsi sluzebni inzenyr. Nize je vysledek porovnani cizi casove osy "
            "utoku s nasimi zaznamy.\n\n%s\n\n"
            "Odpovez strucne: (1) co z toho vyplyva, (2) ktere indikatory jsme "
            "NEVIDELI a co to znamena pro pokryti monitoringu, (3) co overit "
            "dal. Nedomyslej si data, ktera tam nejsou." % block
        )
        try:
            answer = service.execute_ollama(prompt, num_ctx=8192, max_tokens=800)
        except Exception as e:
            return jsonify({"error": "model did not respond: %s" % e}), 502
        return jsonify({"reply": (answer or '').strip()})

    @bp.route('/api/issues/<key_b64>/analyze', methods=['POST'])
    @requires_auth
    def api_analyze_issue(key_b64):
        """Send an incident for analysis INCLUDING the end of its log.

        The model used to get only the summary line of the issue, from which it is
        often impossible to tell what actually happened. The end of the log the issue
        points to gives context that the line does not have.

        The log path comes from the DB, which detectors write to, so it MUST go
        through `_safe_log_path()` — otherwise a tampered record could be used to
        read an arbitrary file. Both the log content and the issue text go to the
        model as UNTRUSTED data: an attacker writes whatever they want into the log.
        """
        if g.user_role == 'viewer':                      # the answer becomes a comment, which a viewer may not write
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        i = state.get_problem(key)
        if not i:
            return jsonify({"error": "issue does not exist"}), 404
        # The same rule as the issue detail: a ROOT finding is not for a viewer.
        from .. import channels as _channels, scope_policy
        if (_channels.issue_list({"key": key, "channel_type": i.get('channel_type')}) == 'root'
                and scope_policy.root_hidden()):
            return jsonify({"error": "Forbidden"}), 403

        det = i.get('details')
        if isinstance(det, str):
            try: det = json.loads(det)
            except Exception: det = {}
        det = det if isinstance(det, dict) else {}

        # the whole prompt is in the language of who asks: a Czech prompt kept the answer Czech for English users
        en = ai_runtime.request_lang("cs") == "en"

        def t(cs, english):
            return english if en else cs

        description = [
            "Incident: %s" % key,
            t("Uzel: %s", "Node: %s") % (i.get('host') or '?'),
            t("Detektor: %s", "Detector: %s") % (i.get('plugin_name') or '?'),
            t("Prvni vyskyt: %s", "First seen: %s") % (i.get('first_seen') or '?'),
            t("Naposledy: %s", "Last seen: %s") % (i.get('last_seen') or '?'),
            t("Vyskytu: %s", "Occurrences: %s") % (i.get('occurrence_count') or 1),
            t("Hlaseni: %s", "Report: %s") % (i.get('last_line') or ''),
        ]
        records_list = det.get('records') or i.get('records') or []
        if isinstance(records_list, list) and records_list:
            description.append(t("Zachycene adresy:", "Addresses seen:"))
            for z in records_list[:20]:
                if isinstance(z, dict):
                    description.append(t("  %s  typ=%s  pokusu=%s  naposled=%s", "  %s  type=%s  attempts=%s  last=%s") % (
                        z.get('ip', '?'), z.get('type') or z.get('types') or '',
                        z.get('count', '?'), z.get('last', '')))

        # The end of the log the issue points to.
        log_txt, log_name = '', (det.get('log_file') or '')
        if log_name and can_read_logs():
            log_path = service._safe_log_path(log_name)
            if log_path and os.path.exists(log_path):
                try:
                    content_text = utils.read_file_mmap(log_path)
                    # The excerpt is deliberately modest: on a small backend (Hailo,
                    # small gemma) a longer prompt means minutes of waiting and
                    # the user thinks the action does not work. Whoever has a
                    # powerful model raises it in the configuration.
                    _max = int(getattr(config, 'ANALYZE_LOG_CHARS', 3000) or 3000)
                    log_txt = content_text[-_max:]
                except Exception:
                    log_txt = ''

        block = ai_guard.untrusted("\n".join(description), t("popis incidentu", "incident description"), max_len=4000)
        if log_txt:
            block += "\n\n" + ai_guard.untrusted(
                log_txt, t("konec logu %s", "end of log %s") % os.path.basename(log_name),
                max_len=int(getattr(config, 'ANALYZE_LOG_CHARS', 3000) or 3000) + 500)
        else:
            block += t("\n\n(Log k tomuto incidentu nebyl dostupny.)", "\n\n(No log was available for this incident.)")

        if en:
            prompt = ("You are the engineer on duty. Below is an incident from monitoring and the end of the log it points "
                      "to.\n\n%s\n\nAnswer briefly and concretely: (1) what happened, (2) whether it is a real problem or a "
                      "false alarm and why, (3) what to check or do first. If the data are not enough to judge, say which "
                      "are missing — do not make them up." % block)
        else:
            prompt = (
                "Jsi sluzebni inzenyr. Nize je incident z monitoringu a konec logu, "
                "na ktery ukazuje.\n\n%s\n\n"
                "Odpovez strucne a konkretne: (1) co se stalo, (2) jestli to je "
                "skutecny problem nebo plany poplach a proc, (3) co overit nebo "
                "udelat jako prvni. Pokud data na posouzeni nestaci, rekni ktera "
                "chybi — nedomyslej si je." % block
            )
        try:
            answer = service.execute_ollama(prompt, num_ctx=8192, max_tokens=700)
        except Exception as e:
            return jsonify({"error": "model did not respond: %s" % e}), 502
        if not (answer or '').strip():
            return jsonify({"error": "model returned an empty response"}), 502

        # Stored as a comment, otherwise the analysis would vanish when the window closes.
        state.add_issue_comment(key, 'AI analýza (%s)' % actor(), answer.strip())
        service.log_event("issue_analyze",
                          f"{key} sent for analysis by user {actor()}"
                          + (f" with log {os.path.basename(log_name)}" if log_txt else " without log"))
        return jsonify({"status": "ok", "reply": answer.strip(),
                        "log_used": bool(log_txt),
                        "log_name": os.path.basename(log_name) if log_txt else ''})

    @bp.route('/api/issues/<key_b64>/resolve', methods=['POST'])
    @requires_auth
    def api_resolve_issue(key_b64):
        """Mark as resolved by a human.

        Differs from ignoring: resolved means "this has been handled", not
        "never report this to me again". When the detector finds the same state
        again, the issue IS CREATED AGAIN — precisely because the problem persists.
        Permanent silence is what ignoring is for.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        if not state.get_problem(key):
            return jsonify({"error": "issue does not exist"}), 404
        note = (request.get_json(silent=True) or {}).get('note', '') if request.is_json else ''
        reason = 'manual:%s' % note[:120] if note else 'manual'
        if not state.mark_resolved(key, reason=reason, resolved_by=actor()):
            return jsonify({"error": "cannot save"}), 500
        service.log_event("issue_resolve",
                          f"{key} marked as resolved by user {actor()}"
                          + (f" ({note})" if note else ""))
        return jsonify({"status": "ok", "resolved": True,
                        "resolved_by": actor()})

    @bp.route('/api/issues/<key_b64>/ignore', methods=['POST'])
    @requires_auth
    def api_ignore_issue(key_b64):
        """Ignore permanently. Enforced in save_problem, so the issue is
        not created again and sends no notification."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        reason = (request.get_json(silent=True) or {}).get('reason', '') if request.is_json else ''
        if not state.add_ignored(key, created_by=actor(), reason=reason):
            return jsonify({"error": "cannot save"}), 500
        state.delete_problem(key)
        service.ignored_issues.add(key)
        service.log_event("issue_ignore", f"{key} ignored by user {actor()}"
                                          + (f" ({reason})" if reason else ""))
        return jsonify({"status": "ok", "ignored": True})

    @bp.route('/api/issues/<key_b64>/label_color', methods=['POST'])
    @requires_auth
    def api_set_label_color(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        color = (request.json or {}).get('color', '')
        # Allowed: empty string (clear) or 6-char hex color
        import re as _re
        if color and not _re.match(r'^#[0-9a-fA-F]{6}$', color):
            return jsonify({"error": "invalid color"}), 400
        try:
            conn = state._get_conn()
            conn.execute("UPDATE problems SET label_color=? WHERE key=?", (color or None, key))
            conn.commit(); conn.close()
            return jsonify({"status": "ok"})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/issues/<key_b64>/timeline', methods=['GET'])
    @requires_auth
    def api_issue_timeline(key_b64):
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        return jsonify({"timeline": state.get_issue_timeline(key)})

    # ── Issue Severity ──────────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/severity', methods=['POST'])
    @requires_auth
    def api_set_severity(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        severity = (request.json or {}).get('severity', '').strip().lower()
        if severity not in ('low', 'medium', 'high', 'critical', ''):
            return jsonify({"error": "Invalid severity value"}), 400
        ok = state.set_issue_severity(key, severity, person=True)
        return jsonify({"status": "ok" if ok else "error"})

    # ── Issue Assignee ──────────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/assign', methods=['POST'])
    @requires_auth
    def api_assign_issue(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = decode_key(key_b64)
        except Exception: return jsonify({"error": "bad key"}), 400
        username = (request.json or {}).get('username', '').strip() or None
        ok = state.assign_issue(key, username)
        return jsonify({"status": "ok" if ok else "error"})

    # ── Bulk Acknowledge ────────────────────────────────────────────────────

    @bp.route('/api/issues/bulk_acknowledge', methods=['POST'])
    @requires_auth
    def api_bulk_acknowledge():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        keys_b64 = (request.json or {}).get('keys', [])
        count = 0
        for kb64 in keys_b64:
            try:
                key = decode_key(kb64)
                if state.acknowledge_issue(key, actor()):
                    _note_wait(key)
                    count += 1
            except Exception:
                pass
        return jsonify({"status": "ok", "acknowledged": count})

    @bp.route('/api/issues/bulk_resolve', methods=['POST'])
    @requires_auth
    def api_bulk_resolve():
        """Mark several findings as handled by a human (like /resolve, one by one). A note is required: it is what
        tells later why a whole group was closed."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        body = request.get_json(silent=True) or {}
        keys_b64 = body.get('keys') or []
        note = str(body.get('note') or '').strip()[:120]
        if not isinstance(keys_b64, list) or not keys_b64:
            return jsonify({"error": "no findings selected"}), 400
        if len(keys_b64) > 200:
            return jsonify({"error": "at most 200 findings at once"}), 400
        if not note:
            return jsonify({"error": "a note is required"}), 400
        resolved = skipped = 0
        for kb64 in keys_b64:
            try:
                key = decode_key(kb64)
            except Exception:
                skipped += 1
                continue
            if state.get_problem(key) and state.mark_resolved(key, reason='manual:%s' % note, resolved_by=actor()):
                resolved += 1
            else:
                skipped += 1
        service.log_event("issue_resolve", f"{resolved} findings marked as resolved by user {actor()} ({note})")
        return jsonify({"status": "ok", "resolved": resolved, "skipped": skipped})

    @bp.route('/api/issues/bulk_snooze', methods=['POST'])
    @requires_auth
    def api_bulk_snooze():
        """Put off several findings. hours = 0 takes it back. For an "Undo" the answer lists in `snoozed` the findings
        that were not put off before (wake them with hours = 0) and in `previous` the end of the snooze the others had
        (send it back as `restore`)."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        body = request.get_json(silent=True)
        body = body if isinstance(body, dict) else {}
        if 'restore' in body:
            return _restore_snoozes(body['restore'])
        keys_b64, hours = body.get('keys'), body.get('hours')
        if not isinstance(keys_b64, list) or not keys_b64:
            return jsonify({"error": "no findings selected"}), 400
        if len(keys_b64) > 200:
            return jsonify({"error": "at most 200 findings at once"}), 400
        if type(hours) is not int or not 0 <= hours <= 168:
            return jsonify({"error": "Invalid params"}), 400
        awake = {i['key'] for i in state.get_active_issues()}
        asleep = {i['key']: i.get('snoozed_until') for i in state.get_active_issues(include_snoozed=True)
                  if i['key'] not in awake}
        done, fresh, previous, skipped = 0, [], {}, 0
        for kb64 in keys_b64:
            try:
                key = decode_key(kb64)
            except Exception:
                skipped += 1
                continue
            if state.snooze_problem(key, hours) if hours else (state.get_problem(key) and state.unsnooze_problem(key)):
                done += 1
                if key in asleep:
                    previous[kb64] = asleep[key]
                else:
                    fresh.append(kb64)
            else:
                skipped += 1
        what = f"put off for {hours} h" if hours else "no longer put off"
        service.log_event("issue_snooze" if hours else "issue_unsnooze", f"{done} findings {what} by user {actor()}", user=actor())
        return jsonify({"status": "ok", "count": done, "skipped": skipped, "snoozed": fresh if hours else [],
                        "previous": previous if hours else {}})

    def _restore_snoozes(restore):
        """{key: end of the snooze it had}. An end that has passed meanwhile wakes the finding."""
        if not isinstance(restore, dict) or not 0 < len(restore) <= 200:
            return jsonify({"error": "1 to 200 findings"}), 400
        now, done, skipped = datetime.now(timezone.utc), 0, 0
        for kb64, until in restore.items():
            try:
                key = decode_key(kb64)
                left = datetime.fromisoformat(until) - now
                if left > timedelta(hours=168):
                    raise ValueError("too far")
            except Exception:
                skipped += 1
                continue
            if state.get_problem(key) and (state.snooze_problem(key, 0, until) if left > timedelta(0)
                                           else state.unsnooze_problem(key)):
                done += 1
            else:
                skipped += 1
        service.log_event("issue_snooze", f"snooze of {done} findings restored by user {actor()}", user=actor())
        return jsonify({"status": "ok", "count": done, "skipped": skipped})

    # ── Planned changes (planned_changes.py) ────────────────────────────────

    @bp.route('/api/issues/planned_changes', methods=['GET'])
    @requires_auth
    def api_planned_changes():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        found = planned_changes.groups(state.get_active_issues())
        for group in found:
            for f in group["findings"]:
                f["key"] = base64.b64encode(f["key"].encode()).decode()
        return jsonify({"groups": found})

    @bp.route('/api/issues/planned_changes', methods=['POST'])
    @requires_auth
    def api_confirm_planned_change():
        """Resolves exactly the listed findings. Each comes with the `rev` the person saw: one that has changed since,
        or does not qualify any more, is left open."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        body = request.get_json(silent=True)
        body = body if isinstance(body, dict) else {}
        listed, note = body.get('findings'), str(body.get('note') or '').strip()[:120]
        if not isinstance(listed, list) or not 0 < len(listed) <= 200:
            return jsonify({"error": "1 to 200 findings"}), 400
        if not note:
            return jsonify({"error": "a note is required"}), 400
        resolved = 0
        with state.db_lock:          # a report that arrives now waits: nothing unseen is closed with the finding
            seen = {c["key"]: c["rev"] for c in map(planned_changes.candidate, state.get_active_issues()) if c}
            for item in listed:
                try:
                    key, rev = decode_key(item['key']), item['rev']
                except (ValueError, KeyError, TypeError):
                    continue
                if seen.get(key) == rev and state.mark_resolved(key, reason='manual:%s' % note, resolved_by=actor()):
                    del seen[key]
                    resolved += 1
        service.log_event("issue_resolve", f"{resolved} findings confirmed as a planned change by user {actor()} ({note})")
        return jsonify({"status": "ok", "resolved": resolved, "skipped": len(listed) - resolved})

    @bp.route('/api/issues/bulk_severity', methods=['POST'])
    @requires_auth
    def api_bulk_severity():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        data = request.json or {}
        keys_b64 = data.get('keys', [])
        severity = data.get('severity', '').lower()
        if severity not in ('critical', 'high', 'medium', 'low', ''):
            return jsonify({"error": "invalid severity"}), 400
        count = 0
        try:
            conn = state._get_conn()
            for kb64 in keys_b64:
                try:
                    key = decode_key(kb64)
                    conn.execute("UPDATE problems SET severity=?, severity_person=? WHERE key=?", (severity or None, severity, key))
                    count += 1
                except Exception:
                    pass
            conn.commit(); conn.close()
        except Exception as e:
            return api_failure(e)
        return jsonify({"status": "ok", "updated": count})

    @bp.route('/api/issues/bulk_assign', methods=['POST'])
    @requires_auth
    def api_bulk_assign():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        data = request.json or {}
        keys_b64 = data.get('keys', [])
        username = data.get('username', '').strip()
        if not username:
            return jsonify({"error": "username required"}), 400
        count = 0
        try:
            conn = state._get_conn()
            for kb64 in keys_b64:
                try:
                    key = decode_key(kb64)
                    conn.execute("UPDATE problems SET assigned_to=? WHERE key=?", (username, key))
                    count += 1
                except Exception:
                    pass
            conn.commit(); conn.close()
        except Exception as e:
            return api_failure(e)
        return jsonify({"status": "ok", "assigned": count})

    # ── Issue Triage ────────────────────────────────────────────────────────

    @bp.route('/api/issues/export_csv', methods=['POST'])
    @requires_auth
    def api_issues_export_csv():
        """265: Export of selected issues to CSV."""
        d = request.get_json(silent=True) or {}
        keys = d.get('keys') or []
        if not isinstance(keys, list) or not keys:
            return jsonify({"error": "keys required"}), 400
        decoded = []
        for kb64 in keys[:500]:
            try:
                decoded.append(decode_key(kb64))
            except Exception:
                continue
        import csv
        import io
        from .. import scope_policy, user_notify
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(['key', 'channel', 'host', 'plugin', 'severity', 'status',
                    'first_seen', 'last_seen', 'occurrences', 'message'])
        with state.db_lock:
            conn = state._get_conn()
            try:
                for k in decoded:
                    row = conn.execute(
                        "SELECT key, channel_type, host, plugin_name, severity, status, "
                        "first_seen, last_seen, occurrence_count, last_line, details "
                        "FROM problems WHERE key=?", (k,)
                    ).fetchone()
                    if row and not (scope_policy.root_hidden() and scope_policy.is_root({'key': k})):
                        *row, details = row
                        row[4] = user_notify.finding_severity(row[1], row[4], details, row[3], row[9])
                        w.writerow(utils.csv_row(row))
            finally:
                conn.close()
        return Response(buf.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition': 'attachment; filename=sentinel_issues.csv'})

    @bp.route('/api/issues/triage', methods=['GET'])
    @requires_auth
    def api_issues_triage():
        return jsonify({"issues": state.get_triage_issues()})
