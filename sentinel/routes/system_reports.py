"""Routes of the system blueprint: reports. Registered from routes/system.py."""
import base64
import logging
import json
import sqlite3
import unicodedata
from datetime import datetime
from flask import request, jsonify, g, Response
from ..auth import requires_auth, int_param
from .. import ai_guard, state, config, analytics, scope_policy, user_notify
from .issues_helpers import _with_label
from .errors import api_failure, body_int

logger = logging.getLogger("sentinel.chat")


def _fold(text) -> str:
    """Lower case without diacritics, so that "sluzba" finds "služba"."""
    return "".join(c for c in unicodedata.normalize("NFKD", str(text or "").lower()) if not unicodedata.combining(c))


def register(bp, service):
    @bp.route('/api/predictions', methods=['GET'])
    @requires_auth
    def get_predictions():
        report = []
        show_hidden = request.args.get('show_hidden', '0') == '1'
        hidden = json.loads(state.get_setting('predictions.hidden_sensors', '[]'))
        data_age_warning = None
        try:
            with sqlite3.connect(state.DB_FILE) as conn:
                c = conn.cursor()
                # Try last 1 day first, otherwise last 7 days (old data)
                c.execute("SELECT DISTINCT metric, category FROM telemetry WHERE timestamp >= date('now','-1 day') AND julianday(timestamp) > julianday('now','-1 day')")
                metrics = c.fetchall()
                if not metrics:
                    c.execute("SELECT DISTINCT metric, category FROM telemetry WHERE timestamp >= date('now','-7 day') AND julianday(timestamp) > julianday('now','-7 day')")
                    metrics = c.fetchall()
                    if metrics:
                        last_ts = c.execute("SELECT MAX(timestamp) FROM telemetry").fetchone()[0]
                        data_age_warning = f"Poslední telemetrie: {(last_ts or '?')[:16]}. Zkontroluj log soubory a agenty."
            for metric, cat in metrics:
                hist = state.get_metric_history(metric, limit=20)
                if not hist: continue
                current = hist[-1]
                status, msg = analytics.analyze_trend(metric, current, cat)
                is_hidden = metric in hidden
                if is_hidden and not show_hidden:
                    continue
                report.append({"metric": metric, "category": cat, "value": current, "status": status, "message": msg or "Stabilní", "history": hist, "hidden": is_hidden})
        except Exception as e:
            logger.exception(f"Error in predictions: {e}")
        return jsonify({"data": report, "hidden_count": len(hidden), "data_age_warning": data_age_warning})

    @bp.route('/api/predictions/overview', methods=['GET'])
    @requires_auth
    def api_predictions_overview():
        """What will happen / what is changing / how many are stable (from hw_daily)."""
        from .. import predictions
        from ..state_base import _get_conn
        try:
            horizon = max(1, int_param(request.args.get('horizon'), 30, 1, 730))
        except ValueError:
            horizon = 30
        c = _get_conn()
        try:
            fn = predictions.sensor_overview if request.args.get('zdroj') == 'senzory' else predictions.overview
            return jsonify(fn(c, lang=request.args.get('lang') or 'cs', horizon=horizon,
                              host=request.args.get('host') or None))
        finally:
            c.close()

    @bp.route('/api/predictions/host', methods=['GET'])
    @requires_auth
    def api_predictions_host():
        """Metric series of one machine + a forecast."""
        from .. import predictions
        from ..state_base import _get_conn
        host = request.args.get('host') or ''
        if not host:
            return jsonify({"error": "host"}), 400
        try:
            dni = max(1, int_param(request.args.get('days'), 30, 1, 180))
        except ValueError:
            dni = 30
        c = _get_conn()
        try:
            if request.args.get('zdroj') == 'senzory':
                return jsonify(predictions.sensor_group_detail(c, host, days=dni, lang=request.args.get('lang') or 'cs'))
            return jsonify(predictions.host_detail(c, host, days=dni, lang=request.args.get('lang') or 'cs'))
        finally:
            c.close()

    @bp.route('/api/predictions/toggle_hidden', methods=['POST'])
    @requires_auth
    def predictions_toggle_hidden():
        if g.user_role not in ['admin', 'superadmin']:
            return jsonify({'status': 'error', 'message': 'Unauthorized'}), 403
        metric = (request.json or {}).get('metric', '').strip()
        if not metric:
            return jsonify({'status': 'error', 'message': 'metric required'}), 400
        hidden = json.loads(state.get_setting('predictions.hidden_sensors', '[]'))
        if metric in hidden:
            hidden.remove(metric)
            action = 'shown'
        else:
            hidden.append(metric)
            action = 'hidden'
        state.set_setting('predictions.hidden_sensors', json.dumps(hidden))
        return jsonify({'status': 'ok', 'action': action, 'hidden_count': len(hidden)})

    @bp.route('/api/predictions/reset_hidden', methods=['POST'])
    @requires_auth
    def predictions_reset_hidden():
        if g.user_role not in ['admin', 'superadmin']:
            return jsonify({'status': 'error', 'message': 'Unauthorized'}), 403
        state.set_setting('predictions.hidden_sensors', '[]')
        return jsonify({'status': 'ok'})

    @bp.route('/api/alerts/host_heatmap', methods=['GET'])
    @requires_auth
    def api_host_heatmap():
        days = int_param(request.args.get('days'), 7, 1, 30)
        return jsonify({"data": state.get_host_heatmap(days, without_root=scope_policy.root_hidden()), "days": days})

    @bp.route('/api/alerts/timeline', methods=['GET'])
    @requires_auth
    def api_alerts_timeline():
        days = int_param(request.args.get('days'), 7, 1, 30)
        return jsonify(state.get_alert_timeline(days=days))

    @bp.route('/api/telemetry/compare', methods=['POST'])
    @requires_auth
    def api_telemetry_compare():
        """Metric comparison: baseline window vs. current window (avg/min/max, % change)."""
        d = request.get_json(silent=True) or {}
        metric = str(d.get('metric', '')).strip()
        if not metric:
            return jsonify({"error": "metric is required"}), 400
        base_end = int_param(d.get('baseline_hours'), 48, 1, 24 * 90)   # how many hours back the baseline ends
        base_len = int_param(d.get('baseline_len'), 24, 1, 24 * 30)
        cur_len = int_param(d.get('current_len'), 24, 1, 24 * 30)

        def _window(offset_h, len_h):
            row = conn.execute(
                "SELECT AVG(value), MIN(value), MAX(value), COUNT(*) FROM telemetry "
                "WHERE metric=? AND timestamp >= date('now', ?) AND julianday(timestamp) >= julianday('now', ?) "
                "AND julianday(timestamp) < julianday('now', ?)",
                (metric, f'-{offset_h + len_h} hours', f'-{offset_h + len_h} hours', f'-{offset_h} hours')
            ).fetchone()
            avg, mn, mx, cnt = row
            r2 = lambda v: round(v, 2) if v is not None else None
            return {"avg": r2(avg), "min": r2(mn), "max": r2(mx), "count": cnt}

        conn = state._get_conn()
        try:
            baseline = _window(base_end, base_len)
            current = _window(0, cur_len)
        finally:
            conn.close()
        pct = None
        if baseline["avg"] and current["avg"] is not None and baseline["avg"] != 0:
            pct = round((current["avg"] - baseline["avg"]) / abs(baseline["avg"]) * 100, 1)
        return jsonify({"metric": metric, "baseline": baseline, "current": current, "pct": pct})

    @bp.route('/api/predictions/capacity', methods=['GET'])
    @requires_auth
    def api_predictions_capacity():
        """Capacity forecast: linear trend of disk/RAM metrics → time to 100 % (TTC)."""
        days = int_param(request.args.get('days'), 3, 1, 30)
        conn = state._get_conn()
        try:
            metrics = conn.execute(
                "SELECT DISTINCT category, metric FROM telemetry "
                "WHERE timestamp >= date('now', ?) AND julianday(timestamp) >= julianday('now', ?) "
                "AND (metric LIKE '%disk%' OR metric LIKE '%ram%' OR metric LIKE '%mem%' "
                "     OR metric LIKE '%storage%' OR metric LIKE '%usage%' OR metric LIKE '%pct%')",
                (f'-{days} days', f'-{days} days')
            ).fetchall()
            preds = []
            for cat, met in metrics[:60]:
                rows = conn.execute(
                    "SELECT strftime('%s', timestamp), value FROM telemetry "
                    "WHERE category=? AND metric=? AND timestamp >= date('now', ?) AND julianday(timestamp) >= julianday('now', ?) "
                    "ORDER BY timestamp",
                    (cat, met, f'-{days} days', f'-{days} days')
                ).fetchall()
                if len(rows) < 8:
                    continue
                xs = [float(r[0]) for r in rows]
                ys = [float(r[1]) for r in rows]
                n = len(xs)
                mean_x, mean_y = sum(xs) / n, sum(ys) / n
                denom = sum((x - mean_x) ** 2 for x in xs)
                if denom == 0:
                    continue
                slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denom
                change_per_h = slope * 3600
                current = ys[-1]
                ttc_hours = None
                # TTC only for percentage metrics growing towards 100 %
                if change_per_h > 0.001 and 0 <= current <= 100:
                    ttc_hours = round((100 - current) / change_per_h, 1)
                    if ttc_hours > 24 * 365:
                        ttc_hours = None
                status = 'ok'
                if ttc_hours is not None:
                    status = 'critical' if ttc_hours < 48 else ('warning' if ttc_hours < 24 * 7 else 'ok')
                preds.append({
                    "category": cat, "metric": met,
                    "current": round(current, 1),
                    "change_per_h": round(change_per_h, 3),
                    "ttc_hours": ttc_hours,
                    "status": status,
                })
        finally:
            conn.close()
        preds.sort(key=lambda p: (p["ttc_hours"] is None, p["ttc_hours"] or 0))
        return jsonify({"predictions": preds, "days": days})

    @bp.route('/api/reports/monthly_trend', methods=['GET'])
    @requires_auth
    def api_monthly_trend():
        """111: Issue counts for each month of the last 12 months."""
        try:
            conn = state._get_conn()
            rows = conn.execute("""
                SELECT strftime('%Y-%m', last_seen) AS month,
                       channel_type,
                       COUNT(*) AS cnt
                FROM (
                    SELECT last_seen, channel_type FROM problems
                    UNION ALL
                    SELECT last_seen, channel_type FROM issue_history
                )
                WHERE julianday(last_seen) >= julianday('now', '-12 months')
                GROUP BY month, channel_type
                ORDER BY month ASC
            """).fetchall()
            conn.close()
            # Build the structure {month: {channel: count}}
            data: dict = {}
            for month, ch, cnt in rows:
                data.setdefault(month, {})[ch or 'unknown'] = cnt
            months = sorted(data.keys())
            return jsonify({"months": months, "data": data})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/reports/sla_compliance', methods=['GET'])
    @requires_auth
    def api_sla_compliance():
        """112: % of issues resolved within SLA over the last N days."""
        days = int_param(request.args.get('days'), 30, 1, 365)
        sla_rules = getattr(config, 'SLA_RULES', {})
        if not sla_rules:
            return jsonify({"error": "No SLA rules in config.yaml"}), 400
        try:
            conn = state._get_conn()
            result = []
            for channel, sla_hours in sla_rules.items():
                # Resolved issues: resolution time = resolved_at - first_seen
                resolved = conn.execute("""
                    SELECT COUNT(*) as total,
                           SUM(CASE WHEN (julianday(resolved_at) - julianday(first_seen)) * 24 <= ? THEN 1 ELSE 0 END) as within_sla
                    FROM issue_history
                    WHERE LOWER(channel_type) = ?
                      AND julianday(resolved_at) >= julianday('now', ?)
                      AND first_seen IS NOT NULL AND resolved_at IS NOT NULL
                """, (sla_hours, channel.lower(), f'-{days} days')).fetchone()
                total = resolved[0] or 0
                within = resolved[1] or 0
                pct = round(within / total * 100, 1) if total > 0 else None
                # Active SLA breaches
                breaches = conn.execute("""
                    SELECT COUNT(*) FROM problems
                    WHERE LOWER(channel_type) = ?
                      AND status = 'active'
                      AND first_seen IS NOT NULL
                      AND (julianday('now') - julianday(first_seen)) * 24 > ?
                """, (channel.lower(), sla_hours)).fetchone()[0]
                result.append({
                    "channel": channel,
                    "sla_hours": sla_hours,
                    "resolved_total": total,
                    "resolved_within_sla": within,
                    "compliance_pct": pct,
                    "active_breaches": breaches,
                })
            conn.close()
            return jsonify({"days": days, "sla_compliance": result})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/reports/plugin_efficiency', methods=['GET'])
    @requires_auth
    def api_plugin_efficiency():
        """113: True/false positive counts per plugin (acknowledged = TP, ignored = FP)."""
        days = int_param(request.args.get('days'), 30, 1, 365)
        try:
            conn = state._get_conn()
            not_root = "AND lower(coalesce(channel_type,'')) != 'root'" if scope_policy.root_hidden() else ""
            # Active issues per plugin with the acknowledged flag (TP proxy)
            counts = {}
            for plugin, acked, *one in conn.execute(f"""
                SELECT plugin_name, acknowledged_by IS NOT NULL, channel_type, severity, details, plugin_name, last_line
                FROM problems
                WHERE julianday(last_seen) >= julianday('now', ?)
                  AND plugin_name IS NOT NULL {not_root}
            """, (f'-{days} days',)):
                n = counts.setdefault(plugin, [0, 0, 0])
                n[0] += 1
                n[1] += acked
                n[2] += user_notify.finding_severity(*one) in ('high', 'critical')
            active = sorted(((p, *n) for p, n in counts.items()), key=lambda x: -x[1])
            # Resolved issues over the same period
            resolved = conn.execute(f"""
                SELECT plugin_name, COUNT(*) as resolved_cnt
                FROM issue_history
                WHERE julianday(last_seen) >= julianday('now', ?)
                  AND plugin_name IS NOT NULL {not_root}
                GROUP BY plugin_name
            """, (f'-{days} days',)).fetchall()
            conn.close()
            res_map = {r[0]: r[1] for r in resolved}
            data = []
            for plugin, total, acked, high_sev in active:
                data.append({
                    "plugin": plugin,
                    "active": total,
                    "acknowledged": acked,
                    "high_severity": high_sev,
                    "resolved": res_map.get(plugin, 0),
                    "ack_rate_pct": round(acked / total * 100, 1) if total > 0 else 0,
                })
            return jsonify({"days": days, "plugins": _with_label(data)})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/export/prometheus_rules.yaml', methods=['GET'])
    @requires_auth
    def api_export_prometheus_rules():
        """070: Generates Prometheus alerting rules from the SLA and escalation config."""
        sla = getattr(config, 'SLA_RULES', {})
        escalation = getattr(config, 'ESCALATION_RULES', [])
        instance = getattr(config, 'INSTANCE_NAME', 'sentinel')
        lines = [
            "# Sentinel Commander — Prometheus Alerting Rules",
            f"# Instance: {instance}  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            "groups:",
            "  - name: sentinel_sla",
            "    rules:",
        ]
        for channel, hours in sla.items():
            lines += [
                f'    - alert: SentinelSLABreach_{channel.upper()}',
                '      expr: >',
                f'        sentinel_active_issues_total{{channel="{channel}"}} > 0',
                f'      for: {int(hours)}h',
                '      labels:',
                '        severity: warning',
                f'        channel: {channel}',
                f'        instance: {instance}',
                '      annotations:',
                f'        summary: "SLA breach: {channel} issues open > {hours}h"',
                f'        description: "Channel {channel} has issues exceeding {hours}h SLA threshold"',
                '',
            ]
        if escalation:
            lines += ["  - name: sentinel_escalation", "    rules:"]
            for rule in escalation:
                if not isinstance(rule, dict): continue
                ch = rule.get('channels', '*')
                after_h = rule.get('after_hours', 24)
                sev = rule.get('severity', 'high')
                lines += [
                    f'    - alert: SentinelEscalation_{sev.upper()}_{str(ch).replace("*","ALL").replace(",","_")}',
                    '      expr: sentinel_active_issues_total > 0',
                    f'      for: {int(after_h)}h',
                    '      labels:',
                    f'        severity: {sev}',
                    f'        channels: "{ch}"',
                    '      annotations:',
                    f'        summary: "Sentinel escalation after {after_h}h (channels: {ch})"',
                    '',
                ]
        content = '\n'.join(lines)
        return Response(content, mimetype='text/plain',
                        headers={'Content-Disposition': 'attachment; filename=sentinel_rules.yaml'})

    @bp.route('/api/channel-colors', methods=['GET'])
    @requires_auth
    def api_channel_colors():
        return jsonify({"colors": getattr(config, 'CHANNEL_COLORS', {})})

    @bp.route('/api/host/<path:hostname>', methods=['GET'])
    @requires_auth
    def api_host_card(hostname):
        """Host card (agent, incidents, AI sessions, telemetry)."""
        import re as _re
        if not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", hostname or ""):
            return jsonify({"error": "invalid host"}), 400
        from .. import host_card
        return jsonify(host_card.data(hostname, g.user_role))

    @bp.route('/api/overview', methods=['GET'])
    @requires_auth
    def api_overview():
        """Landing overview (tiles, trend, what's new, heatmap) in one request."""
        from .. import overview
        return jsonify(overview.data(g.user_role, (request.args.get('since') or '')[:40], getattr(g, 'access', None)))

    @bp.route('/api/display', methods=['GET'])
    @requires_auth
    def api_display():
        """Everything a wall display shows, with an ETag: an unchanged picture is an empty 304 (display.py)."""
        from .. import display, display_settings, permissions
        from .alert_app import _refusal
        out = display.data(getattr(g, 'access', None) or permissions.FULL, g.get("key_owner") or g.username or "",
                           not _refusal())
        if g.get("api_key_id") is not None:                  # settings made for this display in the web
            settings = display_settings.for_display(g.api_key_id, request.headers.get("X-Display-Controls"),
                                                    request.headers.get("X-Dashboard-Version", ""))
            if settings is not None:
                out["settings"] = settings
        r = jsonify(out)
        r.headers["Cache-Control"] = "private, no-cache"
        r.add_etag()
        return r.make_conditional(request)

    @bp.route('/api/reports/capacity_plan', methods=['POST'])
    @requires_auth
    def api_capacity_plan():
        """163: AI interprets telemetry and proposes upgrade/resize recommendations."""
        d = request.json or {}
        days = min(body_int(d, 'days', 7), 30)

        try:
            conn = state._get_conn()
            # Aggregate key metrics per host/category — avg, max, last value
            rows = conn.execute("""
                SELECT category, metric,
                       AVG(value) as avg_val, MAX(value) as max_val,
                       MIN(timestamp) as first_ts, MAX(timestamp) as last_ts,
                       COUNT(*) as samples
                FROM (
                    SELECT category, metric, value, timestamp
                    FROM telemetry
                    WHERE timestamp >= date('now', ?) AND julianday(timestamp) >= julianday('now', ?)
                    ORDER BY timestamp DESC
                )
                WHERE metric IN ('cpu_pct','ram_pct','disk_pct','cpu','mem','disk',
                                 'swap_pct','load_avg','iops','net_rx','net_tx')
                   OR metric LIKE '%cpu%' OR metric LIKE '%mem%' OR metric LIKE '%disk%'
                   OR metric LIKE '%ram%'
                GROUP BY category, metric
                ORDER BY category, metric
            """, (f'-{days} days',) * 2).fetchall()
            conn.close()
        except Exception as e:
            return jsonify({"error": f"DB error: {e}"}), 500

        if not rows:
            return jsonify({"report": None, "message": "Žádná telemetrie za zvolené období."})

        # Build summary per host
        host_data: dict = {}
        for cat, metric, avg_v, max_v, first_ts, last_ts, samples in rows:
            host_data.setdefault(cat, []).append({
                "metric": metric, "avg": round(avg_v, 1),
                "max": round(max_v, 1), "samples": samples
            })

        # Format summary for AI
        lines = []
        for host, metrics in host_data.items():
            lines.append(f"\nHost: {host}")
            for m in metrics:
                lines.append(f"  {m['metric']}: avg={m['avg']} max={m['max']} (n={m['samples']})")

        summary = "\n".join(lines)
        prompt = (
            f"Jsi expert na kapacitní plánování serverů. Analyzuj telemetrii za posledních {days} dní "
            "a navrhni konkrétní doporučení pro upgrade, resize nebo optimalizaci.\n\n"
            f"TELEMETRIE:\n{ai_guard.untrusted(summary, 'telemetrie', max_len=20000)}\n\n"
            "Pro každý host kde vidíš problém nebo riziko napiš doporučení ve formátu:\n"
            "HOST: <hostname>\n"
            "PROBLÉM: <co je špatně nebo rizikové>\n"
            "DOPORUČENÍ: <konkrétní akce — upgrade RAM, přidat disk, optimalizovat CPU atd.>\n"
            "PRIORITA: <high/medium/low>\n\n"
            "Pokud jsou data v normálu, řekni to. Maximálně 10 doporučení."
        )

        try:
            raw = service.execute_ollama(prompt, num_ctx=3000, max_tokens=800)
        except Exception as e:
            return jsonify({"error": f"AI error: {e}"}), 500

        # Parse structured blocks from AI response
        blocks = []
        current = {}
        for line in raw.splitlines():
            line = line.strip()
            for key, field in [("HOST:", "host"), ("PROBLÉM:", "problem"),
                                ("DOPORUČENÍ:", "recommendation"), ("PRIORITA:", "priority")]:
                if line.upper().startswith(key.upper()):
                    current[field] = line[len(key):].strip()
                    break
            if current.get("recommendation") and current.get("host"):
                blocks.append(current)
                current = {}
        if current.get("host"):
            blocks.append(current)

        return jsonify({
            "report": raw,
            "blocks": blocks,
            "hosts_analyzed": len(host_data),
            "days": days,
        })

    @bp.route('/api/search', methods=['GET'])
    @requires_auth
    def api_global_search():
        """376: Fulltext search across issues, agents, wiki."""
        q = request.args.get('q', '').strip()
        if not q or len(q) < 2:
            return jsonify({"results": []})
        limit = int_param(request.args.get('limit', 20), 20, 1, 50)
        results, older = [], []
        try:
            conn = state._get_conn()
            conn.create_function("fold", 1, _fold, deterministic=True)
            like = "%" + _fold(q).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            def match(*cols):
                return "(" + " OR ".join(f"fold({c}) LIKE ? ESCAPE '\\'" for c in cols) + ")", (like,) * len(cols)
            def rows(sql, args):
                cur = conn.execute(sql, args)
                names = [d[0] for d in cur.description]
                return [dict(zip(names, r)) for r in cur.fetchall()]
            where, args = match("host", "last_line", "plugin_name")
            for r in rows(f"SELECT key, host, plugin_name, last_line, channel_type FROM problems WHERE {where} AND status IN ('active','acknowledged') LIMIT ?", args + (limit * 5,)):
                if not scope_policy.item_ok(r):          # ROOT and machines outside the caller's scope
                    continue
                results.append({"type": "issue", "icon": "triangle-exclamation", "title": f"{r['host']}: {(r['last_line'] or '')[:60]}", "subtitle": (r['channel_type'] or '').upper(), "key": r['key']})
            where, args = match("hostname")
            for r in rows(f"SELECT hostname, status FROM agents WHERE {where} LIMIT ?", args + (limit // 2,)):
                if not scope_policy.allow_row(r['hostname']):
                    continue
                results.append({"type": "agent", "icon": "server", "title": r['hostname'], "subtitle": r['status'], "key": r['hostname']})
            where, args = match("title", "content")
            for r in rows(f"SELECT slug, title FROM wiki_pages WHERE {where} LIMIT ?", args + (limit // 4,)):
                results.append({"type": "wiki", "icon": "book", "title": r['title'], "subtitle": "Wiki", "key": r['slug']})

            # what was already solved once: resolved findings and the comments people wrote
            where, args = match("host", "last_line", "plugin_name")
            seen = set()
            for r in rows(f"SELECT key, host, last_line, channel_type, resolved_at FROM issue_history WHERE {where} ORDER BY id DESC LIMIT ?", args + (limit * 5,)):
                if (r['host'], r['last_line']) in seen or not scope_policy.item_ok(r):
                    continue
                seen.add((r['host'], r['last_line']))
                older.append({"type": "history", "icon": "clock-rotate-left", "title": f"{r['host']}: {(r['last_line'] or '')[:60]}", "subtitle": (r['resolved_at'] or '')[:10], "key": r['host']})
                if len(seen) >= limit // 3:
                    break
            where, args = match("text")
            found = 0
            for c in rows(f"SELECT problem_key AS key, author, text FROM issue_comments WHERE {where} ORDER BY id DESC LIMIT ?", args + (limit * 5,)):
                open_one = rows("SELECT host, channel_type FROM problems WHERE key=?", (c['key'],))
                parent = open_one or rows("SELECT host, channel_type FROM issue_history WHERE key=? ORDER BY id DESC LIMIT 1", (c['key'],))
                if not parent or not scope_policy.item_ok({**parent[0], "key": c['key']}):
                    continue
                older.append({"type": "comment", "icon": "comment", "title": f"{parent[0]['host']}: {c['text'][:60]}", "subtitle": c['author'],
                              "key": parent[0]['host'], "kb": base64.urlsafe_b64encode(c['key'].encode()).decode() if open_one else ""})
                found += 1
                if found >= limit // 4:
                    break
            conn.close()
        except Exception as e:
            logger.debug(f"global search: {e}")
        results = results[:max(0, limit - len(older))] + older
        return jsonify({"results": results[:limit], "query": q})
