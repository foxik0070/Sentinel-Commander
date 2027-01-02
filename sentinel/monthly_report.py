"""The state of one month for the management: numbers, how long solving took, the machines with most findings.
A page of its own without scripts, to print or to send."""
import html
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from statistics import median

from . import config, scope_policy, state

TOP_HOSTS = 10
MAX_ROWS = 100_000

_TEXT = {
    "cs": {"title": "Měsíční zpráva o stavu", "new": "Nově vzniklé nálezy", "resolved": "Vyřešené nálezy", "open": "Otevřené teď",
           "time": "Doba řešení", "median": "medián", "average": "průměr", "kind": "Oblast", "count": "Počet",
           "hosts": "Stroje s nejvíce nálezy", "host": "Stroj", "none": "Žádná data.", "made": "Vytvořeno",
           "note": "Historie vyřešených nálezů se po čase maže, starší měsíce proto mohou být neúplné."},
    "en": {"title": "Monthly state report", "new": "New findings", "resolved": "Resolved findings", "open": "Open now",
           "time": "Time to resolve", "median": "median", "average": "average", "kind": "Area", "count": "Count",
           "hosts": "Machines with most findings", "host": "Machine", "none": "No data.", "made": "Made",
           "note": "The history of resolved findings is pruned after a while, so older months may be incomplete."},
}


def month_of(text: str, today: date = None) -> date:
    """The first day of "2026-12"; without a text the month before this one. ValueError for anything else."""
    if not text:
        return ((today or date.today()).replace(day=1) - timedelta(days=1)).replace(day=1)
    day = datetime.strptime(text, "%Y-%m").date()
    if not 2000 <= day.year <= 2999:
        raise ValueError(text)
    return day


def _at(stamp):
    try:
        t = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def data(month: date) -> dict:
    """Counted by the month in UTC. The ROOT channel is left out for those who may not read it."""
    end = (month + timedelta(days=32)).replace(day=1)
    start_t, end_t = (datetime(d.year, d.month, 1, tzinfo=timezone.utc) for d in (month, end))

    def within(stamp):
        t = _at(stamp)
        return t is not None and start_t <= t < end_t
    conn = state._get_conn()
    try:
        history = conn.execute(
            "SELECT key, channel_type, host, first_seen, resolved_at FROM issue_history "
            "WHERE julianday(resolved_at) >= julianday(?) ORDER BY id DESC LIMIT ?", (month.isoformat(), MAX_ROWS)).fetchall()
    finally:
        conn.close()
    hidden = scope_policy.root_hidden()

    def shown(key, channel):
        return not (hidden and scope_policy.is_root({"key": key, "channel_type": channel}))
    open_now = [i for i in state.get_active_issues(include_snoozed=True) if shown(i.get("key"), i.get("channel_type"))]
    new, resolved, times, hosts = 0, 0, [], Counter()
    channels = Counter()
    for key, channel, host, first, done in history:
        if not shown(key, channel):
            continue
        if within(first):
            new += 1
            channels[str(channel or "").lower()] += 1
            hosts[host or "?"] += 1
        if within(done):
            resolved += 1
            if _at(first):
                times.append(max(0.0, (_at(done) - _at(first)).total_seconds()))
    for i in open_now:
        if within(i.get("first_seen")):
            new += 1
            channels[str(i.get("channel_type") or "").lower()] += 1
            hosts[i.get("host") or "?"] += 1
    return {"month": month.strftime("%Y-%m"), "new": new, "resolved": resolved, "open": len(open_now),
            "median_s": median(times) if times else None, "average_s": sum(times) / len(times) if times else None,
            "channels": channels.most_common(), "hosts": hosts.most_common(TOP_HOSTS)}


def _span(seconds) -> str:
    if seconds is None:
        return "—"
    minutes = int(seconds // 60)
    if minutes < 60:
        return "%d min" % minutes
    return "%.1f h" % (minutes / 60) if minutes < 48 * 60 else "%.1f d" % (minutes / 1440)


def _area(channel: str, lang: str) -> str:
    """The name of a channel as notifications say it."""
    from .notifier import _CATEGORY_LABELS
    return {**_CATEGORY_LABELS["en" if lang == "en" else "cs"], "rt": "RT"}.get(channel, channel)


def page(month: date, lang: str) -> str:
    t, d = _TEXT["en" if lang == "en" else "cs"], data(month)
    e = lambda v: html.escape(str(v))                                                  # noqa: E731

    def table(head, rows):
        if not rows:
            return "<p>%s</p>" % t["none"]
        return "<table><tr><th>%s</th><th>%s</th></tr>%s</table>" % (
            head, t["count"], "".join("<tr><td>%s</td><td>%d</td></tr>" % (e(k), n) for k, n in rows))
    title = "%s %s — %s" % (t["title"], d["month"], e(getattr(config, "INSTANCE_NAME", "Sentinel")))
    return f"""<!doctype html><html lang="{'en' if lang == 'en' else 'cs'}"><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font:14px/1.5 sans-serif;max-width:46em;margin:2em auto;padding:0 1em;color:#111}}
table{{border-collapse:collapse;min-width:20em}}td,th{{border:1px solid #bbb;padding:4px 10px;text-align:left}}
.k{{display:inline-block;margin:0 2em 1em 0}}.k b{{display:block;font-size:2em}}small{{color:#555}}</style></head><body>
<h1>{title}</h1>
<p><span class="k"><b>{d['new']}</b>{t['new']}</span><span class="k"><b>{d['resolved']}</b>{t['resolved']}</span>
<span class="k"><b>{d['open']}</b>{t['open']}</span></p>
<h2>{t['time']}</h2><p>{t['median']}: <b>{_span(d['median_s'])}</b>, {t['average']}: <b>{_span(d['average_s'])}</b></p>
<h2>{t['kind']}</h2>{table(t['kind'], [(_area(c, lang), n) for c, n in d['channels']])}
<h2>{t['hosts']}</h2>{table(t['host'], d['hosts'])}
<p><small>{t['note']}<br>{t['made']} {datetime.now().strftime('%Y-%m-%d %H:%M')}</small></p>
</body></html>"""
