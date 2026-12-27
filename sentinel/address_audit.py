"""Everything known about one address, for the Blacklist window.

`local()` stays inside: Alert (attacks, country, provider from its local databases), the Aegis sensor, findings.
`online()` runs only when an administrator asks for it: the address goes to public registries (RDAP, RIPEstat) and to
the reputation services Alert has a key for. The owner of the address is never contacted, so nothing tells them.
"""
import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

from . import address_info, aegis_block, scope_policy, state, state_aegis

logger = logging.getLogger(__name__)

RDAP = "https://rdap.org/ip/%s"
RIPESTAT = "https://stat.ripe.net/data/%s/data.json?resource=%s&sourceapp=sentinel-commander"
_TTL_S = 3600
_MAX_BODY = 1024 * 1024
_cache: dict = {}
_lock = threading.Lock()


def parse(ip):
    """The address in its canonical form, or None."""
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return None


def is_public(ip):
    return ipaddress.ip_address(ip).is_global


def _alert(path):
    """JSON of Alert, None when Alert is not connected or does not answer."""
    if not aegis_block.router_configured():
        return None
    try:
        r = requests.get(aegis_block._alert_url() + path, headers=aegis_block._headers(), timeout=45,
                         verify=aegis_block._verify(), allow_redirects=False)
        d = r.json() if r.status_code == 200 else None
        return d if isinstance(d, dict) else None
    except (requests.RequestException, ValueError) as e:
        logger.warning("[address-audit] Alert: %s", e)
        return None


def _findings(ip):
    """Open and closed findings whose text names the address, the newest first."""
    conn = state._get_conn()
    try:
        rows = conn.execute("SELECT host, plugin_name, channel_type, last_line, first_seen, resolved_at FROM issue_history "
                            "WHERE last_line LIKE ? ORDER BY id DESC LIMIT 200", ("%" + ip + "%",)).fetchall()
    finally:
        conn.close()
    out = [{"host": i.get("host"), "plugin": i.get("plugin_name"), "channel": i.get("channel_type"),
            "text": i.get("last_line"), "first_seen": i.get("first_seen"), "resolved_at": None}
           for i in state.get_active_issues()]
    allowed = scope_policy.allow_fn()               # an account limited to some machines
    out += [dict(zip(("host", "plugin", "channel", "text", "first_seen", "resolved_at"), r)) for r in rows
            if not allowed or allowed(r[0])]
    # "192.0.2.1" must not match 192.0.2.10
    found = []
    for i in out:
        text = str(i["text"] or "")
        at = text.find(ip)
        while at >= 0:
            before, after = text[at - 1] if at else " ", text[at + len(ip):at + len(ip) + 2]
            if not (before.isalnum() or before in (".", ":")) and not after[:1].isalnum() \
                    and not (after[:1] == "." and after[1:].isdigit()):
                i["text"] = text[:300]
                found.append(i)
                break
            at = text.find(ip, at + 1)
    return found[:30]


def local(ip):
    sensor = state_aegis.lookup(ip, days=30)
    return {"ip": ip, "public": is_public(ip), "info": address_info.info(ip, wait=True) or {},
            "alert": _alert("/api/ip/%s/intel" % ip) if is_public(ip) else None,
            "sensor": {k: sensor.get(k) or [] for k in ("talkers", "names", "alerts")},
            "findings": _findings(ip),
            "login_bans": [b for b in aegis_block.login_bans() if b["ip"] == ip]}


def _get(url):
    """JSON of a public registry. RDAP answers with a redirect to the registry of the region."""
    for _ in range(4):
        if not url.startswith("https://"):
            raise ValueError("redirect without TLS")
        with requests.get(url, timeout=12, stream=True, allow_redirects=False,
                          headers={"Accept": "application/rdap+json, application/json",
                                   "User-Agent": "sentinel-commander"}) as r:
            if r.is_redirect:
                url = requests.compat.urljoin(url, r.headers["location"])
                continue
            r.raise_for_status()
            body = r.raw.read(_MAX_BODY + 1, decode_content=True)
            if len(body) > _MAX_BODY:
                raise ValueError("answer too large")
            return requests.models.complexjson.loads(body)
    raise ValueError("too many redirects")


def _text(v):
    return str(v)[:300] if isinstance(v, (str, int, float)) else ""


def _card(entity, field):
    card = entity.get("vcardArray")
    for item in card[1] if isinstance(card, list) and len(card) > 1 and isinstance(card[1], list) else []:
        if isinstance(item, list) and len(item) > 3 and item[0] == field:
            return _text(item[3])
    return ""


def _rdap(ip):
    d = _get(RDAP % ip)
    entities, abuse, owner = [e for e in d.get("entities") or [] if isinstance(e, dict)], "", ""
    for e in entities + [s for e in entities for s in e.get("entities") or [] if isinstance(s, dict)]:
        roles = e.get("roles") or []
        if "abuse" in roles:
            abuse = abuse or _card(e, "email")
        if "registrant" in roles and _card(e, "kind") == "org":
            owner = owner or _card(e, "fn")
    dates = {_text(e.get("eventAction")): _text(e.get("eventDate")) for e in d.get("events") or [] if isinstance(e, dict)}
    return {"name": _text(d.get("name")), "range": "%s - %s" % (_text(d.get("startAddress")), _text(d.get("endAddress"))),
            "country": _text(d.get("country")), "type": _text(d.get("type")), "owner": owner, "abuse": abuse,
            "registered": dates.get("registration", ""), "changed": dates.get("last changed", ""),
            "registry": _text(d.get("port43"))}


def _stat(call, ip):
    d = _get(RIPESTAT % (call, ip)).get("data")
    return d if isinstance(d, dict) else {}


def _network(ip):
    d = _stat("prefix-overview", ip)
    return {"prefix": _text(d.get("resource")), "announced": bool(d.get("announced")),
            "asns": [{"asn": _text(a.get("asn")), "holder": _text(a.get("holder"))}
                     for a in (d.get("asns") or [])[:5] if isinstance(a, dict)]}


def _abuse(ip):
    return {"contacts": [_text(c) for c in (_stat("abuse-contact-finder", ip).get("abuse_contacts") or [])[:5]]}


def _geo(ip):
    for res in _stat("maxmind-geo-lite", ip).get("located_resources") or []:
        for loc in res.get("locations") or []:
            return {"country": _text(loc.get("country")), "city": _text(loc.get("city")),
                    "lat": loc.get("latitude") if isinstance(loc.get("latitude"), (int, float)) else None,
                    "lon": loc.get("longitude") if isinstance(loc.get("longitude"), (int, float)) else None}
    return {}


def _reputation(ip):
    d = _alert("/api/ip/%s/enrich" % ip) or {}
    return {k: v for k, v in d.items() if isinstance(v, dict) and v.get("configured")}


def online(ip):
    """Answers of the registries; a source that fails has {"error"} and does not hold up the others."""
    if not is_public(ip):
        raise ValueError("only public addresses")
    with _lock:
        hit = _cache.get(ip)
        if hit and time.time() - hit[0] < _TTL_S:
            return hit[1]

    def run(fn):
        try:
            return fn(ip)
        except Exception as e:
            logger.warning("[address-audit] %s: %s", fn.__name__, e)
            return {"error": type(e).__name__}
    sources = {"registry": _rdap, "network": _network, "abuse": _abuse, "geo": _geo, "reputation": _reputation}
    with ThreadPoolExecutor(max_workers=len(sources), thread_name_prefix="addraudit") as pool:
        out = dict(zip(sources, pool.map(run, sources.values())))
    out["at"] = aegis_block._iso()
    if not any("error" in v for v in out.values() if isinstance(v, dict)):
        with _lock:
            if len(_cache) >= 500:
                _cache.clear()
            _cache[ip] = (time.time(), out)
    return out
