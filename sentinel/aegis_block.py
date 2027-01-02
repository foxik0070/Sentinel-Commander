"""Blocking addresses from Aegis findings: on the router (through
sentinel-alert) and/or on the bridge of Aegis sensors.

Sentinel never talks to the router itself: sentinel-alert is the single writer
(its MikroTik integration, list blocked_ips) and Sentinel calls it with a
service token that allows only block / unblock / list.

Three ways a block happens:
  * automatically, for an address from outside that is on a public blacklist
    (Dshield, Spamhaus DROP, CINS, ...), already on its first packet, and for
    the source of a severe (severity 1) IDS alert over an established
    connection; the latter is reported to Home Assistant with the actions
    Analyze and Unblock,
  * from a Home Assistant notification: a severe IDS alert goes to HA with
    the actions Block (outside address only) and Analyze and a one-time
    token; the actions call /api/aegis/block/offer/<token>[/analyze],
  * by hand from the Aegis window.

One guard (`blockable`) stands before every block, a person's too: only public
addresses outside the own networks (the server's own IPv6 prefix, its addresses
and gateways, `aegis_blocking.home_networks`, the public addresses of the own
services), no name server, no trusted proxy; config `aegis_blocking.never_block`
adds more. The automatic part is stricter (`auto_refused`): a place our machines
connect to is only offered (a web page can make a browser ask a shared address),
so is, unless it is on a blacklist, a source whose packets may be forged or whose
flow the sensor did not describe, and never again an address that a person unblocked.
Settings shown in the UI live in the database and default to on.
"""
import hashlib
import ipaddress
import json
import secrets
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import requests

from . import background
from . import config
from .state_base import _get_conn, db_lock, logger

# Nothing is blocked by itself until an administrator switches it on: a service token of Alert is also set for other
# things (its view, its numbers in the application).
DEFAULTS = {"enabled": True, "offer_ha": True, "auto_blacklist": False, "auto_severe": False, "days": 30,
            "backend": "router"}
AUTO = ("auto_blacklist", "auto_severe")
BACKENDS = ("router", "sensor", "both")
# Signature prefixes of reputation (blacklist) rules in ET Open.
BLACKLIST_PREFIXES = ("ET DROP ", "ET CINS ", "ET COMPROMISED ", "ET DSHIELD ", "ET 3CORESEC ")
OFFER_HOURS = 24
MAX_OFFERS_PER_HOUR = 10
MAX_AUTO_PER_HOUR = 120

_lock = threading.Lock()
_recent = {}          # ip -> time of the last block attempt / offer (in-process dedupe)
_rate = {"offer": [], "auto": []}


def _iso(dt=None):
    return (dt or datetime.now(timezone.utc)).isoformat()


def _cfg():
    return getattr(config, "AEGIS_BLOCKING", {}) or {}


def router_configured():
    return bool(_cfg().get("service_token"))


def blocking_sensors():
    """Aegis sensors that can drop on their bridge (they report a blocklist
    state with blocking enabled)."""
    from . import state_aegis
    out = []
    for s in state_aegis.sensors():
        bl = (s.get("status") or {}).get("blocklist")
        if s.get("trusted", True) and isinstance(bl, dict) and bl.get("enabled"):
            out.append(s["host"])
    return out


def configured():
    """Something can block: the router through sentinel-alert, or a sensor."""
    return router_configured() or bool(blocking_sensors())


def targets(st=None):
    """Where blocks go now: the chosen backend, limited to what is available.
    A missing router falls back to the sensor and vice versa."""
    st = st or settings()
    want = {"router": ["router"], "sensor": ["sensor"], "both": ["router", "sensor"]}[st["backend"]]
    have = [t for t in ("router", "sensor") if (router_configured() if t == "router" else blocking_sensors())]
    out = [t for t in want if t in have]
    return out or have[:1]


def _alert_url():
    return str(_cfg().get("alert_url") or "http://127.0.0.1:5056").rstrip("/")


def _headers():
    return {"X-Service-Token": str(_cfg().get("service_token") or ""), "Content-Type": "application/json"}


def ha_key_ok(given):
    """Home Assistant actions carry a static key (aegis_blocking.ha_key) on
    top of the one-time token of the notification."""
    import hmac
    key = str(_cfg().get("ha_key") or "")
    return bool(key) and bool(given) and hmac.compare_digest(str(given).encode("utf-8", "replace"), key.encode("utf-8"))


def _verify():
    v = _cfg().get("verify_tls", True)
    return v if isinstance(v, (bool, str)) else True


# --- settings -----------------------------------------------------------------

def settings():
    out = dict(DEFAULTS)
    with db_lock:
        conn = _get_conn()
        try:
            stored = conn.execute("SELECT key, value FROM aegis_block_settings").fetchall()
            unsaid = [k for k in AUTO if k not in {key for key, _ in stored}]
            # a server that was blocking by itself under the former defaults goes on, and says so from now on
            if unsaid and conn.execute("SELECT 1 FROM aegis_blocks WHERE created_by = 'auto' LIMIT 1").fetchone():
                for k in unsaid:
                    conn.execute("INSERT OR IGNORE INTO aegis_block_settings (key, value) VALUES (?, 'true')", (k,))
                    out[k] = True
                conn.commit()
            for k, v in stored:
                if k in DEFAULTS:
                    try:
                        out[k] = json.loads(v)
                    except ValueError:
                        pass
        except Exception:
            pass
        finally:
            conn.close()
    out["days"] = max(0, min(365, int(out.get("days") or 0)))
    if out.get("backend") not in BACKENDS:
        out["backend"] = "router"
    out["configured"] = configured()
    out["router_configured"] = router_configured()
    out["sensors"] = blocking_sensors()
    return out


def save_settings(data):
    clean = {}
    for k in ("enabled", "offer_ha", "auto_blacklist", "auto_severe"):
        if k in data:
            clean[k] = bool(data[k])
    if data.get("backend") in BACKENDS:
        clean["backend"] = data["backend"]
    if "days" in data:
        try:
            clean["days"] = max(0, min(365, int(data["days"])))
        except (TypeError, ValueError):
            pass
    with db_lock:
        conn = _get_conn()
        try:
            for k, v in clean.items():
                conn.execute("INSERT OR REPLACE INTO aegis_block_settings (key, value) VALUES (?, ?)",
                             (k, json.dumps(v)))
            conn.commit()
        finally:
            conn.close()
    return settings()


# --- what may be blocked ----------------------------------------------------------

# Public name servers that whole networks depend on.
PUBLIC_RESOLVERS = frozenset(ipaddress.ip_address(a) for a in (
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "9.9.9.10", "9.9.9.11", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15", "193.17.47.1", "185.43.135.1",
    "76.76.2.0", "76.76.10.0", "64.6.64.6", "64.6.65.6", "77.88.8.8", "77.88.8.1", "84.200.69.80", "84.200.70.40",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9",
    "2620:119:35::35", "2620:119:53::53", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff", "2001:148f:ffff::1", "2001:148f:fffe::1"))
OWN_TTL = 600
_own = {"at": None, "nets": (), "dns": frozenset()}


def _read(path):
    try:
        with open(path) as f:
            return f.read().splitlines()
    except OSError:
        return []


def _find_own():
    """(own networks, name servers in use) from what the kernel and the resolver configuration say."""
    nets, dns = [], set()
    for line in _read("/proc/net/if_inet6"):             # address, index, prefix length, scope, flags, name
        p = line.split()
        if len(p) >= 6 and p[3] == "00" and p[5] != "lo":
            # one site gets several /64 from the provider, usually a /56
            nets.append(ipaddress.ip_network((bytes.fromhex(p[0]), min(int(p[2], 16), 56)), strict=False))
    for line in _read("/proc/net/fib_trie"):
        if line.strip().startswith("|-- "):
            last = line.split()[-1]
        elif "/32 host LOCAL" in line:
            nets.append(ipaddress.ip_network(last))
    for line in _read("/proc/net/route")[1:]:
        p = line.split()
        if len(p) > 3 and p[1] == "00000000" and p[2] != "00000000":
            nets.append(ipaddress.ip_network(int.from_bytes(bytes.fromhex(p[2]), "little")))
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        for line in _read(path):
            p = line.split()
            if len(p) >= 2 and p[0] == "nameserver":
                try:
                    dns.add(ipaddress.ip_address(p[1].split("%")[0]))
                except ValueError:
                    continue
    return tuple(n for n in nets if n.is_global), frozenset(dns)


def _own_side():
    now = time.monotonic()
    if _own["at"] is None or now - _own["at"] > OWN_TTL:
        try:
            _own["nets"], _own["dns"] = _find_own()
        except Exception as e:
            logger.warning("[aegis-block] own addresses not read: %s", e)
        _own["at"] = now
    return _own


NAMES_TTL = 3600
_names = {"at": None, "ips": frozenset()}


def learn_names():
    """The public addresses of the own services, from the names the configuration has for them: behind an address
    translation no interface of the server carries the public address of the site. Asks the own name server at most once
    an hour; never called where a page waits for it. An address once known stays when the name server does not answer."""
    now = time.monotonic()
    if _names["at"] is not None and now - _names["at"] < NAMES_TTL:
        return
    _names["at"] = now
    urls = [config.ALERT_URL, config.DOCUMENTATION_URL, config.HA_URL, config.GITEA_URL, config.AI_GATEWAY_URL]
    names = {urlsplit(str(u)).hostname for u in urls if u} | {str(h) for h in (*config.NOTIFY_INTERNAL_HOSTS, *(config.NOTIFY_HA_HOSTS or []))}
    found, silent = set(), False
    for name in sorted(n for n in names if n and "." in n)[:50]:
        try:
            found |= {ipaddress.ip_address(f[4][0].split("%")[0]) for f in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)}
        except (OSError, ValueError, UnicodeError):
            silent = True
    _names["ips"] = frozenset(a for a in found if a.is_global) | (_names["ips"] if silent else frozenset())


def _in(a, nets):
    for net in nets:
        try:
            if a in ipaddress.ip_network(str(net), strict=False):
                return True
        except ValueError:
            continue
    return False


def is_home(ip):
    """A public address that belongs to the own network (a device with a public IPv6 address)."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return any(a in n for n in _own_side()["nets"]) or a in _names["ips"] or _in(a, _cfg().get("home_networks") or [])


def blockable(ip):
    """May the address be blocked at all, by anybody? A public one outside the own networks, no name server, no proxy the
    server trusts, not covered by never_block."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return (a.is_global and not is_home(ip) and not _is_resolver(ip)
            and not _in(a, [*config.TRUSTED_PROXIES, *(_cfg().get("never_block") or [])]))


def external_ip(alert):
    """The outside party of an alert: the public source of inbound traffic,
    otherwise the public destination of outbound traffic."""
    src, dst = alert.get("src_ip"), alert.get("dest_ip")
    if blockable(src):
        return src
    if blockable(dst):
        return dst
    return None


def _is_resolver(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return a in PUBLIC_RESOLVERS or a in _own_side()["dns"]


def _released(ip):
    """The last thing that happened to the address: a person unblocked it. Blocking it by hand ends that."""
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT removed_at, removed_by FROM aegis_blocks WHERE ip=? AND ok=1 ORDER BY id DESC LIMIT 1",
                             (ip,)).fetchone()
        finally:
            conn.close()
    return bool(r) and bool(r[0]) and r[1] != "auto"


def _proven(alert):
    """Did the other side really hold this connection? Anybody can put a foreign source address on a packet, and what our
    machine answers (SYN+ACK, RST) goes to that address. Proof is a protocol that Suricata read from the stream, which it
    does only after the handshake, or data that our side sent: it sends none before it."""
    f = alert.get("flow")
    n = {k: f.get(k) for k in ("pkts_toserver", "pkts_toclient", "bytes_toclient")} if isinstance(f, dict) else {}
    if not n or not all(isinstance(v, int) for v in n.values()) or n["pkts_toserver"] < 2 or n["pkts_toclient"] < 1:
        return False
    return (str(alert.get("app_proto") or "failed").lower() not in ("failed", "unknown")
            or n["bytes_toclient"] > 100 * n["pkts_toclient"])      # headers alone never have so much


def auto_refused(alert, ip):
    """Why this address is not blocked without a person ('' = it may be)."""
    if not blockable(ip):
        return "protected"
    if _released(ip):
        return "unblocked by a person"
    if ip != alert.get("src_ip") or blockable(alert.get("dest_ip")):
        return "not an attack from outside"
    direction = str(alert.get("direction") or "").lower()
    if is_blacklist(alert) and direction != "to_client":
        return ""                                 # these rules match the first packet, there is no connection to prove yet
    if direction != "to_server":
        return "answer of a server, or the direction is not known"
    if str(alert.get("proto") or "").upper() != "TCP" or not _proven(alert):
        return "the source of the packet is not proven"
    if alert.get("src_port") in (53, 853) or str(alert.get("app_proto") or "").lower() == "dns":
        return "DNS"                              # the server only answers, the name is what is wrong
    level = (alert.get("metadata") or {}).get("signature_severity") if isinstance(alert.get("metadata"), dict) else None
    if level and not {str(x).lower() for x in (level if isinstance(level, list) else [level])} & {"major", "critical"}:
        return "the author of the rule does not call it severe"
    return ""


def is_blacklist(alert):
    return str(alert.get("signature") or "").upper().startswith(BLACKLIST_PREFIXES)


def _timeout(days):
    return "%dd" % days if days else ""


# --- router operations (through sentinel-alert) -----------------------------------

def _router_block(ip, days, source):
    try:
        r = requests.post(_alert_url() + "/api/mikrotik/block",
                          json={"ip": ip, "comment": "sentinel-aegis-%s" % source, "timeout": _timeout(days)},
                          headers=_headers(), timeout=20, verify=_verify(), allow_redirects=False)
        d = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.status_code == 200 and bool(d.get("ok")):
            return True, ""
        return False, str(d.get("error") or "HTTP %s" % r.status_code)[:300]
    except Exception as e:
        return False, str(e)[:300]


def block(ip, days, source, reason="", sid=None, user=""):
    """Block `ip` for `days` (0 = permanent) on the chosen backend: the
    router through sentinel-alert and/or the bridge of the Aegis sensors
    (they pick the list up with their next report). Returns (ok, error)."""
    if not configured():
        return False, "blocking is not configured (no router service token and no sensor that can block)"
    learn_names()
    if not blockable(ip):
        return False, "protected: not a public address, one of your own, a name server, a proxy or in never_block"
    where = targets()
    ok, err = False, ""
    if "router" in where:
        ok, err = _router_block(ip, days, source)
    # Recorded here, the sensors apply it on their next report. A router that failed stays a failure: the row keeps
    # its error, the caller gets it and reconcile() sends the block to the router again.
    on_sensor = "sensor" in where
    stored = ok or on_sensor
    if "router" in where and not ok and on_sensor:
        err = ("router: %s (the sensors block it)" % err)[:300]
    elif on_sensor:
        ok = True
    target = ",".join(where)
    now = datetime.now(timezone.utc)
    until = _iso(now + timedelta(days=days)) if days else ""
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("INSERT INTO aegis_blocks (ip, created_at, until, source, reason, sid, created_by, ok, error, "
                         "target) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (ip, _iso(now), until, source, str(reason)[:300], sid, str(user)[:64], int(stored), err, target))
            conn.commit()
        finally:
            conn.close()
    if ok:
        logger.info("[aegis-block] %s blocked on %s (%s, %s)", ip, target, source, _timeout(days) or "permanent")
    else:
        logger.warning("[aegis-block] blocking %s failed: %s", ip, err)
    return ok, err


def unblock(ip, user=""):
    """Remove `ip` everywhere: from the router when one is configured and
    from the sensors' list (they drop it with their next report)."""
    if not configured():
        return False, "blocking is not configured"
    ok, err = True, ""
    if router_configured():
        try:
            r = requests.post(_alert_url() + "/api/mikrotik/unblock", json={"ip": ip},
                              headers=_headers(), timeout=20, verify=_verify(), allow_redirects=False)
            ok = r.status_code == 200 and bool(r.json().get("ok"))
            err = "" if ok else "HTTP %s" % r.status_code
        except Exception as e:
            ok, err = False, str(e)[:300]
        if not ok and _on_sensor_only(ip):
            ok, err = True, ""    # the router never had it
    if ok:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("UPDATE aegis_blocks SET removed_at=?, removed_by=? WHERE ip=? AND removed_at IS NULL",
                             (_iso(), str(user)[:64], ip))
                conn.commit()
            finally:
                conn.close()
    return ok, err


def listing():
    """Everything on the router's blocked list, with Sentinel's record where
    there is one (source, reason, who)."""
    router, connected, err = {}, False, ""
    if configured():
        try:
            r = requests.get(_alert_url() + "/api/mikrotik/blocked?detail=1", headers=_headers(), timeout=15,
                             verify=_verify(), allow_redirects=False)
            if r.status_code == 200:
                d = r.json()
                router, connected = d.get("ips") or {}, bool(d.get("connected"))
            else:
                err = "HTTP %s" % r.status_code
        except Exception as e:
            err = str(e)[:200]
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT ip, created_at, until, source, reason, sid, created_by, ok, error, "
                                "COALESCE(target, 'router') FROM aegis_blocks WHERE removed_at IS NULL "
                                "ORDER BY id").fetchall()
        finally:
            conn.close()
    applied = sensor_applied()
    ours = {}
    for ip, ca, until, src, reason, sid, by, ok, error, target in rows:
        ours[ip] = {"created_at": ca, "until": until, "source": src, "reason": reason, "sid": sid,
                    "by": by, "ok": bool(ok), "error": error, "target": target,
                    "on_sensor": ("sensor" in target and bool(ok)) and applied}
    items = []
    for ip, e in router.items():
        o = ours.pop(ip, {})
        items.append({"ip": ip, "on_router": True, "since": e.get("since"), "timeout": e.get("timeout"),
                      "comment": e.get("comment"), "attacks": e.get("attacks"), **o,
                      "until": e.get("until") or o.get("until")})
    for ip, o in ours.items():
        # Sentinel's record without a router entry: failed, or expired on the router.
        if o["ok"] and o["until"] and o["until"] < _iso():
            continue
        items.append({"ip": ip, "on_router": False, **o})
    items.sort(key=lambda x: str(x.get("created_at") or x.get("since") or ""), reverse=True)
    return {"items": items, "connected": connected, "error": err, "configured": configured(),
            "router_configured": router_configured(), "targets": targets(), "sensors": sensor_states()}


RECONCILE_SECONDS = 3600
RECONCILE_BATCH = 500
_reconciled = {"at": float("-inf")}


def reconcile():
    """Compares the router blocks recorded here with the list Alert hands to the router. A block missing there is sent
    again, one a person removed in Alert ends here too, one recorded as failed but present there counts. Returns the
    number of blocks added. An Alert that does not know the call (older version) answers 404: nothing changes."""
    if not router_configured():
        return 0
    r = requests.get(_alert_url() + "/api/mikrotik/blocked", headers=_headers(), timeout=20, verify=_verify(),
                     allow_redirects=False)
    d = r.json() if r.status_code == 200 else {}
    if not d.get("connected") or not isinstance(d.get("ips"), dict):
        return 0                                  # the list is not known, it says nothing about a missing block
    there = set(d["ips"])
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT id, ip, created_at, until, source, ok, error FROM aegis_blocks WHERE removed_at IS NULL "
                                "AND COALESCE(target, 'router') LIKE '%router%' AND (until='' OR until>?) ORDER BY id",
                                (_iso(),)).fetchall()
            arrived = [(i,) for i, ip, _, _, _, ok, error in rows if (not ok or error) and ip in there]
            if arrived:
                conn.executemany("UPDATE aegis_blocks SET ok=1, error='' WHERE id=?", arrived)
                conn.commit()
        finally:
            conn.close()
    learn_names()
    missing = {}
    # the longest block of an address comes last and wins: permanent (until = '') over any end
    for _, ip, created, until, source, ok, _error in sorted(rows, key=lambda r: (not r[3], r[3] or "")):
        if ok and ip not in there and blockable(ip):
            missing[ip] = {"ip": ip, "since": datetime.fromisoformat(created).timestamp(),
                           "until": datetime.fromisoformat(until).timestamp() if until else 0,
                           "comment": "sentinel-aegis-%s" % source}
    if not missing:
        return 0
    r = requests.post(_alert_url() + "/api/mikrotik/restore", json={"items": list(missing.values())[:RECONCILE_BATCH]},
                      headers=_headers(), timeout=30, verify=_verify(), allow_redirects=False)
    d = r.json() if r.status_code == 200 else {}
    released = [(_iso(), ip) for ip in d.get("unblocked") or [] if ip in missing]
    if released:
        with db_lock:
            conn = _get_conn()
            try:
                conn.executemany("UPDATE aegis_blocks SET removed_at=?, removed_by='alert' WHERE ip=? AND removed_at IS NULL",
                                 released)
                conn.commit()
            finally:
                conn.close()
    added = int(d.get("added") or 0)
    if added or released:
        logger.info("[aegis-block] list of the router: %d missing blocks added, %d unblocked in Alert", added, len(released))
    return added


def reconcile_async():
    """Once an hour, in its own thread: the caller must not wait for Alert."""
    now = time.monotonic()
    with _lock:
        if now - _reconciled["at"] < RECONCILE_SECONDS:
            return
        _reconciled["at"] = now

    def run():
        try:
            reconcile()
        except Exception as e:
            logger.warning("[aegis-block] blocks not compared with the router's list: %s", e)
    threading.Thread(target=run, daemon=True, name="aegis-reconcile").start()


def login_bans():
    """Addresses machines ban themselves after failed logins (finding agent_security_auth_ban), still banned ones."""
    from . import state
    out = []
    for i in state.get_active_issues():
        if i.get("plugin_name") != "agent_security_auth_ban":
            continue
        d = i.get("details")
        params = d.get("params") if isinstance(d, dict) else None
        bans = params.get("bans") if isinstance(params, dict) else None
        for b in bans if isinstance(bans, list) else []:
            if not isinstance(b, dict) or b.get("active") is False or not b.get("ip"):
                continue
            at, length = b.get("at"), b.get("bantime")
            at = at if isinstance(at, (int, float)) else None
            length = length if isinstance(length, (int, float)) and length > 0 else None
            accounts = [str(a[0]) for a in b.get("accounts") or [] if isinstance(a, list) and a]
            try:
                since = _iso(datetime.fromtimestamp(at, timezone.utc)) if at else None
                until = _iso(datetime.fromtimestamp(at + length, timezone.utc)) if at and length else None
            except (ValueError, OverflowError, OSError):
                since = until = None
            if until and until < _iso():
                continue
            out.append({"ip": str(b["ip"])[:64], "host": str(i.get("host") or "?"), "who": str(b.get("who") or "")[:200],
                        "since": since, "until": until, "attempts": b.get("attempts"), "accounts": accounts[:10]})
    return out


# --- blocking on the bridge of Aegis sensors ---------------------------------------

def _on_sensor_only(ip):
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT COALESCE(target, 'router') FROM aegis_blocks WHERE ip=? AND removed_at IS NULL "
                             "ORDER BY id DESC LIMIT 1", (ip,)).fetchone()
        finally:
            conn.close()
    return bool(r) and "router" not in r[0]


def sensor_blocklist():
    """{rev, items:[{ip, until}]} the sensors should enforce: blocks in force
    whose target includes the sensor (until = unix time, 0 = permanent).
    The revision changes with the content, so sensors only get the list
    when something changed."""
    import hashlib
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT ip, CASE WHEN MIN(until)='' THEN '' ELSE MAX(until) END FROM aegis_blocks WHERE ok=1 AND removed_at IS NULL "
                                "AND COALESCE(target, 'router') LIKE '%sensor%' AND (until='' OR until>?) "
                                "GROUP BY ip ORDER BY ip", (_iso(),)).fetchall()
        except Exception:
            rows = []
        finally:
            conn.close()
    items = []
    for ip, until in rows:
        ts = 0
        if until:
            try:
                ts = int(datetime.fromisoformat(until).timestamp())
            except ValueError:
                continue
        items.append({"ip": ip, "until": ts})
    rev = hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()[:16]
    return {"rev": rev, "items": items}


def sensor_reply(reported):
    """What to put into the ingest reply for a sensor that reported its
    blocklist state: the full list when its revision differs, else nothing.
    Sensors that do not block (old version or disabled) get nothing."""
    if not isinstance(reported, dict) or not reported.get("enabled"):
        return None
    want = sensor_blocklist()
    if reported.get("rev") == want["rev"] and not reported.get("error"):
        return None
    return want


def sensor_states():
    """[{host, rev, count, error, applied}] for the UI."""
    from . import state_aegis
    want = sensor_blocklist()["rev"]
    out = []
    for s in state_aegis.sensors():
        bl = (s.get("status") or {}).get("blocklist")
        if s.get("trusted", True) and isinstance(bl, dict) and bl.get("enabled"):
            sk = [{"ip": str(x.get("ip", ""))[:64], "reason": str(x.get("reason", ""))[:120]} for x in (bl.get("skipped") or [])[:50] if isinstance(x, dict)]
            out.append({"host": s["host"], "count": bl.get("count", 0), "error": bl.get("error") or "", "skipped": sk,
                        "applied": bl.get("rev") == want and not bl.get("error"), "last_seen": s.get("last_seen")})
    return out


def sensor_applied():
    """Every blocking sensor enforces the current list."""
    st = sensor_states()
    return bool(st) and all(x["applied"] for x in st)


def active_count():
    """Blocks by Sentinel that are in force (what HA shows)."""
    with db_lock:
        conn = _get_conn()
        try:
            return conn.execute("SELECT COUNT(DISTINCT ip) FROM aegis_blocks WHERE ok=1 AND removed_at IS NULL "
                                "AND (until='' OR until>?)", (_iso(),)).fetchone()[0]
        except Exception:
            return 0
        finally:
            conn.close()


def active_by_sid():
    """{sid: [{ip, until, source}]} of blocks that are in force, for the
    issue cards of Aegis findings."""
    out = {}
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT sid, ip, until, source FROM aegis_blocks WHERE ok=1 AND removed_at IS NULL "
                                "AND sid IS NOT NULL AND (until='' OR until>?) ORDER BY id", (_iso(),)).fetchall()
        except Exception:
            rows = []
        finally:
            conn.close()
    for sid, ip, until, source in rows:
        lst = out.setdefault(int(sid), [])
        if not any(b["ip"] == ip for b in lst):
            lst.append({"ip": ip, "until": until or "", "source": source})
    return out


def active_by_ip():
    """{ip: {until, source}} of blocks in force, whatever signature caused them: a source blocked because of a
    blacklist (another signature) is blocked for the finding of this signature too."""
    out = {}
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT ip, until, source FROM aegis_blocks WHERE ok=1 AND removed_at IS NULL "
                                "AND (until='' OR until>?) ORDER BY id", (_iso(),)).fetchall()
        except Exception:
            rows = []
        finally:
            conn.close()
    for ip, until, source in rows:
        out[ip] = {"ip": ip, "until": until or "", "source": source}
    return out


def blocks_for_finding(by_sid, by_ip, key, last_line):
    """Blocks to show on the card of an Aegis finding: those of its signature plus those of any address named in its
    text (the same list, no address twice)."""
    import re
    out = []
    try:
        out = list(by_sid.get(int(str(key).rsplit('|sid:', 1)[1]), []))
    except (ValueError, IndexError):
        pass
    seen = {b["ip"] for b in out}
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", str(last_line or "")):
        if ip in by_ip and ip not in seen:
            seen.add(ip)
            out.append(by_ip[ip])
    return out


# --- offers through Home Assistant -------------------------------------------------

def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _rate_ok(kind, limit):
    now = time.time()
    with _lock:
        _rate[kind] = [t for t in _rate[kind] if now - t < 3600]
        if len(_rate[kind]) >= limit:
            return False
        _rate[kind].append(now)
        return True


def _seen_recently(ip, hours):
    now = time.time()
    with _lock:
        if now - _recent.get(ip, 0) < hours * 3600:
            return True
        if len(_recent) > 5000:
            for k in [k for k, t in _recent.items() if now - t > OFFER_HOURS * 3600]:
                del _recent[k]
        _recent[ip] = now
    return False


def _blocked(ip):
    with db_lock:
        conn = _get_conn()
        try:
            return conn.execute("SELECT 1 FROM aegis_blocks WHERE ip=? AND ok=1 AND removed_at IS NULL "
                                "AND (until='' OR until>?) LIMIT 1", (ip, _iso())).fetchone() is not None
        finally:
            conn.close()


def _offered(ip, sid):
    """An offer for the same outside address (or, without one, the same
    signature) in the last OFFER_HOURS."""
    since = _iso(datetime.now(timezone.utc) - timedelta(hours=OFFER_HOURS))
    with db_lock:
        conn = _get_conn()
        try:
            if ip:
                q = conn.execute("SELECT 1 FROM aegis_block_offers WHERE ip=? AND created_at>? LIMIT 1", (ip, since))
            else:
                q = conn.execute("SELECT 1 FROM aegis_block_offers WHERE ip='' AND sid=? AND created_at>? LIMIT 1",
                                 (sid, since))
            return q.fetchone() is not None
        finally:
            conn.close()


def _blocked_or_offered(ip):
    return _blocked(ip) or _offered(ip, None)


CRITICAL_CATEGORIES = (
    "a network trojan was detected",
    "malware command and control activity detected",
    "domain observed used for c2 detected",
    "successful administrator privilege gain",
    "executable code was detected",
)


def alert_severity(alert):
    return "critical" if str(alert.get("category") or "").lower() in CRITICAL_CATEGORIES else "high"


def _recipients(host, severity):
    """Admins with Home Assistant whose notification filters want this
    Aegis finding: [(user, settings, webhook_id)]."""
    from . import user_notify, utils
    channel = utils.channel_for_plugin("aegis_ids")
    out = []
    for u, role, s, enc in user_notify._all_users():
        try:
            role = user_notify._current_role(u, role)
            if role not in ("admin", "superadmin"):
                continue
            from . import permissions
            if permissions.resolve(u, role).scope is not None:
                continue                         # the probe is not a machine of a user with a machine scope
            webhook = user_notify._decrypt(enc) if enc else ""
            if not (s.get("ha_on") and s.get("ha_url") and webhook):
                continue
            if not user_notify.wants_incident(s, role, channel, severity, host, "", plugin="aegis_ids"):
                continue
        except Exception as e:                            # noqa: BLE001 - one damaged account must not silence the others
            logger.warning("[aegis-block] no message for %s, their settings cannot be used: %s", u, type(e).__name__)
            continue
        out.append((u, s, webhook))
    return out


def ha_takes_over(role):
    """The actionable Aegis notification replaces the plain one in HA."""
    try:
        return role in ("admin", "superadmin") and settings()["offer_ha"]
    except Exception:
        return False


def sends_attacks(user, role, host):
    """Will offer() tell this person about an attack this sensor reports? A person with a machine scope and a sensor
    that is not trusted get no message with actions."""
    from . import permissions, state_aegis
    try:
        return ha_takes_over(role) and permissions.resolve(user, role).scope is None and state_aegis.is_trusted(host)
    except Exception as e:                                # noqa: BLE001 - not known: better told the main way
        logger.warning("[aegis-block] who gets the attacks cannot be read: %s", e)
        return False


def _plain_sender(user, s, sev):
    """(way, function) for a message without buttons: the main way of the category, for a critical one the backup when
    the main one is not set up. Who made no choice and has e-mail on got the finding there already: ("", None)."""
    from . import user_notify, utils
    r = (s.get("routes") or {}).get(user_notify.channel_category(utils.channel_for_plugin("aegis_ids")))
    if r:
        ways = (r["main"], r["backup"] if sev == "critical" else "")
    else:
        ways = ("",) if s["email_on"] and s["email"] else ("ha",)
    for way in ways:
        fn = user_notify.sender(user, way) if way else None
        if fn:
            return way, fn
    return "", None


def _logged(user, way, fn, sev, host):
    from . import notify_log, utils
    return notify_log.wrap_logged(fn, user, way, "incident", utils.channel_for_plugin("aegis_ids"), sev, host)


def _other_way(user, s, sev, title, body, host):
    """Home Assistant did not take an attack: it goes the main way of its category without buttons. When that one fails
    too, a critical one takes the backup and anything else waits in the outbox, like every other finding."""
    from . import notifier
    way, fn = _plain_sender(user, s, sev)
    return bool(fn) and notifier._with_retry(_logged(user, way, fn, sev, host), title, body)


def _main_way_too(user, s, sev, title, body, host):
    """The same attack without buttons by the chosen main way, when that is not Home Assistant."""
    from . import notifier
    way, fn = _plain_sender(user, s, sev)
    if fn and way != "ha":
        notifier._send_to_target((user, way), _logged(user, way, fn, sev, host), title, body, sev)


def _tell_plain(alert, host):
    """An attack that offer() does not send: the people who count on it there get it without buttons. A critical one
    once per address and signature, another one once an hour per signature and only for those who chose a way."""
    from . import notifier
    if not settings()["offer_ha"]:
        return                                # then it went the ordinary way, with the finding
    sev = alert_severity(alert)
    sid = alert.get("sid")
    if _seen_recently("plain:%s:%s:%s" % (host, sid, (external_ip(alert) or "") if sev == "critical" else "high"),
                      OFFER_HOURS if sev == "critical" else 1):
        return
    for u, s, _webhook in _recipients(host, sev):
        if sev != "critical" and not s.get("routes"):
            continue
        way, fn = _plain_sender(u, s, sev)
        if fn:
            en = s.get("lang") == "en"
            notifier._send_to_target((u, way), _logged(u, way, fn, sev, host), _title(alert, sev, en), _flow(alert, host, en), sev)


def _title(alert, sev, en, blocked=False):
    return "Aegis%s%s: %s" % ((" – blocked" if en else " – zablokováno") if blocked else "",
                              (" (critical)" if en else " (kritické)") if sev == "critical" else "",
                              str(alert.get("signature") or "")[:160])


def _flow(alert, host, en):
    return "%s → %s%s\n%s" % (alert.get("src_ip"), alert.get("dest_ip"), ":%s" % alert["dest_port"] if alert.get("dest_port") else "",
                              ("Sensor: %s" if en else "Sonda: %s") % host)


def _dur(days, en):
    return ("%d days" % days if en else "%d dní" % days) if days else ("permanently" if en else "trvale")


def _actions(token, can_block, days, en, can_unblock=False):
    acts = []
    if can_block:
        acts.append({"action": "SENTINEL_BLOCK_" + token,
                     "title": ("Block (%s)" if en else "Zablokovat (%s)") % _dur(days, en)})
    acts.append({"action": "SENTINEL_ANALYZE_" + token, "title": "Analyze" if en else "Analyzovat"})
    if can_unblock:
        acts.append({"action": "SENTINEL_UNBLOCK_" + token, "title": "Unblock" if en else "Odblokovat"})
    return acts


def _can_block(ip, st):
    return (bool(ip) and st["enabled"] and configured() and blockable(ip)
            and not _blocked(ip))


def _only_an_attempt(alert, ip):
    """Something from outside that needs nobody once the address is blocked. An answer of a server, a device of ours
    talking to the address and a sign that an attack succeeded still need a look at the device."""
    return (ip == alert.get("src_ip") and alert_severity(alert) != "critical"
            and str(alert.get("direction") or "").lower() != "to_client")


def _handled_to_digest(ip, alert, host, sev, now_blocked):
    """An attack that needs nobody: a line in the daily digest instead of a message."""
    from . import user_notify
    sig = str(alert.get("signature") or "")[:160]
    records = []
    for u, s, _webhook in _recipients(host, sev):
        en = s.get("lang") == "en"
        text = (("%s was blocked: %s" if en else "%s byla zablokována: %s") if now_blocked else
                ("%s is already blocked: %s" if en else "%s už je zablokovaná: %s")) % (ip, sig)
        records.append((u, "aegis_ids", "Aegis: " + sig, text, str(host)[:128]))
    if records:
        user_notify.queue_digest(records)


def offer(alert, host="", blocked=None):
    """Send a severe Aegis alert to Home Assistant. Actions: Block (outside
    address not blocked yet) or, after an automatic block (`blocked` =
    (ok, error)), Unblock; Analyze always. One-time token per notification.
    Returns the number of recipients."""
    st = settings()
    if not st["offer_ha"]:
        return 0
    ip = external_ip(alert) or ""
    sid = alert.get("sid")
    sev = alert_severity(alert)
    auto_ok = bool(blocked and blocked[0])
    if ip and _only_an_attempt(alert, ip) and (auto_ok or (blocked is None and _blocked(ip))):
        if not _seen_recently("handled:" + ip, OFFER_HOURS):
            _handled_to_digest(ip, alert, host, sev, auto_ok)
        return 0
    if blocked is None:
        told = _offered(ip, sid)
        if told and sev != "critical":
            return 0
        if told or not _rate_ok("offer", MAX_OFFERS_PER_HOUR):
            _tell_plain(alert, host)
            return 0
    _seen_recently("plain:%s:%s:%s" % (host, sid, ip), OFFER_HOURS)      # told by the message below
    rcpt = _recipients(host, sev)
    if not rcpt:
        return 0
    can_block = False if blocked is not None else _can_block(ip, st)
    token = secrets.token_urlsafe(24)
    now = datetime.now(timezone.utc)
    sig = str(alert.get("signature") or "")[:160]
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("INSERT INTO aegis_block_offers (token_hash, ip, reason, sid, created_at, expires_at, "
                         "alert_id, host, used_at, result) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (_hash(token), ip, sig, sid, _iso(now), _iso(now + timedelta(hours=OFFER_HOURS)),
                          alert.get("id"), str(host)[:128], _iso(now) if blocked is not None else None,
                          ("ok" if auto_ok else str(blocked[1])[:200]) if blocked is not None else ""))
            conn.commit()
        finally:
            conn.close()
    from . import user_notify
    days = st["days"]
    n = 0
    for u, s, webhook in rcpt:
        en = s.get("lang") == "en"
        title = _title(alert, sev, en, auto_ok)
        plain = _flow(alert, host, en)
        lines = [plain]
        if blocked is not None:
            if auto_ok:
                lines.append(("Automatically blocked %s (%s)." if en else
                              "%s automaticky zablokována (%s).") % (ip, _dur(days, en)))
            else:
                lines.append(("Automatic block of %s failed: %s" if en else
                              "Automatická blokace %s selhala: %s") % (ip, blocked[1]))
        elif can_block:
            lines.append(("Block %s (%s)?" if en else "Zablokovat %s (%s)?")
                         % (ip, _dur(days, en)))
        elif ip and _blocked(ip):
            lines.append(("%s is already blocked." if en else "%s je už zablokovaná.") % ip)
        try:
            user_notify.send_ha(s["ha_url"], webhook, title, "\n".join(lines), extra={
                "sentinel_action": "aegis", "ip": ip, "token": token,
                "actions": _actions(token, can_block, days, en, can_unblock=auto_ok)})
            n += 1
            # Home Assistant carries the buttons; who chose another main way gets the attack there as well
            _main_way_too(u, s, sev, title, "\n".join(lines) if blocked is not None else plain, host)
        except Exception as e:
            logger.warning("[aegis-block] notification for sid %s not sent to %s: %s", sid, u, e)
            n += _other_way(u, s, sev, title, "\n".join(lines) if blocked is not None else plain, host)
    return n


def _offer_row(token):
    if not token or len(token) > 100:
        return None, "invalid token"
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT token_hash, ip, reason, sid, expires_at, used_at, alert_id, host, analyzed_at, result "
                             "FROM aegis_block_offers WHERE token_hash=?", (_hash(token),)).fetchone()
        finally:
            conn.close()
    if not r:
        return None, "unknown token"
    row = dict(zip(("hash", "ip", "reason", "sid", "expires", "used", "alert_id", "host", "analyzed", "result"), r))
    if row["expires"] < _iso():
        return None, "expired"
    return row, ""


def use_offer(token):
    """Execute a block from an offer. One use only, within OFFER_HOURS."""
    row, err = _offer_row(token)
    if not row:
        return False, err
    if not row["ip"]:
        return False, "nothing to block"
    with db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute("UPDATE aegis_block_offers SET used_at=? WHERE token_hash=? AND used_at IS NULL",
                               (_iso(), row["hash"]))
            conn.commit()
            if cur.rowcount != 1:
                return False, "already used"
        finally:
            conn.close()
    ok, err = block(row["ip"], settings()["days"], "ha", row["reason"], row["sid"], "home-assistant")
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("UPDATE aegis_block_offers SET result=? WHERE token_hash=?", ("ok" if ok else err, row["hash"]))
            conn.commit()
        finally:
            conn.close()
    return ok, (row["ip"] if ok else err)


def unblock_offer(token):
    """Undo an automatic block from its Home Assistant notification. Once."""
    row, err = _offer_row(token)
    if not row:
        return False, err
    with db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute("UPDATE aegis_block_offers SET result='unblocked' WHERE token_hash=? AND result='ok'",
                               (row["hash"],))
            conn.commit()
            if cur.rowcount != 1:
                return False, "nothing to unblock"
        finally:
            conn.close()
    ok, err = unblock(row["ip"], "home-assistant")
    if not ok:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("UPDATE aegis_block_offers SET result='ok' WHERE token_hash=?", (row["hash"],))
                conn.commit()
            finally:
                conn.close()
    return ok, (row["ip"] if ok else err)


# AI call (set by the routes: service.execute_ollama) and the prompt shared
# with the explain button in the UI.
_ai = {"call": None}


def set_ai(fn):
    _ai["call"] = fn


def explain_prompt(alert, lang):
    from . import ai_guard
    fields = {k: alert.get(k) for k in ("signature", "category", "severity", "src_ip", "src_port", "dest_ip",
                                        "dest_port", "proto", "app_proto", "sid", "rev", "sid_count")}
    fields.update(alert.get("data") or {})
    raw = "\n".join("%s: %s" % (k, v) for k, v in fields.items() if v not in (None, "", {}))
    return ("You are a network security analyst. A Suricata IDS sensor on a home network bridge "
            "raised the alert below. Explain briefly: (1) what the rule detects, (2) how likely it is a "
            "false positive on a home network and why, (3) what to check or do next. Max 8 sentences. "
            "Answer in %s.\n\n%s" % ("English" if lang == "en" else "Czech",
                                      ai_guard.untrusted(raw, "IDS alert", max_len=4000)))


def analyze_offer(token):
    """Start the AI analysis of the alert behind a notification; the result
    goes back to Home Assistant. Once per notification."""
    row, err = _offer_row(token)
    if not row:
        return False, err
    if not row["alert_id"] or not _ai["call"]:
        return False, "analysis not available"
    with db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute("UPDATE aegis_block_offers SET analyzed_at=? WHERE token_hash=? AND analyzed_at IS NULL",
                               (_iso(), row["hash"]))
            conn.commit()
            if cur.rowcount != 1:
                return False, "already analyzed"
        finally:
            conn.close()
    if not background.submit("aegis", _analyze, row, token):
        with db_lock:  # refused: give the notification its single analysis back
            conn = _get_conn()
            try:
                conn.execute("UPDATE aegis_block_offers SET analyzed_at=NULL WHERE token_hash=?", (row["hash"],))
                conn.commit()
            finally:
                conn.close()
        return False, "busy"
    return True, ""


def _analyze(row, token):
    from . import state_aegis, user_notify
    try:
        alert = state_aegis.alert(row["alert_id"])
        if not alert:
            return
        st = settings()
        ip = row["ip"]
        can_block = _can_block(ip, st) and not row["used"]
        can_unblock = row.get("result") == "ok" and bool(ip) and _blocked(ip)
        rcpt = _recipients(row["host"], alert_severity(alert))
        replies = {}
        for u, s, webhook in rcpt:
            lang = "en" if s.get("lang") == "en" else "cs"
            if lang not in replies:
                try:
                    replies[lang] = (_ai["call"](explain_prompt(alert, lang), num_ctx=4096, max_tokens=500,
                                                 lang=lang) or "").strip()
                except Exception as e:
                    replies[lang] = ""
                    logger.warning("[aegis-block] analysis failed: %s", e)
            en = lang == "en"
            text = replies[lang] or ("The analysis failed." if en else "Analýza se nepovedla.")
            title = ("Aegis analysis: %s" if en else "Aegis analýza: %s") % str(alert.get("signature") or "")[:120]
            try:
                user_notify.send_ha(s["ha_url"], webhook, title, text[:1800], extra={
                    "sentinel_action": "aegis", "ip": ip, "token": token,
                    "actions": [a for a in _actions(token, can_block, st["days"], en, can_unblock)
                                if not a["action"].startswith("SENTINEL_ANALYZE_")]})
            except Exception as e:
                logger.warning("[aegis-block] analysis not sent to %s: %s", u, e)
    except Exception as e:
        logger.warning("[aegis-block] analysis: %s", e)


# --- from the ingest ----------------------------------------------------------------

def process_alerts(host, alerts):
    """Auto-block blacklisted inbound sources, offer severe alerts. Runs in a
    background thread: router calls must not hold up the sensor's report."""
    st = settings()
    learn_names()
    for a in alerts:
        try:
            src = a.get("src_ip")
            if is_blacklist(a):
                if st["enabled"] and configured() and st["auto_blacklist"]:
                    ip = external_ip(a)
                    if not auto_refused(a, src):
                        if not _seen_recently(src, 6) and not _blocked_or_offered(src) and _rate_ok("auto", MAX_AUTO_PER_HOUR):
                            block(src, st["days"], "blacklist", str(a.get("signature") or "")[:200], a.get("sid"), "auto")
                    elif (ip and not _released(ip) and not _blocked(ip) and not _seen_recently("offer:" + ip, 1)
                            and offer(a, host)):
                        continue                  # our machine talks to it: a person decides
                if a.get("severity") == 1 and not (_only_an_attempt(a, external_ip(a)) and _blocked(src)):
                    _tell_plain(a, host)
            elif a.get("severity") == 1:
                ip = external_ip(a)
                if (ip and st["enabled"] and st["auto_severe"] and configured() and not auto_refused(a, ip) and not _blocked(ip)
                        and not _seen_recently(ip, 6) and _rate_ok("auto", MAX_AUTO_PER_HOUR)):
                    res = block(ip, st["days"], "severe", str(a.get("signature") or "")[:200], a.get("sid"), "auto")
                    offer(a, host, blocked=res)
                    continue
                key = ("" if not ip or _only_an_attempt(a, ip) else "device:") + (ip or "sid:%s" % a.get("sid"))
                if not _seen_recently("offer:" + key, 1):
                    offer(a, host)
                elif alert_severity(a) == "critical":
                    _tell_plain(a, host)
        except Exception as e:
            logger.warning("[aegis-block] %s", e)


def process_async(host, alerts):
    if alerts:
        background.submit("aegis", process_alerts, host, list(alerts))
