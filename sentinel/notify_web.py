"""Ways of "My notifications" that lead to an address a person has entered: a general webhook, ntfy and the person's own
workflow in Microsoft Teams.

The address comes from an ordinary user, so it must not become a way into the inner network: only https, only public
addresses or hosts the administrator allows (outbound.py), no redirects, a deadline, and the answer is not read, only its
status.

The address, the topic, the tokens and the secret are kept encrypted and never appear in an error or in a log.
"""
import base64
import collections
import hashlib
import hmac
import json
import logging
import re
import threading
import time
import urllib.parse
from datetime import datetime, timezone

import requests

from . import outbound

logger = logging.getLogger("sentinel.notify_web")

DEADLINE_S = 10
PAUSE_S = 25                                  # a receiver that has just failed is not asked by further messages
LIMIT, LIMIT_WINDOW_S = 60, 3600              # messages of one person one way; the others wait and come as one
MAX_TEXT = 3500                               # characters of a message
NTFY_BYTES = 4096                             # ntfy turns a longer message into an attached file
TEAMS_BYTES = 28 * 1024                       # Teams refuses a bigger request
_TOPIC = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_TOKEN = re.compile(r"^[\x21-\x7e]{1,200}$")
_PRIORITY = {"low": 2, "medium": 3, "high": 4, "critical": 5}

_TEXTS = {
    "address": ("Adresa není platná.", "The address is not valid."),
    "https": ("Adresa musí začínat https://", "The address must start with https://"),
    "private": ("Adresa vede do vnitřní sítě. Povolit ji může jen správce v config.yaml (notify_internal_hosts).",
                "The address leads to an internal network. Only the administrator can allow it in config.yaml (notify_internal_hosts)."),
    "ha_host": ("Home Assistant na této adrese musí nejdřív povolit správce v config.yaml (notify_ha_hosts). Adresa je jen "
                "http(s)://server:port, bez cesty.",
                "An administrator must first allow Home Assistant at this address in config.yaml (notify_ha_hosts). The address "
                "is only http(s)://server:port, without a path."),
    "unknown": ("Jméno serveru v adrese neexistuje.", "The server name in the address does not exist."),
    "no_answer": ("Příjemce neodpovídá.", "The receiver does not answer."),
    "certificate": ("Příjemce nemá platný certifikát.", "The receiver has no valid certificate."),
    "late": ("Příjemce neodpověděl do %d sekund." % DEADLINE_S, "The receiver did not answer within %d seconds." % DEADLINE_S),
    "redirect": ("Příjemce odkazuje na jinou adresu. Zadejte přímo tu.",
                 "The receiver points to another address. Enter that one."),
    "status": ("Příjemce zprávu odmítl", "The receiver refused the message"),
    "paused": ("Příjemce před chvílí neodpověděl.", "The receiver did not answer a moment ago."),
    "limit": ("Příliš mnoho zpráv touto cestou, nejvýše %d za hodinu." % LIMIT,
              "Too many messages this way, at most %d an hour." % LIMIT),
    "topic": ("Téma ntfy smí mít jen písmena bez diakritiky, číslice, - a _, nejvýše 64 znaků.",
              "The ntfy topic may have only letters without accents, digits, - and _, at most 64 characters."),
    "token": ("Token nebo tajný klíč má nejvýše 200 znaků, bez mezer a bez diakritiky.",
              "A token or a secret has at most 200 characters, without spaces and accents."),
    "token_again": ("Server ntfy je jiný, zadejte token znovu nebo ho odeberte.",
                    "The ntfy server has changed, enter the token again or remove it."),
    "webhook": ("Webhook potřebuje adresu.", "The webhook needs an address."),
    "ntfy": ("ntfy potřebuje server a téma.", "ntfy needs a server and a topic."),
    "teams_me": ("Teams potřebuje adresu pracovního postupu.", "Teams needs the address of a workflow."),
}


class WayError(ValueError):
    """`code` is a key of _TEXTS; the message never holds the address."""

    def __init__(self, code, status=0):
        self.code, self.status = code, status
        super().__init__(self.text("en"))

    def text(self, lang) -> str:
        text = _TEXTS[self.code][lang == "en"]
        return "%s (HTTP %d)." % (text, self.status) if self.code == "status" else text


# ── the address ─────────────────────────────────────────────────────────────

def check_url(url: str, bare: bool = False) -> None:
    """WayError when this address cannot be used. bare: only a server, without a path. Asked before saving to tell the
    person; what decides is the check at every connection."""
    try:
        p = urllib.parse.urlsplit(url)
        host, port = p.hostname or "", p.port or 443
    except ValueError:
        raise WayError("address") from None
    if p.scheme != "https":
        raise WayError("https")
    if not host or p.username is not None or p.password is not None or p.fragment or len(url) > 2000 \
            or re.search(r"[\s\\]", url) or (bare and (p.path not in ("", "/") or p.query)):
        raise WayError("address")
    try:
        outbound.lookup(host, port)
    except TimeoutError:
        raise WayError("no_answer") from None
    except outbound.Refused as e:
        raise WayError(e.code) from None


def _post(url: str, body: bytes, headers: dict) -> None:
    code = ""
    with outbound.Deadline(DEADLINE_S) as deadline:
        try:
            with outbound.session() as session:
                with session.post(url, data=body, timeout=(5, DEADLINE_S), allow_redirects=False, stream=True,
                                  headers={"Content-Type": "application/json", "User-Agent": "Sentinel", **headers}) as r:
                    status = r.status_code
        except outbound.Refused as e:
            code = e.code
        except requests.exceptions.SSLError:
            code = "certificate"
        except Exception:                     # noqa: BLE001 - their texts hold the address
            code = "no_answer"
        if deadline.over or (code and not deadline.left()):
            code = "late"
    if code:
        raise WayError(code)
    if 300 <= status < 400:
        raise WayError("redirect")
    if not 200 <= status < 300:
        raise WayError("status", status)


# ── limits ──────────────────────────────────────────────────────────────────

_paused = {}                                  # (person, way): not asked again before this time
_sent = {}                                    # (person, way): when the last messages went
_lock = threading.Lock()


def forget(username: str) -> None:
    """The person has changed the settings: the old failures say nothing about the new address."""
    with _lock:
        for name in [n for n in _paused if n[0] == username]:
            del _paused[name]


def _may_send(name: tuple, test: bool) -> None:
    now = time.monotonic()
    with _lock:
        if not test and _paused.get(name, 0) > now:
            raise WayError("paused")
        sent = _sent.setdefault(name, collections.deque())
        while sent and sent[0] <= now - LIMIT_WINDOW_S:
            sent.popleft()
        if len(sent) >= LIMIT:
            raise WayError("limit")
        sent.append(now)


# ── messages ────────────────────────────────────────────────────────────────

def _plain(text: str) -> str:
    """Slack and Mattermost would turn <!channel> or @all from a finding into a call to everybody."""
    return re.sub(r"@(?=channel|here|all|everyone)", "@\u200b", re.sub(r"<(?=[!@#A-Za-z])", "<\u200b", text), flags=re.I)


def _cut(text: str, size: int) -> str:
    raw = text.encode()
    return text if len(raw) <= size else raw[:size - 3].decode(errors="ignore") + "…"


def _facts(title: str, body: str, about: dict, page: str) -> dict:
    """What every way says about a message."""
    from . import notify_app
    ref = about.get("ref") or ""
    back = ref.endswith("|agent_back")
    resolved = back or ref.startswith("souhrn_vyreseno")
    key = "" if resolved or about.get("kind") != "incident" else ref.partition("|more|")[0]
    link = page
    if page and key and len(key) <= 500 and notify_app._open([key]):
        link = page + "#issue/" + base64.urlsafe_b64encode(key.encode()).decode()
    elif page and about.get("kind") == "message":            # between people (people_notify)
        link = page + "#messages"
    event = ref[:-len("agent_back")] + "agent_offline" if back else key or ref or title + "\n" + body
    return {"event": hashlib.sha256(event.encode()).hexdigest()[:32], "resolved": resolved, "link": link,
            "severity": "info" if resolved else about.get("severity") or "info", "machine": about.get("host") or "",
            "title": title[:250], "body": body[:MAX_TEXT]}


def _webhook(secrets: dict, _s: dict, f: dict) -> tuple:
    text = "\n".join(x for x in (_plain(f["title"]), _plain(f["body"]), f["link"]) if x)
    data = {"version": 1, "event": f["event"], "severity": f["severity"], "machine": f["machine"], "title": f["title"],
            "text": text, "link": f["link"], "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "resolved": f["resolved"]}
    body, headers = json.dumps(data, ensure_ascii=False).encode(), {}
    if secrets.get("webhook_secret"):
        stamp = str(int(time.time()))
        headers = {"X-Sentinel-Timestamp": stamp, "X-Sentinel-Signature": "sha256=" + hmac.new(
            secrets["webhook_secret"].encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()}
    return secrets["webhook_url"], body, headers


def _ntfy(secrets: dict, s: dict, f: dict) -> tuple:
    data = {"topic": secrets["ntfy_topic"], "title": f["title"], "message": _cut(f["body"], NTFY_BYTES),
            "priority": _PRIORITY.get(f["severity"], 3), "tags": [t for t in (f["severity"], f["machine"]) if t]}
    if f["link"]:
        data["click"] = f["link"]
    headers = {"Authorization": "Bearer " + secrets["ntfy_token"]} if secrets.get("ntfy_token") else {}
    return s["ntfy_server"] + "/", json.dumps(data, ensure_ascii=False).encode(), headers


def _teams(secrets: dict, s: dict, f: dict) -> tuple:
    """An adaptive card. The text goes into text runs: a text block would read a finding as Markdown with links."""
    en = s.get("lang") == "en"
    lines = [x for x in f["body"].split("\n") if x.strip()]
    lines = lines[:60] + (["…"] if len(lines) > 60 else [])

    def run(text, **more):
        return {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": text, **more}]}
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2",
            "body": [run(f["title"], weight="bolder", size="medium")] + [run(x) for x in lines]}
    if f["machine"]:
        card["body"].append(run(("Machine: " if en else "Stroj: ") + f["machine"], isSubtle=True))
    if f["link"]:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in Sentinel" if en else "Otevřít v Sentinelu", "url": f["link"]}]
    data = {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}
    body = json.dumps(data, ensure_ascii=False).encode()
    while len(body) > TEAMS_BYTES and len(card["body"]) > 2:
        del card["body"][len(card["body"]) // 2:]
        body = json.dumps(data, ensure_ascii=False).encode()
    return secrets["teams_me_url"], body, {}


_MAKE = {"webhook": _webhook, "ntfy": _ntfy, "teams_me": _teams}
# Every way: what it cannot work without. ntfy_server is the only one that is not secret.
NEEDS = {"webhook": ("webhook_url",), "ntfy": ("ntfy_server", "ntfy_topic"), "teams_me": ("teams_me_url",)}
SECRETS = ("webhook_url", "webhook_secret", "ntfy_topic", "ntfy_token", "teams_me_url")


def is_set(way: str, s: dict, secrets: dict) -> bool:
    return all(secrets.get(n) or s.get(n) for n in NEEDS[way])


def changed(old: dict, data: dict, s: dict, server_before: str) -> dict:
    """The secrets after saving `data`: an empty or missing field keeps its value, <field>_clear removes it."""
    out = dict(old)
    for name in SECRETS:
        value = str(data.get(name) or "").strip()
        if data.get(name + "_clear"):
            out.pop(name, None)
        elif value:
            if name.endswith("_url"):
                check_url(value)
            elif not (_TOPIC if name == "ntfy_topic" else _TOKEN).match(value):
                raise WayError("topic" if name == "ntfy_topic" else "token")
            out[name] = value
    if s["ntfy_server"] and s["ntfy_server"] != server_before:
        check_url(s["ntfy_server"], bare=True)
        # a token must not be sent to a server it was not entered for
        if out.get("ntfy_token") and not str(data.get("ntfy_token") or "").strip():
            raise WayError("token_again")
    for way in NEEDS:
        if s[way + "_on"] and not is_set(way, s, out):
            raise WayError(way)
    return out


def send(username: str, way: str, s: dict, secrets: dict, title: str, body: str, about: dict = None, test: bool = False) -> None:
    """One message. Raises WayError."""
    name, now = (username, way), time.monotonic()
    _may_send(name, test)
    try:
        _post(*_MAKE[way](secrets, s, _facts(str(title), str(body), about or {}, s.get("page") or "")))
    except WayError:
        with _lock:
            _paused[name] = now + PAUSE_S       # sooner than the outbox tries again
        raise
    with _lock:
        _paused.pop(name, None)
