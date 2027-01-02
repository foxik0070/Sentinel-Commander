import os
import ssl
import logging
import re
import requests
import json
import tempfile
import time
import mmap
import threading
from datetime import datetime, timezone
from collections import defaultdict, deque
from . import config

# --- Logging Setup ---
def _writable_log_file(path: str) -> str:
    """Non-root run (CI, tests): /var/log/sentinel-commander may not be writable —
    fall back to the system temp dir instead of failing at import."""
    log_dir = os.path.dirname(path)
    try:
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        with open(path, "a"):
            pass
        return path
    except (PermissionError, OSError):
        return os.path.join(tempfile.gettempdir(), os.path.basename(path))

logging.basicConfig(filename=_writable_log_file(config.MAIN_LOG_FILE), level=logging.INFO, format='[%(asctime)s] %(message)s')

ollama_logger = logging.getLogger("ollama")
ollama_handler = logging.FileHandler(_writable_log_file(config.OLLAMA_LOG_FILE))
ollama_handler.setFormatter(logging.Formatter('[%(asctime)s] %(message)s'))
ollama_logger.addHandler(ollama_handler)
ollama_logger.setLevel(logging.INFO)
ollama_logger.propagate = False

# Python keeps the bytes of a file name that are not text as single surrogates. No database and no log takes those.
_SURROGATE = re.compile("[\ud800-\udfff]")
_SURROGATE_ESCAPE = re.compile(r"\\\\|\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u([dD][89a-fA-F][0-9a-fA-F]{2})")
MESSAGE_MAX = 8000             # characters; the longest texts of the agent's checks have about 5000


def _visible(code: int) -> str:
    """The byte the surrogate stands for, written out, so that two different names stay different."""
    return "\\x%02x" % (code - 0xDC00) if 0xDC80 <= code <= 0xDCFF else "\ufffd"


def whole_text(s: str) -> str:
    """The text without single surrogates."""
    return _SURROGATE.sub(lambda m: _visible(ord(m[0])), s)


def whole_json(text: str) -> str:
    """The same for a JSON document, where they are written as \\udcXX (pairs are characters and stay)."""
    return _SURROGATE_ESCAPE.sub(lambda m: json.dumps(_visible(int(m[1], 16)))[1:-1] if m[1] else m[0], text)


def request_json(request, **kw):
    """request.get_json() without single surrogates; None when it is no JSON."""
    data = request.get_json(silent=True, **kw)
    if data is not None:
        try:
            text = request.get_data().decode("utf-8")
            clean = whole_json(text)
            if clean != text:
                data = json.loads(clean)
        except ValueError:                        # another encoding than UTF-8: as it was read above
            pass
    return data


def cut_message(s: str, limit: int = MESSAGE_MAX) -> str:
    """A long message shortened so that everybody sees it; the finding is worth more than the end of its text."""
    if len(s) <= limit:
        return s
    note = " … (cut, %d characters)" % len(s)
    return s[:limit - len(note)] + note


def log_message(msg: str):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S,%f")[:-3]
    print(f"[+] [{timestamp}] {str(msg).strip()}")
    logging.info(msg)

def read_file_mmap(file_path: str) -> str:
    """Reads the entire file efficiently using memory mapping."""
    if not os.path.exists(file_path): 
        return ""
    try:
        file_size = os.path.getsize(file_path)
        if file_size == 0: 
            return ""
        with open(file_path, "rb") as f:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                return mm.read().decode('utf-8', errors='replace')
    except Exception:
        try:
            with open(file_path, "r", errors="replace") as f: 
                return f.read()
        except: 
            return ""

def utcnow() -> datetime:
    """Now in UTC without a zone, the shape stored times have (datetime.utcnow() is deprecated)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

def current_rss_mb() -> float:
    """Memory the process holds now (ru_maxrss is the highest since the start and never falls)."""
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024)
    except (OSError, ValueError, IndexError):          # no /proc: the peak is better than nothing
        import resource
        import sys
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024

def read_tail(file_path: str, lines: int, max_bytes: int = 4 * 1024 * 1024) -> tuple[str, bool]:
    """The last `lines` lines of a file and whether something before them was left out."""
    with open(file_path, "rb") as f:
        pos = f.seek(0, 2)
        chunks, found = [], 0
        stop = max(0, pos - max_bytes)
        while pos > stop and found <= lines:
            size = min(65536, pos - stop)
            pos -= size
            f.seek(pos)
            chunks.append(f.read(size))
            found += chunks[-1].count(b"\n")
    parts = b"".join(reversed(chunks)).splitlines(keepends=True)
    cut = pos > 0 or len(parts) > lines
    return b"".join(parts[-lines:]).decode("utf-8", errors="replace"), cut

def send_to_teams(message: str, channel_type: str = "general"):
    if not getattr(config, "TEAMS_ENABLED", False):
        return

    if not getattr(config, "TEAMS_CHANNELS", None): 
        return

    webhook_url = config.TEAMS_CHANNELS.get(channel_type)
    if not webhook_url:
        return

    formatted_message = re.sub(r"(&(?:#\w+|[a-zA-Z]+);)|;", lambda m: m.group(1) or "<br>", message)
    
    replacements = {
        "Target:": "🎯 <b>Target:</b>", "target:": "🎯 <b>Target:</b>",
        "Source:": "📡 <b>Source:</b>", "source:": "📡 <b>Source:</b>",
        "Target Node:": "🎯 <b>Target Node:</b>", "Source IP:": "📡 <b>Source IP:</b>",
        "Node:": "🖥️ <b>Node:</b>", "node:": "🖥️ <b>Node:</b>",
        "Cluster:": "🗄️ <b>Cluster:</b>", "cluster:": "🗄️ <b>Cluster:</b>",
        "Problem:": "🐛 <span style='color:black; font-weight:bold'>Problem:</span>",
        "problem:": "🐛 <span style='color:black; font-weight:bold'>Problem:</span>",
        "Command:": "⌨️ <span style='color:black; font-weight:bold; font-family:monospace'>Command:</span>",
        "command:": "⌨️ <span style='color:black; font-weight:bold; font-family:monospace'>Command:</span>",
        "Description": "📝 <span style='color:black; font-weight:bold'>Description</span>",
        "Severity": "🌡️ <span style='color:black; font-weight:bold'>Severity</span>",
        "Status": "🚦 <b>Status</b>",
        "Warning:": "⚠️ <span style='color:orange; font-weight:bold'>Warning:</span>",
        "[!]": "⚠️",
        "Critical:": "🚨 <span style='color:red; font-weight:bold'>Critical:</span>",
        "PROBLEM": "🚨 <span style='color:red; font-weight:bold'>PROBLEM</span>",
        "Error:": "❌ <span style='color:red; font-weight:bold'>Error:</span>",
        "FAILED": "🔥 <span style='color:red; font-weight:bold'>FAILED</span>",
        "UNREACHABLE": "🔴 <span style='color:red; font-weight:bold'>UNREACHABLE</span>",
        "Resolved:": "✅ <span style='color:green; font-weight:bold'>Resolved:</span>",
    }
 
    for keyword, replacement in replacements.items():
        formatted_message = formatted_message.replace(keyword, replacement)

    if getattr(config, "ARGS", {}).get("DEBUG_MODE"):
        print(f"[DEBUG] Teams Payload ({channel_type}): {webhook_url}")
        return

    def _teams_post(*_):
        post_detector_message(webhook_url, formatted_message)

    # On error the message used to be logged and dropped (on 4 Dec a 7-minute
    # outage lost 32 detector reports that way). Now the same retry queue as the
    # main notification path: further attempts after 30 s, 2 min and 5 min.
    from . import notify_log
    _teams_post = notify_log.wrap_logged(_teams_post, "*", "teams", "detector", channel_type, "")
    title = message.split("\n")[0][:200]
    try:
        _teams_post(title, message)
    except Exception as e:
        log_message(f"[!] Error sending to Teams ({channel_type}): {e} — zkusim znovu")
        from . import notifier
        now = time.time()
        if notify_log.outbox_add(_teams_post.outbox, title, formatted_message, now, now + notifier._RETRY_BACKOFF[0], 1) is None:
            with notifier._retry_lock:              # not stored (a full disk): kept in memory
                notifier._retry_queue.append((_teams_post, (title, message), {}, 1, now + notifier._RETRY_BACKOFF[0]))


def post_detector_message(webhook_url: str, body: str):
    """One already formatted detector report to a Teams channel; raises when it was not taken."""
    requests.post(webhook_url, json={"poster": "Sentinel", "location": "Channel", "body": {"messageBody": body}},
                  headers={"Content-Type": "application/json; charset=utf-8"}, timeout=10).raise_for_status()

# --- GENERIC WEBHOOK ---
# --- HOME ASSISTANT NOTIFICATIONS ---
# --- SECURITY MANAGER ---
class SecurityManager:
    def __init__(self):
        self.login_attempts = defaultdict(list)
        self.banned_ips = {}
        self._code_failures = {}
        self.request_history = defaultdict(lambda: defaultdict(deque))
        self._key_history = defaultdict(deque)
        self._key_lock = threading.Lock()
        self._keep_bans = False                 # set by restore_bans(), once the database is there
        # 103: API key brute-force tracking {key_prefix: [timestamps]}
        self._api_key_attempts: dict = defaultdict(list)
    
    def _get_whitelist(self): return config.SECURITY.get("whitelist", ["127.0.0.1"])
    def _get_max_login(self): return config.SECURITY.get("login_max_attempts", 5)
    def _get_ban_time(self): return config.SECURITY.get("login_ban_time", 300)
    def _get_limit(self, atype):
        defaults = {'chat': 60, 'upload': 10, 'ingest': 600, 'ingest_host': 30, 'webhook': 120}
        return config.SECURITY.get(f"rate_limit_{atype}", defaults.get(atype, 30))

    def _cleanup_attempts(self, ip):
        now = time.time()
        self.login_attempts[ip] = [t for t in self.login_attempts[ip] if t > now - self._get_ban_time()]

    def restore_bans(self):
        """Takes over the bans that were running before a restart and keeps new ones in the database."""
        from . import state
        self._keep_bans = True
        try:
            saved = json.loads(state.get_setting('login_bans') or '{}')
            now = time.time()
            self.banned_ips.update({ip: float(until) for ip, until in saved.items() if float(until) > now})
        except (ValueError, TypeError, AttributeError) as e:
            log_message(f"Security: saved login bans cannot be read: {e}")
        try:
            saved = json.loads(state.get_setting('login_code_failures') or '{}')
            oldest = time.time() - self.CODE_WINDOW
            for account, times in saved.items():
                recent = [float(t) for t in times if float(t) > oldest]
                if recent:
                    self._code_failures[account] = recent
        except (ValueError, TypeError, AttributeError) as e:
            log_message(f"Security: saved second factor failures cannot be read: {e}")

    def _save_bans(self):
        if not self._keep_bans:
            return
        from . import state
        now = time.time()
        state.set_setting('login_bans', json.dumps({ip: t for ip, t in list(self.banned_ips.items()) if t > now}))

    def _forget_quiet(self, table, window, size=5000):
        """Addresses that have been quiet leave no empty or stale entry behind."""
        if len(table) <= size:
            return
        oldest = time.time() - window
        for key, times in list(table.items()):
            if not times or times[-1] < oldest:
                table.pop(key, None)

    def is_ip_banned(self, ip):
        if ip in self._get_whitelist(): return False
        until = self.banned_ips.get(ip)        # read once: another request may remove it at any moment
        if until is None:
            return False
        if time.time() > until:
            self.banned_ips.pop(ip, None)
            return False
        return True

    def register_failed_login(self, ip):
        if ip in self._get_whitelist(): return
        now = time.time()
        self._cleanup_attempts(ip)
        self.login_attempts[ip].append(now)
        self._forget_quiet(self.login_attempts, self._get_ban_time())
        count = len(self.login_attempts[ip])
        max_attempts = self._get_max_login()
        log_message(f"Security: Failed login from {ip}. Attempt {count}/{max_attempts}")
        if count >= max_attempts:
            self.banned_ips[ip] = now + self._get_ban_time()
            log_message(f"Security Warning: IP {ip} BANNED for {self._get_ban_time()}s.")
            self._save_bans()

    # Wrong second-factor codes per account: whoever sends them knows the password and may change addresses.
    CODE_ATTEMPTS, CODE_WINDOW = 10, 900

    def code_attempts_used_up(self, account):
        """Too many wrong codes for this account in the last 15 minutes, whatever addresses they came from."""
        now = time.time()
        recent = [t for t in self._code_failures.get(account, []) if t > now - self.CODE_WINDOW]
        if recent:
            self._code_failures[account] = recent
        else:
            self._code_failures.pop(account, None)
        return len(recent) >= self.CODE_ATTEMPTS

    def register_wrong_code(self, account):
        now = time.time()
        self._code_failures.setdefault(account, []).append(now)
        if self._keep_bans:
            from . import state
            recent = {a: [t for t in times if t > now - self.CODE_WINDOW][-self.CODE_ATTEMPTS:]
                      for a, times in list(self._code_failures.items())}
            state.set_setting('login_code_failures', json.dumps({a: t for a, t in recent.items() if t}))

    def check_rate_limit(self, ip, action_type):
        if ip in self._get_whitelist(): return True
        limit = self._get_limit(action_type)
        now = time.time()
        if len(self.request_history) > 5000:
            for key, kinds in list(self.request_history.items()):
                if all(not h or h[-1] < now - 60 for h in list(kinds.values())):
                    self.request_history.pop(key, None)
        history = self.request_history[ip][action_type]
        while history and history[0] < now - 60: 
            history.popleft()
        if len(history) >= limit:
            log_message(f"Security: Rate limit exceeded for {ip} on {action_type}.")
            return False
        history.append(now)
        return True

    # Requests per minute per API KEY by scope (not per address: one script behind a shared address, or one key
    # used from many, is what gets limited). `security.api_key_rate_limits` in config.yaml overrides, 0 = unlimited.
    API_KEY_LIMITS = {'read': 600, 'read:root': 60, 'read:display': 60, 'write': 300, 'admin': 300}

    def check_key_rate_limit(self, key_id, scope):
        """(allowed, limit). Sliding one-minute window per key id."""
        over = config.SECURITY.get('api_key_rate_limits') or {}
        try:
            limit = int(over.get(scope, self.API_KEY_LIMITS.get(scope, 300)))
        except (TypeError, ValueError):
            limit = self.API_KEY_LIMITS.get(scope, 300)
        if limit <= 0:
            return True, 0
        now = time.time()
        with self._key_lock:
            h = self._key_history[key_id]
            while h and h[0] < now - 60:
                h.popleft()
            if len(h) >= limit:
                return False, limit
            h.append(now)
            if len(self._key_history) > 5000:                       # forget keys that have gone quiet
                for k in [k for k, v in self._key_history.items() if not v or v[-1] < now - 60]:
                    del self._key_history[k]
        return True, limit

    def check_api_key_rate_limit(self, key_prefix: str, ip: str) -> bool:
        """103: Rate-limit failed API key attempts per IP. Max 20 failed attempts/min → 5min block."""
        now = time.time()
        attempts = self._api_key_attempts[ip]
        # Prune entries older than 60s
        self._api_key_attempts[ip] = [t for t in attempts if now - t < 60]
        if len(self._api_key_attempts[ip]) >= 20:
            log_message(f"Security: API key brute-force detected from {ip} ({len(self._api_key_attempts[ip])} attempts/min)")
            return False
        self._api_key_attempts[ip].append(now)
        self._forget_quiet(self._api_key_attempts, 60)
        return True

security = SecurityManager()

# ==============================================================================
# MQTT & HOME ASSISTANT AUTO-DISCOVERY MANAGER
# ==============================================================================
try:
    import paho.mqtt.client as mqtt
    MQTT_AVAILABLE = True
except ImportError:
    MQTT_AVAILABLE = False

class SentinelMqttManager:
    def __init__(self):
        self.client = None
        self.connected = False
        self.ha_discovery_prefix = "homeassistant"
        
    def start(self):
        if not getattr(config, "MQTT_ENABLED", False):
            return
        if not MQTT_AVAILABLE:
            log_message("[!] MQTT enabled, but the paho-mqtt library is missing. Try pip install paho-mqtt.")
            return

        instance_id = getattr(config, "INSTANCE_NAME", "Sentinel").lower().replace(" ", "_")
        self.client = mqtt.Client(client_id=f"sentinel_core_{instance_id}")
        
        if config.MQTT_USER and config.MQTT_PASS:
            self.client.username_pw_set(config.MQTT_USER, config.MQTT_PASS)
            
        if getattr(config, "MQTT_TLS", False):
            try:
                self.client.tls_set_context(self._tls_context())
            except (OSError, ValueError) as e:
                # never fall back to plaintext: the password would go out unprotected
                log_message(f"[!] MQTT TLS cannot be set up, not connecting: {e}")
                return

        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        
        try:
            log_message(f"Pripojovani k MQTT brokeru {config.MQTT_HOST}:{config.MQTT_PORT}...")
            self.client.connect_async(config.MQTT_HOST, config.MQTT_PORT, 60)
            self.client.loop_start()
        except Exception as e:
            log_message(f"[!] MQTT connection failed: {e}")

    @staticmethod
    def _tls_context():
        ctx = ssl.create_default_context(cafile=config.MQTT_TLS_CA or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if not config.MQTT_TLS_VERIFY:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _on_connect(self, client, userdata, flags, rc):
        if rc == 0:
            self.connected = True
            log_message(f"[+] Connected to the MQTT broker at {config.MQTT_HOST}")
            self.publish("status", "online", retain=True)
            self._publish_ha_autodiscovery()
        else:
            log_message(f"[!] MQTT refused the connection. Return code: {rc}")

    def _on_disconnect(self, client, userdata, rc):
        self.connected = False
        if rc != 0:
            log_message("[!] Lost connection to the MQTT broker. Attempting reconnect...")

    def publish(self, subtopic, payload, retain=False):
        if not self.connected or not self.client:
            return
        
        instance_id = getattr(config, "INSTANCE_NAME", "Sentinel").lower().replace(" ", "_")
        full_topic = f"{config.MQTT_TOPIC_PREFIX}/{instance_id}/{subtopic}"
        
        if isinstance(payload, dict):
            payload = json.dumps(payload)
            
        self.client.publish(full_topic, str(payload), retain=retain)

    def _publish_ha_autodiscovery(self):
        """Generates MQTT Auto-Discovery payloads so HA creates sensors instantly."""
        instance_name = getattr(config, "INSTANCE_NAME", "Sentinel")
        node_id = instance_name.lower().replace(" ", "_")
        device_info = {
            "identifiers": [f"sentinel_{node_id}"],
            "name": f"Sentinel ({instance_name})",
            "model": "Sentinel",
            "manufacturer": "FoxiK",
            "sw_version": getattr(config, "VERSION", "unknown")
        }

        # EXTENDED SENSOR LIST FOR A FULL DASHBOARD IN HA
        sensors = [
            # Finding counts as in the UI header (channels.list_counts). The count can go down,
            # hence measurement, not total_increasing.
            {"id": "active_issues", "name": "Active Issues", "icon": "mdi:alert-circle", "unit": "issues", "class": "measurement"},
            {"id": "infra_issues", "name": "Infra Issues", "icon": "mdi:server", "class": "measurement"},
            {"id": "agent_issues", "name": "Agent Issues", "icon": "mdi:server-network", "class": "measurement"},
            {"id": "root_issues", "name": "Root Sessions", "icon": "mdi:shield-account", "class": "measurement"},
            {"id": "security_issues", "name": "Security & CVEs", "icon": "mdi:security", "class": "measurement"},
            {"id": "rt_issues", "name": "RT Tickets", "icon": "mdi:ticket-outline", "class": "measurement"},
            {"id": "aegis_alerts_24h", "name": "Aegis Alerts 24h", "icon": "mdi:shield-alert", "class": "measurement"},
            {"id": "aegis_severe_24h", "name": "Aegis Severe Alerts 24h", "icon": "mdi:shield-alert-outline", "class": "measurement"},
            {"id": "aegis_muted_24h", "name": "Aegis Muted Alerts 24h", "icon": "mdi:volume-off", "class": "measurement"},
            {"id": "aegis_blocked", "name": "Aegis Blocked on Router", "icon": "mdi:cancel", "class": "measurement"},
            {"id": "cpu_load", "name": "CPU Load", "icon": "mdi:cpu-64-bit", "unit": "%", "class": "measurement"},
            {"id": "ram_usage", "name": "RAM Usage", "icon": "mdi:memory", "unit": "%", "class": "measurement"},
            {"id": "disk_usage", "name": "Log Disk Usage", "icon": "mdi:harddisk", "unit": "%", "class": "measurement"},
            {"id": "swap_usage", "name": "Swap Usage", "icon": "mdi:swap-horizontal", "unit": "MB", "class": "measurement"},
            {"id": "db_size", "name": "Database Size", "icon": "mdi:database"},
            {"id": "threads", "name": "Active Threads", "icon": "mdi:chart-timeline-variant", "unit": "threads"},
            {"id": "ai_requests", "name": "Total AI Requests", "icon": "mdi:robot-outline", "unit": "req", "class": "total_increasing"},
            {"id": "ai_latency", "name": "AI Avg Latency", "icon": "mdi:timer-outline", "unit": "s", "class": "measurement"},
            {"id": "queue_depth", "name": "AI Queue Depth", "icon": "mdi:tray-full", "unit": "tasks"},
            {"id": "active_clients", "name": "Connected Clients", "icon": "mdi:account-network", "unit": "clients"},
            {"id": "rag_status", "name": "RAG Status", "icon": "mdi:brain"},
            {"id": "uptime", "name": "Uptime", "icon": "mdi:clock-outline"}
        ]

        for s in sensors:
            topic = f"{self.ha_discovery_prefix}/sensor/sentinel_{node_id}/{s['id']}/config"
            state_topic = f"{config.MQTT_TOPIC_PREFIX}/{node_id}/telemetry"
            
            payload = {
                "name": f"{instance_name} {s['name']}",
                "unique_id": f"sentinel_{node_id}_{s['id']}",
                "state_topic": state_topic,
                "value_template": f"{{{{ value_json.{s['id']} }}}}",
                "icon": s['icon'],
                "device": device_info
            }
            if "unit" in s: payload["unit_of_measurement"] = s["unit"]
            if "class" in s: payload["state_class"] = s["class"]

            self.client.publish(topic, json.dumps(payload), retain=True)

mqtt_manager = SentinelMqttManager()


def stale_age_label(issue: dict) -> str | None:
    """Lifecycle: returns an age label ('26h' / '3d') if the issue exceeded 50 %
    of its stale TTL (config STALE_TTL_BY_SEVERITY), otherwise None.
    Shared between the main view renderer and the modal view."""
    try:
        ttl_map = getattr(config, 'STALE_TTL_BY_SEVERITY', {}) or {}
        sev = (issue.get('severity_set') or '').lower()
        ttl_h = float(ttl_map.get(sev or 'default', ttl_map.get('default', 24)))
        if ttl_h <= 0:
            return None
        ls = datetime.fromisoformat(issue.get('last_seen', ''))
        if ls.tzinfo is None:
            ls = ls.replace(tzinfo=timezone.utc)
        age_h = (datetime.now(timezone.utc) - ls).total_seconds() / 3600
        if age_h <= ttl_h * 0.5:
            return None
        return f"{age_h:.0f}h" if age_h < 48 else f"{age_h/24:.0f}d"
    except Exception:
        return None


def channel_for_plugin(plugin: str) -> str:
    """Channel by plugin name, according to config.CHANNEL_MAP.

    Evaluated in CHANNEL_MAP_ORDER order and the FIRST match wins, because the
    patterns overlap: agent_security_root_monitor also matches the pattern
    agent_security_*, and belongs to the root channel.

    This logic used to be carried by two hardcoded name sets in two ingest
    paths, with different content — so the same detection could end up in a
    different channel depending on which way it came in.
    """
    import fnmatch
    name = (plugin or '').strip()
    if not name:
        return getattr(config, 'CHANNEL_DEFAULT', 'agent')
    channel_map = getattr(config, 'CHANNEL_MAP', {}) or {}
    order = getattr(config, 'CHANNEL_MAP_ORDER', None) or list(channel_map.keys())
    for channel in order:
        for pattern in channel_map.get(channel, []) or []:
            if name == pattern or fnmatch.fnmatchcase(name, pattern):
                return channel
    return getattr(config, 'CHANNEL_DEFAULT', 'agent')


def agent_issue_key(hostname: str, plugin: str, target=None) -> str:
    """Key of an agent finding: one per machine and check. Only a Proxmox host's report about the decoys of its
    containers is a second finding of the same check; its own decoy keeps the key it has always had. Each service
    Alert watches is a finding of its own: they fail and recover one by one."""
    key = f"AGENT|{hostname}|{plugin}"
    if plugin == "agent_decoy_read" and target == "containers":
        key += "|containers"
    elif plugin == "service_monitor" and target:
        key += "|" + str(target).replace("|", "_")[:100]
    return key


def alert_service(event) -> str:
    """The service an event of Alert is about, '' for any other event. Alert names it only inside the details."""
    d = event.get("details") if isinstance(event, dict) else None
    d = d if isinstance(d, dict) and d.get("type") == "service" else {}
    return str(d.get("service_id") or d.get("service_name") or "")


def key_plugin(key) -> str:
    """The check a finding key belongs to (an agent key may carry a part after it)."""
    parts = str(key or "").split("|")
    return parts[2] if parts[0] == "AGENT" and len(parts) > 2 else parts[-1]


def first_names(names, limit: int = 10, lang: str = "cs") -> str:
    """'web-1, web-2 and 3 more': a message names what it is about, a number alone says nothing."""
    names = list(names)
    more = len(names) - limit
    out = ", ".join(names[:limit])
    if more > 0:
        out += f" and {more} more" if lang == "en" else f" a {'další' if more < 5 else 'dalších'} {more}"
    return out


def csv_row(row):
    """Cells for a CSV export: text that a spreadsheet would run as a formula gets a leading quote. A NUL would make
    the csv module refuse the whole export."""
    row = [c.replace('\x00', '') if isinstance(c, str) else c for c in row]
    return ["'" + c if isinstance(c, str) and c[:1] in ('=', '+', '-', '@', '\t', '\r')
            and not c[1:].replace('.', '', 1).isdigit() else c for c in row]
