import datetime
import logging
import threading
import os
import time
import json
import requests
import re
import unicodedata
from urllib.parse import quote
import secrets
from functools import wraps
from flask import request, jsonify, g, redirect, url_for, session, Response, has_request_context
from . import state, config, utils


# --- STRUCTURED LOGGING SETUP ---
class JsonFormatter(logging.Formatter):
    def format(self, record):
        log_entry = {
            "timestamp": __import__('datetime').datetime.fromtimestamp(record.created).isoformat(),
            "level": record.levelname,
            "module": record.module,
            "message": record.getMessage(),
        }
        if hasattr(record, 'event_type'):
            log_entry['event_type'] = record.event_type
        if hasattr(record, 'duration_ms'):
            log_entry['duration_ms'] = record.duration_ms
        if hasattr(record, 'user'):
            log_entry['user'] = record.user

        return json.dumps(log_entry)

logger = logging.getLogger("sentinel.chat")
handler = logging.StreamHandler()
handler.setFormatter(JsonFormatter())
logger.handlers = [handler]
logger.setLevel(logging.INFO)


# --- AUTH HELPER ---
def ldap_name(username) -> str:
    """An LDAP name without the spaces and compatibility characters a directory ignores (RFC 4518). Its case is
    ignored wherever it is looked up."""
    return ' '.join(unicodedata.normalize('NFKC', str(username or '')).split())


def _directory_agrees(typed: str, values) -> bool:
    """The directory found the person under the name that was typed, not under a spelling only it takes for the same:
    roles, the second factor and the machine scope are stored under the name. Without the attribute nothing is known."""
    names = [ldap_name(v.decode('utf-8', 'replace') if isinstance(v, bytes) else v) for v in values or []]
    return not names or any(typed == n or (typed.isascii() and typed.lower() == n.lower()) for n in names)


def _role_for_user(username: str, any_case: bool = False) -> str | None:
    """Check DB role overrides first, then return None to fall through to defaults."""
    try:
        from . import state as _state
        db_roles = {r['username']: r['role'] for r in _state.get_all_user_roles()}
        if any_case and username not in db_roles:
            return next((r for u, r in db_roles.items() if u.casefold() == str(username).casefold()), None)
        return db_roles.get(username)
    except Exception:
        return None

def _ldap_role(username: str, default: bool = True) -> str | None:
    """Role of an LDAP account from the lists in config.yaml; None when it is in none and no default is set."""
    for role, names in (('superadmin', config.LDAP_SUPERADMINS), ('admin', config.LDAP_ADMINS),
                        ('operator', getattr(config, 'LDAP_OPERATORS', [])), ('viewer', config.LDAP_VIEWERS)):
        if ldap_name(username).casefold() in {ldap_name(n).casefold() for n in (names or [])}:
            return role
    return (getattr(config, 'LDAP_DEFAULT_ROLE', '') or None) if default else None


def shadows_config_account(username: str, source: str | None) -> bool:
    """An LDAP account named like an account of config.yaml or a local account (a disabled one too): a different
    person, so it takes no stored role and may not touch what is stored under that name (second factor, API keys)."""
    if source != 'ldap':
        return False
    names = {str(n).lower() for n in (config.WEB_USER, getattr(config, 'WEB_VIEWER_USER', '')) if n}
    if str(username).lower() in names:
        return True
    try:
        from . import local_users as _lu
        return _lu.name_taken(str(username))
    except Exception as e:
        logger.error(f"local_users: {e}")
        return True


def account_role(username: str, source: str | None = None, default: bool = True) -> str | None:
    """The role this account has now, without a password; None when it may not sign in.

    source is how the person signed in ('config', 'local', 'ldap'): an LDAP identity never takes the role of a config
    or local account just because the names match. Without it (the creator of a key) the order is that of check_auth.
    default=False ignores ldap.default_role, which says nothing about whether such an account exists."""
    if not username:
        return None
    if source in (None, 'config'):
        if username == config.WEB_USER:
            return _role_for_user(username) or 'superadmin'
        if username == config.WEB_VIEWER_USER:
            return _role_for_user(username) or 'viewer'
        if source == 'config':
            return None
    if source == 'ldap':
        if not config.LDAP_ENABLED:
            return None
        # a role stored under the name of a config.yaml or local account is that account's, not of an LDAP namesake
        stored = None if shadows_config_account(username, source) else _role_for_user(username, any_case=True)
        return stored or _ldap_role(username, default)
    try:
        from . import local_users as _lu
        enabled = _lu.is_enabled(username)
    except Exception as e:
        logger.error(f"local_users: {e}")
        return None
    if enabled is not None:
        return (_role_for_user(username) or 'viewer') if enabled else None
    if source == 'local':
        return None
    return _role_for_user(username, any_case=config.LDAP_ENABLED) or (
        _ldap_role(username, default) if config.LDAP_ENABLED else None)


def needs_second_factor(username: str, role: str, source: str | None) -> bool:
    """An administrator who signs in with a password only and can change that. They are reminded, nothing is refused.
    (An LDAP server that asks for a second factor itself cannot be told from one that does not: such an account counts.)"""
    if role not in ('admin', 'superadmin') or shadows_config_account(username, source):
        return False
    record = state.totp_get(username)
    return not (record and record.get('enabled'))


def second_factor_deadline():
    """`security.require_admin_2fa_after: YYYY-MM-DD`, the first day an administrator needs a second factor. None = not
    required (a value that is no date too: the self-check says so)."""
    value = str(config.SECURITY.get('require_admin_2fa_after') or '').strip()
    if not value:
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


def second_factor_due(username: str, role: str, source: str | None) -> bool:
    """This person may now only set the second factor up."""
    day = second_factor_deadline()
    if day is None or datetime.date.today() < day:
        return False
    try:
        return needs_second_factor(username, role, source)
    except Exception as e:                  # not known whether there is a second factor: refused
        logger.error(f"second factor check: {e}")
        return role in ('admin', 'superadmin')


# what stays open to an administrator who has to set the second factor up first
_2FA_SETUP_ROUTES = ('/', '/logout', '/api/user/theme')


def _2fa_setup_route(rule: str) -> bool:
    # not `disable`: there is nothing of one's own to switch off, and a superadmin could take somebody else's away with it
    return rule in _2FA_SETUP_ROUTES or (rule.startswith('/api/2fa/') and rule != '/api/2fa/disable')


def admins_without_totp() -> list:
    """Accounts with the role admin or superadmin that can sign in and have no second factor."""
    from . import local_users as _lu
    accounts = {config.WEB_USER: 'config'} if config.WEB_USER and config.WEB_PASS else {}
    accounts.update((u['username'], 'local') for u in _lu.list_users() if u['enabled'])
    if config.LDAP_ENABLED:
        taken = {n.lower() for n in accounts} | {u['username'].lower() for u in _lu.list_users()}
        for name in [r['username'] for r in state.get_all_user_roles()] + list(config.LDAP_ADMINS or []) + list(config.LDAP_SUPERADMINS or []):
            if ldap_name(name).lower() not in taken:
                taken.add(ldap_name(name).lower())
                accounts[ldap_name(name)] = 'ldap'
    return sorted(n for n, source in accounts.items() if needs_second_factor(n, account_role(n, source, default=False), source))


_ROLE_RANK = {'viewer': 0, 'operator': 1, 'admin': 2, 'superadmin': 3}
CLIENT_OWNER = '@client-key'            # a key created with the instance's client key: no person behind it
KEY_PREFIX = 'apikey:'                  # the identity of a key, never a user name
_REFUSED_KEYS: set = set()              # logged once each


def key_principal(rec) -> dict | None:
    """What an API key may do now: never more than the person who created it. None when that person is gone."""
    from . import permissions
    owner = rec.get('created_by') or ''
    owner_access = permissions.FULL
    owner_role = 'superadmin'
    if owner not in ('', CLIENT_OWNER):
        owner_role = account_role(owner, default=False)
        if owner_role is None:
            if rec.get('id') not in _REFUSED_KEYS:
                _REFUSED_KEYS.add(rec.get('id'))
                utils.log_message(f"[api_key] '{rec.get('name')}' refused: its creator '{owner}' has no account")
            return None
        owner_access = permissions.resolve(owner, owner_role)
    scope = rec.get('scope', 'read')
    role = min(_SCOPE_TO_ROLE.get(scope, 'viewer'), owner_role, key=lambda r: _ROLE_RANK.get(r, 0))
    perms = owner_access.perms
    if perms is not None and role not in ('admin', 'superadmin'):
        perms = perms - {'incidents.act'}          # keys below admin never acted on findings
    hosts = rec.get('hosts') if rec.get('hosts') and permissions.enabled() else None
    if hosts is None:
        access = permissions.Access(perms=perms, scope=owner_access.scope, role=role)
    else:
        access = permissions.Access(perms=perms, scope=hosts, role=role, also=owner_access.scope)
    root = scope == 'read:root' and _ROLE_RANK.get(owner_role, 0) >= 2 and owner_access.has('root')
    return {'name': KEY_PREFIX + str(rec.get('name') or rec.get('id')), 'role': role, 'root': root, 'access': access,
            'owner': '' if owner == CLIENT_OWNER else owner}


def actor() -> str:
    """Who did it, for records and display only: with a key of a person "jan (phone)", otherwise the identity itself.
    Rights and what is stored per user go by g.username, where a key is never its owner."""
    name = str(g.get('username') or '')
    owner = g.get('key_owner')
    return "%s (%s)" % (owner, name[len(KEY_PREFIX):]) if owner else name


KEY_MIGRATION_FLAG = 'api_key_owner_migrated'


def _was_a_person(name: str) -> bool:
    """Any trace that this name has been an account: its keys must not be adopted."""
    if name in (config.WEB_USER, getattr(config, 'WEB_VIEWER_USER', '')) or name.startswith(('deleted-', '@')):
        return True
    for lst in ('LDAP_SUPERADMINS', 'LDAP_ADMINS', 'LDAP_OPERATORS', 'LDAP_VIEWERS'):
        if name in (getattr(config, lst, None) or []):
            return True
    conn = state._get_conn()
    try:
        return any(conn.execute("SELECT 1 FROM %s WHERE username = ? COLLATE NOCASE" % t, (name,)).fetchone()
                   for t in ('local_users', 'user_roles', 'user_audit', 'user_totp', 'user_passkeys', 'user_perms', 'active_sessions'))
    finally:
        conn.close()


def migrate_key_owners():
    """Once, at the first start with key owners enforced: "creators" that never were a person get their real owner.
    Only two cases are certain enough: the default name of the client key ('admin'), and a key made by another key
    (it follows that key's creator). Every key that stays without an account is named in the log, at every start."""
    keys = state.list_api_keys()
    if not state.get_setting(KEY_MIGRATION_FLAG):
        changed = True
        while changed:                                   # a key made by a key made by a key
            changed = False
            for key in keys:
                owner = key.get('created_by') or ''
                if owner in ('', CLIENT_OWNER) or account_role(owner, default=False) or _was_a_person(owner):
                    continue
                parents = {p.get('created_by') or '' for p in keys if p['name'] == owner and p['id'] != key['id']}
                if parents:
                    new = parents.pop() if len(parents) == 1 else None
                    if new == '':
                        new = CLIENT_OWNER
                    if new is None or (new != CLIENT_OWNER and not account_role(new, default=False)):
                        continue
                elif owner == 'admin':
                    new = CLIENT_OWNER
                else:
                    continue
                state.set_api_key_owner(key['id'], new)
                key['created_by'], changed = new, True
                utils.log_message(f"[api_key] '{key['name']}': creator '{owner}' is not an account, now '{new}'")
        state.set_setting(KEY_MIGRATION_FLAG, '1')
    for key in keys:
        owner = key.get('created_by') or ''
        if owner not in ('', CLIENT_OWNER) and not account_role(owner, default=False):
            utils.log_message(f"[api_key] WARNING: key '{key['name']}' does not work, its creator '{owner}' has no "
                              "account - create a new key")


def _check_password(plain: str, stored: str) -> bool:
    """347: Verifies the password — supports a bcrypt hash ($2b$) and plaintext (fallback).

    Production: web.password_hash in config.yaml ($2b$... generated bcrypt).
    Development/migration: web.password in config.yaml (plaintext).
    """
    if not plain or not stored:
        return False
    if stored.startswith('$2b$') or stored.startswith('$2a$') or stored.startswith('$2y$'):
        try:
            import bcrypt as _bcrypt
            return _bcrypt.checkpw(plain.encode(), stored.encode())
        except Exception:
            return False
    # Plaintext fallback — keeps backward compatibility (constant-time comparison)
    import hmac as _hmac
    return bool(stored) and _hmac.compare_digest(str(plain).encode(), str(stored).encode())


NO_ROLE = 'no-role'        # a correct LDAP password, but nobody gave the account a role: it sees one page only


def role_request_link(contact: str, username: str) -> str:
    """The link on that page: mailto: for an address, the URL itself for http(s), nothing for anything else."""
    contact = (contact or '').strip()
    if re.fullmatch(r'[^@\s:/?#<>"\']+@[^@\s:/?#<>"\']+', contact):
        return f"mailto:{contact}?subject={quote('Sentinel: role for ' + username)}"
    if re.match(r'https?://[^\s<>"\']+$', contact):
        return contact
    return ''


def check_auth(username: str, password: str, allow_no_role: bool = False) -> str | None:
    return check_credentials(username, password, allow_no_role)[0]


def check_credentials(username: str, password: str, allow_no_role: bool = False) -> tuple:
    """-> (role, source) of a correct name and password, (None, None) otherwise."""
    # 347: bcrypt hash or plaintext fallback
    if username == config.WEB_USER and _check_password(password, config.WEB_PASS):
        # The account from config.yaml is the instance owner: whoever has the config has
        # full access anyway. It used to get only 'admin', so on an instance with LDAP
        # and unfilled groups NOBODY was superadmin — and roles are set only by a
        # superadmin. So the first administrator could not be created at all, not even for oneself.
        return _role_for_user(username) or 'superadmin', 'config'
    if username == config.WEB_VIEWER_USER and config.WEB_VIEWER_USER and config.WEB_VIEWER_PASS \
            and _check_password(password, config.WEB_VIEWER_PASS):
        return _role_for_user(username) or 'viewer', 'config'
    # Local accounts from the UI (local_users). Before LDAP: a local account is the
    # administrator's intent, not an accident; names from config.yaml cannot be created.
    try:
        from . import local_users as _lu
        if _lu.verify(username, password):
            return _role_for_user(username) or 'viewer', 'local'
    except Exception as e:
        logger.error(f"local_users: {e}")

    if config.LDAP_ENABLED:
        username = ldap_name(username)
        logger.info(f"LDAP CHECK: verifying user '{username}'...")
        is_success = False

        try:
            import ldap3
            from . import ldap_tls
            _host = config.ldap_server_host(config.LDAP_HOST, config.LDAP_USE_SSL)
            _server = ldap_tls.server(_host, config.LDAP_PORT, config.LDAP_USE_SSL, config.LDAP_VERIFY_TLS,
                                      config.LDAP_CA_CERT, connect_timeout=5)
            # First look up the user's DN via the bind account
            _svc = ldap3.Connection(_server,
                                    user=getattr(config, 'LDAP_BIND_DN', None),
                                    password=getattr(config, 'LDAP_BIND_PASSWORD', None),
                                    auto_bind=True)
            _attr = config.LDAP_USER_LOGIN_ATTR
            _base = f"{config.LDAP_SEARCH_USER_DN},{config.LDAP_BASE_DN}".strip(',')
            _svc.search(_base, config.ldap_user_filter(_attr, username),
                        attributes=[_attr])
            if _svc.entries and password:
                _user_dn = _svc.entries[0].entry_dn
                _user_conn = ldap3.Connection(_server, user=_user_dn,
                                              password=password, auto_bind=True)
                is_success = _user_conn.bound
                _user_conn.unbind()
                _found = _svc.entries[0].entry_attributes_as_dict
                _names = next((v for k, v in _found.items() if k.lower() == str(_attr).lower()), []) \
                    if isinstance(_found, dict) else []
                if is_success and not _directory_agrees(username, _names):
                    logger.warning(f"LDAP: '{username}' refused, the directory knows this person under another name")
                    is_success = False
            _svc.unbind()
            if is_success:
                logger.info(f"LDAP: login SUCCESSFUL for {username}")
            else:
                logger.warning(f"LDAP FAIL: user '{username}' not found or wrong password{_from_address()}")
        except ldap3.core.exceptions.LDAPBindError:
            logger.warning(f"LDAP FAIL: wrong password for '{username}'{_from_address()}")
        except Exception as e:
            hint = ""
            if 'certificate' in str(e).lower():
                hint = " - the LDAP server certificate is not trusted: set ldap.ca_cert (or verify_tls: false)"
            logger.error(f"LDAP Auth Error: {e}{hint}")

        if is_success:
            role = account_role(username, 'ldap')
            if not role:
                logger.warning(f"LDAP: '{username}' is in no user list of config.yaml and has no role - no access "
                               "(a superadmin adds it in Role management)")
                return (NO_ROLE, 'ldap') if allow_no_role else (None, None)     # only those who handle it ask
            return role, 'ldap'

    return None, None

def start_no_role_session(username: str):
    """Not a sign-in: no 'user' in the session, so every check for a signed-in person refuses it."""
    session.clear()
    session['no_role_user'], session['no_role_since'] = username, time.time()


def authenticate():
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({"error": "Unauthorized"}), 401
    return redirect(url_for('main.login'))

global_active_clients = {}
global_active_clients_lock = threading.Lock()

class _Revoked(set):
    """Every place that revokes a session adds it here; its Socket.IO connections are closed with it."""

    def add(self, session_id):
        super().add(session_id)
        from . import socket_scope
        socket_scope.disconnect_session(session_id)


_REVOKED_SESSIONS: set = _Revoked()   # UUIDs of revoked sessions (in-memory blacklist)
_SESSION_TOUCH_TS: dict = {}     # suuid → timestamp of the last touch (throttle)

def int_param(value, default: int = 0, min_val: int = 0, max_val: int = 9999) -> int:
    """242: Safe conversion of a query/body parameter to int with a range."""
    try:
        v = int(value)
        return max(min_val, min(max_val, v))
    except (TypeError, ValueError):
        return default

def enforce_key_limit(key_rec):
    """429 response when this API key is over its limit for its scope, else None. Counts a request once even
    though the key is recognised in more than one place."""
    if getattr(g, '_key_counted', False):
        return None
    g._key_counted = True
    ok, limit = utils.security.check_key_rate_limit(key_rec.get('id'), key_rec.get('scope', 'read'))
    if ok:
        return None
    resp = jsonify({"error": "Rate limit exceeded for this API key", "limit_per_minute": limit})
    resp.status_code = 429
    resp.headers['Retry-After'] = '30'
    utils.log_message(f"[api_key] '{key_rec.get('name')}' ({key_rec.get('scope')}) over its limit of {limit}/min")
    return resp


def _from_address() -> str:
    return f" from {get_real_ip()}" if has_request_context() else ""


def machine_ip() -> str:
    """The address to remember for a machine that reports: as get_real_ip, but only when it is the one the last proxy saw.
    Otherwise a machine whose own address is trusted could name any address."""
    real, last = get_real_ip(), request.headers.get('X-Forwarded-For', '').split(',')[-1].strip()
    return real if last in ('', real) else request.remote_addr or ''


def get_real_ip() -> str:
    """232: Returns the real client IP — reads X-Forwarded-For only from trusted proxies."""
    import ipaddress as _ipa
    remote = request.remote_addr or '127.0.0.1'
    try:                                    # listening on "::" shows IPv4 clients (a local proxy too) as ::ffff:a.b.c.d
        remote = str(getattr(_ipa.ip_address(remote), 'ipv4_mapped', None) or remote)
    except ValueError:
        pass
    trusted = getattr(config, 'TRUSTED_PROXIES', ['127.0.0.1', '::1'])
    # Normalize trusted list (strip prefixes)
    trusted_set = set()
    for t in trusted:
        try:
            net = _ipa.ip_network(t, strict=False)
            trusted_set.add(net)
        except ValueError:
            pass
    def _is_trusted(ip: str) -> bool:
        try:
            addr = _ipa.ip_address(ip)
            return any(addr in net for net in trusted_set)
        except ValueError:
            return False
    xff = request.headers.get('X-Forwarded-For', '').strip()
    real_ip = request.headers.get('X-Real-IP', '').strip()

    def _outside(value: str):
        """The value, when it is an address of somebody else than a proxy or this machine."""
        try:
            addr = _ipa.ip_address(value)
        except ValueError:
            return None
        return None if addr.is_loopback or _is_trusted(value) else value

    # "Nobody knows": never exempt from a ban and never an address a client could name.
    unknown = '0.0.0.0'
    forwarded = bool(xff or real_ip)
    try:
        local = _ipa.ip_address(remote).is_loopback
    except ValueError:
        local = False
    if not _is_trusted(remote):
        return unknown if forwarded and local else remote
    if not forwarded:
        return remote
    # A proxy APPENDS to X-Forwarded-For the address it saw, so only the right-most outside entry counts. A proxy that
    # sets only X-Real-IP passes the client's own X-Forwarded-For through: when the two disagree, neither is believed.
    appended = None
    for candidate in reversed([p.strip() for p in xff.split(',')]):
        try:
            _ipa.ip_address(candidate)
        except ValueError:
            break
        if _outside(candidate):
            appended = candidate
            break
    single = _outside(real_ip)
    if appended and single and appended != single:
        return unknown
    return appended or single or unknown


def _loopback_peer_uid(addr: str, port: int):
    """User ID owning the client end of a connection to our web port from this machine. -1 when the connection is
    no longer there to be asked about, None when this system gives no way to tell."""
    import ipaddress as _ipa
    import sys

    def _end(text):
        raw, _, hexport = text.partition(':')
        data = bytes.fromhex(raw)
        if sys.byteorder == 'little':           # the kernel prints each 32-bit word in host order
            data = b''.join(data[i:i + 4][::-1] for i in range(0, len(data), 4))
        ip = _ipa.ip_address(data)
        return getattr(ip, 'ipv4_mapped', None) or ip, int(hexport, 16)

    try:
        peer = _ipa.ip_address(addr)
        peer = (getattr(peer, 'ipv4_mapped', None) or peer, int(port))
    except ValueError:
        return None
    if not peer[1]:
        return None
    suffix = ':%04X' % peer[1]
    readable = False
    for table in ('/proc/net/tcp', '/proc/net/tcp6') * 2:       # read twice: the list may change under the reader
        try:
            with open(table) as fh:
                next(fh)
                for line in fh:
                    f = line.split()
                    # inode 0: a closed socket, the kernel no longer knows its owner (shows 0 = root)
                    if f[1].endswith(suffix) and f[9] != '0' and _end(f[1]) == peer and _end(f[2])[1] == config.WEB_PORT:
                        return int(f[7])
            readable = True
        except (OSError, ValueError, IndexError, StopIteration):
            continue
    return -1 if readable else None


_PEER_UID = 'sentinel.peer_uid'         # WSGI environ key; request headers arrive as HTTP_*, so no client can set it
_peer_uid_warned = False


def _is_loopback(address) -> bool:
    import ipaddress as _ipa
    try:
        addr = _ipa.ip_address(address or '')
    except ValueError:
        return False
    return (getattr(addr, 'ipv4_mapped', None) or addr).is_loopback


def _peer_uid(environ):
    """The caller's user ID, looked up once per request and kept in its environ."""
    global _peer_uid_warned
    if _PEER_UID not in environ:
        environ[_PEER_UID] = _loopback_peer_uid(environ.get('REMOTE_ADDR'), environ.get('REMOTE_PORT') or 0)
        if environ[_PEER_UID] is None and environ.get('REMOTE_PORT') and not _peer_uid_warned:
            _peer_uid_warned = True
            logger.warning("Cannot tell which local account connects: password attempts from this machine are not limited")
    return environ[_PEER_UID]


def identify_local_callers(app):
    """Looks the caller of a password request up as it arrives. Socket.IO checks the password later, with the
    environ of the handshake, whose connection may be closed by then."""
    inner = app.wsgi_app

    def _wsgi(environ, start_response):
        environ.pop(_PEER_UID, None)
        if environ.get('HTTP_AUTHORIZATION', '')[:6].lower() == 'basic ' and _is_loopback(environ.get('REMOTE_ADDR')):
            _peer_uid(environ)
        return inner(environ, start_response)

    app.wsgi_app = _wsgi


def restrict_hosts(app):
    """`allowed_hosts`: a request that asks for another name is refused, Socket.IO included, so that a foreign page
    cannot reach the server through a name of its own (DNS rebinding)."""
    inner = app.wsgi_app

    def _wsgi(environ, start_response):
        allowed = config.ALLOWED_HOSTS
        if allowed:
            host = environ.get('HTTP_HOST', '').strip().lower()
            host = host[1:].split(']')[0] if host.startswith('[') else host.rsplit(':', 1)[0] if host.count(':') == 1 else host
            if host.rstrip('.') not in allowed and host not in ('localhost', '127.0.0.1', '::1'):
                start_response('421 Misdirected Request', [('Content-Type', 'text/plain; charset=utf-8')])
                return [b'This server is not known under this name (allowed_hosts).\n']
        return inner(environ, start_response)

    app.wsgi_app = _wsgi


def local_account_key():
    """'local-uid:N' when the request comes straight from a process of a login account (or nobody) on this
    machine. Such a caller is not the reverse proxy, whatever its forwarding headers say, so failed passwords
    are counted against the account. A caller that has already gone shares 'local-uid:unknown' (a proxy waits
    for its answer). None otherwise. A proxy running under a login account can be exempted by putting its key
    into security.whitelist."""
    if not _is_loopback(request.remote_addr):
        return None
    uid = _peer_uid(request.environ)
    # below 1000 and 61184-65519 (systemd DynamicUser) are services, the proxy among them
    if uid is None or 0 <= uid < 1000 or 61184 <= uid <= 65519:
        return None
    key = f"local-uid:{'unknown' if uid < 0 else uid}"
    return None if key in config.SECURITY.get('whitelist', []) else key


def local_account_blocked() -> bool:
    """True when the calling local account has used up its password attempts."""
    if not any(k.startswith('local-uid:') for k in list(utils.security.banned_ips)):
        return False                            # nobody is blocked: no need to look the caller up
    key = local_account_key()
    return bool(key) and utils.security.is_ip_banned(key)


def register_password_failure(client_ip: str):
    """Counts a failed password or code: against the local account when there is one (the address it claims
    could be anybody's), else against the client address."""
    utils.security.register_failed_login(local_account_key() or client_ip)


def request_is_https() -> bool:
    """True when the browser reached us over HTTPS: directly, or through a trusted proxy that says so.
    X-Forwarded-Proto is believed only from a trusted proxy, otherwise anyone could claim it."""
    if request.is_secure:
        return True
    if (request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower() != 'https'):
        return False
    return get_real_ip() != (request.remote_addr or '')


def apply_cookie_policy(app):
    """The session cookie is not sent with cross-site POSTs (second line of defence next
    to the CSRF token) and is not readable from JavaScript. Flask sets no SameSite
    attribute by default. It also carries the Secure flag whenever the request came over
    HTTPS (decided per request: the same build runs plain HTTP on a LAN and behind TLS)."""
    from flask.sessions import SecureCookieSessionInterface

    class _Iface(SecureCookieSessionInterface):
        def get_cookie_secure(self, app_):
            try:
                return request_is_https()
            except RuntimeError:        # outside a request
                return False

    app.session_interface = _Iface()
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['SESSION_COOKIE_HTTPONLY'] = True


def _ensure_csrf_token() -> str:
    """Returns the CSRF token for the current session, creating it if needed."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def validate_csrf() -> bool:
    """Validates the CSRF token for state-changing requests via session cookie."""
    if request.method not in ('POST', 'PUT', 'DELETE', 'PATCH'):
        return True
    # API key or Basic auth → CSRF not required (machine-to-machine)
    if request.headers.get('X-API-Key'):
        return True
    if request.authorization:
        return True
    # No path exceptions: devices (agent, alert, hw) send data to the ingest
    # endpoints with their own token, not with a session, so this check never
    # applies to them. The former prefixes '/api/sentinel-hw/' and
    # '/api/sentinel-alert' only switched CSRF off for the admin actions
    # under them (register, revoke-token, set-url, delete).
    token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token') or ''
    expected = session.get('csrf_token', '')
    return bool(expected and secrets.compare_digest(token.encode(), expected.encode()))

# 287: fine-grained scopes — new granular scopes + backward compatibility
DISPLAY_SCOPE, DISPLAY_RULE = 'read:display', '/api/display'
_SCOPE_TO_ROLE = {
    'admin':         'superadmin',  # backward compatibility
    'write':         'admin',
    'read':          'viewer',
    'read:issues':   'viewer',
    # A read key that additionally sees the ROOT channel. The role stays
    # `viewer` — ROOT is handled via g.root_scope, so that seeing the overview
    # does not have to be paid for with write permission.
    'read:root':     'viewer',
    # A wall display: GET /api/display and nothing else (DISPLAY_SCOPE, enforced in requires_auth).
    'read:display':  'viewer',
    'write:actions': 'admin',
    'admin:users':   'superadmin',
}


_DEVICE_ID = re.compile(r'[\w.:-]{1,64}')


def client_name(shown) -> str:
    """The account behind the name shown in the list of clients ("name (Mobil)", "name (API Key [read])")."""
    return str(shown or '').split(' (')[0]


def client_device_id(value, fallback=None):
    """A device id chosen by the client, only when it is a plain token: it is shown to other users."""
    return value if isinstance(value, str) and _DEVICE_ID.fullmatch(value) else fallback


def _socket_key(auth_payload):
    return request.headers.get('X-API-Key') or (auth_payload.get('api_key') if isinstance(auth_payload, dict) else None)


def _is_client_key(api_key) -> bool:
    secure_token = getattr(config, 'CLIENT_API_KEY', '')
    return bool(api_key and secure_token and secrets.compare_digest(str(api_key).encode(), str(secure_token).encode()))


def socket_access(ident, auth_payload=None):
    """permissions.Access of a new Socket.IO connection: a person is resolved by name, a key sees what its scope allows."""
    from . import permissions
    _k = _socket_key(auth_payload)
    if _k:
        if _is_client_key(_k):
            return permissions.FULL
        rec = state.verify_api_key(_k)
        who = rec and key_principal(rec)
        return who['access'] if who else permissions.Access(perms=frozenset(), scope=[], role='viewer')
    return permissions.resolve(ident[0], ident[1])


def socket_key_tag(auth_payload=None):
    """Marks a connection made with a DB key, so that it can be closed when the key or its creator goes."""
    _k = _socket_key(auth_payload)
    if not _k or _is_client_key(_k):
        return None
    rec = state.verify_api_key(_k)
    return f"key:{rec['id']}|{rec.get('created_by') or ''}" if rec else None


def socket_identity(auth_payload=None):
    """(user, role) for a new Socket.IO connection, or None.

    The connection carries alert text and private messages, so the same applies as for
    REST: a valid web session, Basic (name and password), or an API key
    in the X-API-Key header (a client without headers may send it in the auth payload
    as {"api_key": ...}).
    """
    api_key = request.headers.get('X-API-Key')
    if not api_key and isinstance(auth_payload, dict):
        api_key = auth_payload.get('api_key')
    if api_key:
        if _is_client_key(api_key):
            return (request.headers.get('X-Client-User') or 'admin', 'superadmin')
        key_rec = state.verify_api_key(api_key)
        if key_rec and key_rec.get('scope') == DISPLAY_SCOPE:
            return None
        who = key_rec and key_principal(key_rec)
        return (who['name'], who['role']) if who and not address_refused(who['role'], get_real_ip()) else None
    if request.authorization and request.authorization.username:
        # The same rules as for REST in requires_auth: ban, counted failures, no way around the second factor.
        client_ip = get_real_ip()
        if client_ip not in ('127.0.0.1', '::1') and utils.security.is_ip_banned(client_ip):
            return None
        if local_account_blocked():
            return None
        name = request.authorization.username
        role, source = check_credentials(name, request.authorization.password or '', allow_no_role=True)
        if source == 'ldap':
            name = ldap_name(name)
        if not role:
            register_password_failure(client_ip)
            return None
        if role == NO_ROLE:                 # the password is right: refused, but not a failed attempt
            return None
        try:
            totp = state.totp_get(name)
            if totp and totp.get('enabled'):
                logger.warning(f"Basic auth rejected for '{name}' (Socket.IO): 2FA is enabled")
                return None
        except Exception as e:              # not known whether there is a second factor: refused
            logger.error(f"Basic auth TOTP check: {e}")
            return None
        if second_factor_due(name, role, source):
            return None
        return None if address_refused(role, client_ip) else (name, role)
    if 'user' in session:
        if not _session_registered(session.get('_suuid')):
            return None
        _max_hours = config.SECURITY.get('session_max_hours', 12)
        _born = session.get('_born')
        if _born and (time.time() - _born) > _max_hours * 3600:
            return None
        if config.LDAP_ENABLED and (not session.get('src') or account_role(session.get('user'), session['src']) is None):
            return None
        role = _SESSION_ROLE.get(session.get('_suuid')) or session.get('role', 'viewer')
        if second_factor_due(session.get('user'), role, session.get('src')):
            return None
        return None if address_refused(role, get_real_ip()) else (session.get('user', 'anonymous'), role)
    return None


def socket_person(ident, auth_payload=None):
    """(person, role) for live events about messages (people_messages), None when the connection is of no person."""
    from . import people_messages
    _k = _socket_key(auth_payload)
    if _k:
        rec = None if _is_client_key(_k) else state.verify_api_key(_k)
        who = rec and rec.get('messages') and key_principal(rec)
        role = who and who['owner'] and account_role(who['owner'], default=False)
        return (people_messages.canonical(who['owner']), role) if role else None
    name, role = ident
    if request.authorization and request.authorization.username:
        source = next((s for s in ('config', 'local', 'ldap') if account_role(name, s) == role), None)
    else:
        source = session.get('src')
    return None if shadows_config_account(name, source) else (people_messages.canonical(name), role)


REAUTH_SECONDS = 900          # how long a sign-in or a password entered again counts as fresh


def reauth_refusal():
    """For what cannot be taken back (configuration, restart, SSH key, deleting a backup): a session in a browser must be
    fresh, so that a stolen or forgotten one is not enough. Keys, Basic and signed phone actions bring their own proof
    with every request."""
    if 'user' not in session or request.headers.get('X-API-Key') or g.get('phone_signed'):
        return None
    if time.time() - max(session.get('_born') or 0, session.get('_reauth') or 0) < REAUTH_SECONDS:
        return None
    return jsonify({"error": "reauth_required", "message": "Confirm your password / Potvrďte heslo"}), 403


def socket_check(ident, auth_payload=None):
    """For a connection of a signed-in person: a function that says whether the connection may go on. The rights are
    checked when it opens; it can stay open for days, so socket_scope asks again."""
    _k = _socket_key(auth_payload)
    if _k:                                              # a deleted key closes it at once (socket_key_tag), an ended one here
        rec = None if _is_client_key(_k) else state.verify_api_key(_k)
        return (lambda: state.api_key_alive(rec['id'])) if rec else None
    name, role = ident
    if request.authorization and request.authorization.username:
        source = next((s for s in ('config', 'local', 'ldap') if account_role(name, s) == role), None)
        return (lambda: account_role(name, source) == role) if source else None
    suuid, born = session.get('_suuid'), session.get('_born')

    def _goes_on():
        if born and time.time() - born > config.SECURITY.get('session_max_hours', 12) * 3600:
            return False
        return _session_registered(suuid) and _SESSION_ROLE.get(suuid, role) == role
    return _goes_on


def stream_check():
    """For an answer that is sent for hours (a followed log): says whether the person who asked may still have it."""
    role, key = g.user_role, request.headers.get('X-API-Key')
    if key:
        return lambda: _is_client_key(key) or state.verify_api_key(key) is not None
    return socket_check((g.username, role)) or (lambda: True)


def address_refused(role, client_ip) -> bool:
    """102: ip_whitelist: a role (or '*') that may come only from the listed addresses."""
    rules = getattr(config, 'IP_WHITELIST', {})
    allowed = rules.get(role, rules.get('*', [])) if rules else []
    if not allowed:
        return False
    import ipaddress as _ip
    for cidr in allowed:
        try:
            if _ip.ip_address(client_ip) in _ip.ip_network(cidr, strict=False):
                return False
        except Exception:
            if cidr == client_ip:
                return False
    return True


# suuid -> role as last read from the account. The cookie carries a role too, but an old copy of it would bring back
# a role that has been taken away since.
_SESSION_ROLE: dict = {}
_SESSION_OK_TS: dict = {}     # suuid -> time of the last successful DB check
_SESSION_RECHECK_SEC = 30


def _session_registered(suuid) -> bool:
    """The session cookie is signed on the client; it is valid only while its login is
    in the DB (see state.session_exists). Checked at most every 30 s per session."""
    if not suuid or suuid in _REVOKED_SESSIONS:
        return False
    now = time.time()
    if now - _SESSION_OK_TS.get(suuid, 0) < _SESSION_RECHECK_SEC:
        return True
    if not state.session_exists(suuid):
        _SESSION_OK_TS.pop(suuid, None)
        return False
    _SESSION_OK_TS[suuid] = now
    return True


def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        client_ip = get_real_ip()
        tracked_user = "anonymous"
        is_mobile = False

        client_user_header = request.headers.get('X-Client-User')
        if client_user_header:
            is_mobile = True

        # Visibility of the ROOT channel is its own permission, not derived from the role:
        # `read:root` grants it to a read key without adding write permission.
        # The default False applies to all paths below that do not set it.
        g.root_scope = False
        from . import permissions as _perm
        g.access = _perm.FULL
        g.api_key_id = None                    # set for a DB key: such a request is not a person
        g.key_owner = ''                       # the person who made that key, '' when nobody did
        g.client_key = False
        g.key_messages = False                 # a key may read and write messages as its owner (people_messages.me)
        g.auth_source = None                   # 'config', 'local' or 'ldap' for a person
        _user_login = False

        # 1. CHECK FOR X-API-KEY (mobile app or REST API keys)
        api_key = request.headers.get('X-API-Key')
        if not api_key and request.path.startswith('/api/logs/tail'):
            api_key = request.args.get('api_key')
        # An action signed by a phone is judged by its signature alone (phone_keys.py)
        signed = request.headers.get('X-Phone-Signature') is not None
        if signed:
            api_key = None
            from . import audit, phone_keys
            try:
                record, role = phone_keys.verify(
                    request.headers, request.method, request.url_rule.rule if request.url_rule else '', request.path,
                    request.query_string, request.content_length, request.get_data, client_ip)
            except phone_keys.Refused as e:
                logger.warning(f"Signed request to {request.path} from {client_ip} refused: {e.code}")
                return Response(json.dumps({"error": e.code}), e.status, {'Content-Type': 'application/json'})
            g.user_role, g.username, g.auth_source = role, record['username'], record['source']
            g.phone_signed = True
            _user_login = True
            tracked_user = f"{g.username} (Mobil)"
            _body = request.get_json(silent=True)
            audit.record("user", "phone_key_use", request.path,
                         f"key '{record['name']}' {record['id']}"
                         + (f" host={_body.get('hostname')}" if isinstance(_body, dict) and _body.get('hostname') else ""),
                         actor=g.username, role=role, ip=client_ip)

        if signed:
            pass
        elif _is_client_key(api_key):
            g.user_role = 'superadmin'
            g.client_key = True
            g.username = client_user_header if client_user_header else 'admin'
            tracked_user = f"{g.username} (Mobil)"
        elif api_key:
            # A watched credential is recorded and NOT let through. Handled
            # before verification so that it does not even reach a database query.
            _watched = False
            try:
                from . import api_guard
                if api_guard.is_watched_credential(api_key):
                    api_guard.record_event(
                        'udaj', ip=client_ip,
                        user_agent=request.headers.get('User-Agent', ''))
                    _watched = True
            except Exception:
                pass
            if _watched:
                # The response is the same as for any other invalid credential.
                return authenticate()

            # A reference to the credential for the audit, so calls with the same key can be linked.
            # The REFERENCE is written, never the key itself.
            try:
                from . import state_audit
                g.api_key_ref = state_audit.key_reference(api_key)
            except Exception:
                pass

            # Verification via the DB api_keys table
            key_rec = state.verify_api_key(api_key)
            who = key_rec and key_principal(key_rec)
            if who:
                # the key of a display is refused everywhere but at its one address, whatever its creator may do
                if key_rec.get('scope') == DISPLAY_SCOPE and (request.url_rule is None or request.url_rule.rule != DISPLAY_RULE
                                                              or request.method not in ('GET', 'HEAD')):
                    return Response(json.dumps({"error": "This key is for a display only"}), 403, {'Content-Type': 'application/json'})
                _limited = enforce_key_limit(key_rec)
                if _limited is not None:
                    return _limited
                scope = key_rec.get('scope', 'read')
                g.api_key_id = key_rec.get('id')
                g.user_role = who['role']
                g.root_scope = who['root']
                g.username = who['name']
                g.key_owner = who['owner']
                g.key_messages = key_rec.get('messages', False)
                g.access = who['access']
                if not g.access.unrestricted:
                    # never more than its creator may see and do, plus its own machine scope
                    from . import scope_policy as _spk
                    _kd = _spk.guard(g.access, request.url_rule.rule if request.url_rule else '', request.method, request.view_args)
                    if _kd:
                        return Response(json.dumps({"error": _kd[1]}), _kd[0], {'Content-Type': 'application/json'})
                tracked_user = f"{g.username} (API Key [{scope}])"
                if scope != DISPLAY_SCOPE:
                    from . import clients
                    clients.note_agent(g.api_key_id, g.key_owner, request.headers.get('User-Agent', ''))
            else:
                # 103: rate-limit failed API key attempts
                if not utils.security.check_api_key_rate_limit(api_key[:8], client_ip):
                    return Response("Too Many Requests", 429)
                return authenticate()

        # 2. CHECK THE WEB SESSION (cookies for the Web UI)
        elif 'user' in session:
            # Check session revocation
            _suuid = session.get('_suuid')
            if not _session_registered(_suuid):
                session.clear()
                return authenticate()
            # 348: Absolute session timeout
            _max_hours = config.SECURITY.get('session_max_hours', 12)
            _session_born = session.get('_born')
            if _session_born and (time.time() - _session_born) > _max_hours * 3600:
                session.clear()
                return authenticate()
            g.username = session.get('user', 'anonymous')
            g.auth_source = session.get('src')
            tracked_user = g.username
            if config.LDAP_ENABLED and not g.auth_source:
                # signed in before the upgrade: whether this was LDAP or a config account is unknown
                state.session_remove(_suuid)
                _SESSION_OK_TS.pop(_suuid, None)
                session.clear()
                return authenticate()
            # 231: CSRF validation for session-based state-changing requests
            if not validate_csrf():
                return Response('CSRF token invalid or missing', 403,
                                {'Content-Type': 'application/json',
                                 'X-CSRF-Error': '1'})
            # Touch the session in the DB (throttled — not every request)
            if _suuid:
                import time as _t
                _now_t = _t.time()
                if _now_t - _SESSION_TOUCH_TS.get(_suuid, 0) > 60:
                    _SESSION_TOUCH_TS[_suuid] = _now_t
                    state.session_touch(_suuid)
            # 286: Role refresh from DB — picks up changes made by an admin at runtime
            # Throttled to once per 5 minutes per session to avoid a DB hit on every request
            _role_refresh_key = f"role_refresh_{_suuid or g.username}"
            _now_t2 = time.time()
            if _now_t2 - _SESSION_TOUCH_TS.get(_role_refresh_key, 0) > 300:
                _SESSION_TOUCH_TS[_role_refresh_key] = _now_t2
                if config.LDAP_ENABLED:
                    _db_role = account_role(g.username, g.auth_source)
                    if _db_role is None:            # not in any list any more (and no default role)
                        state.session_remove(_suuid)
                        _SESSION_OK_TS.pop(_suuid, None)
                        _SESSION_TOUCH_TS.pop(_role_refresh_key, None)
                        session.clear()
                        if g.auth_source == 'ldap':                     # tell it what to do
                            start_no_role_session(g.username)
                        return authenticate()
                else:
                    _db_role = _role_for_user(g.username)
                if _db_role and _db_role != session.get('role'):
                    session['role'] = _db_role
                _SESSION_ROLE[_suuid] = session.get('role', 'user')
            g.user_role = _SESSION_ROLE.get(_suuid) or session.get('role', 'user')
            _user_login = True

        # 3. HTTP BASIC AUTH (Fallback)
        else:
            # A ban is for guessing passwords: it does not reach those who are signed in or have a key (above).
            # Only this machine is exempt; other addresses that must never be banned belong to security.whitelist.
            if client_ip not in ('127.0.0.1', '::1') and utils.security.is_ip_banned(client_ip):
                return Response("Banned", 403)
            auth = request.authorization
            if auth and local_account_blocked():
                return Response("Banned", 403)
            role, source = check_credentials(auth.username, auth.password, allow_no_role=True) if auth else (None, None)
            if not role:
                if auth: register_password_failure(client_ip)
                return authenticate()
            if role == NO_ROLE:             # the password is right: refused, but not a failed attempt
                return Response(json.dumps({"error": "No role is assigned to this account, ask a superadmin"}), 403,
                                {'Content-Type': 'application/json'})

            name = ldap_name(auth.username) if source == 'ldap' else auth.username
            # 346: Basic auth cannot do an interactive second factor — if the user
            # has 2FA enabled, this path must not bypass it (otherwise it protects only /login).
            try:
                _totp = state.totp_get(name)
                if _totp and _totp.get('enabled'):
                    logger.warning(f"Basic auth rejected for '{name}': 2FA is enabled")
                    return Response(
                        "2FA is enabled — use the web login or an API key.",
                        401, {'WWW-Authenticate': 'Basic realm="Sentinel"'})
            except Exception as _e:         # not known whether there is a second factor: refused
                logger.error(f"Basic auth TOTP check: {_e}")
                return Response("The second factor cannot be checked now, try again later.", 401)

            g.user_role = role
            g.auth_source = source
            g.username = name
            _user_login = True
            tracked_user = f"{g.username} (Mobil)" if is_mobile else g.username

        # The required second factor: after the deadline an administrator without one can only set it up. Keys are not
        # people, an action signed by a phone has its own factor.
        if _user_login and not signed and second_factor_due(g.username, g.user_role, g.auth_source) \
                and not _2fa_setup_route(request.url_rule.rule if request.url_rule else ''):
            return Response(json.dumps({"error": "2fa_required"}), 403, {'Content-Type': 'application/json'})

        # Permissions and machine scope of a person (not of a key): resolved once, enforced here and where data are loaded
        if _user_login:
            from . import scope_policy as _sp
            g.access = _perm.resolve(g.username, g.user_role)
            if not g.access.unrestricted:
                _denied = _sp.guard(g.access, request.url_rule.rule if request.url_rule else '', request.method, request.view_args)
                if _denied:
                    return Response(json.dumps({"error": _denied[1]}), _denied[0], {'Content-Type': 'application/json'})

        # A finding of the ROOT channel named by its key is not readable without the right to that channel
        _kb = (request.view_args or {}).get('key_b64')
        if _kb is not None:
            from . import scope_policy as _spr
            try:
                _key = _spr.decode_key(_kb)         # the decoder the handlers use: both see the same key
            except ValueError:
                return Response(json.dumps({"error": "bad key"}), 400, {'Content-Type': 'application/json'})
            if _spr.root_hidden() and _spr.is_root({'key': _key}):
                return Response(json.dumps({"error": "Not found"}), 404, {'Content-Type': 'application/json'})

        # 102: IP whitelist per-role
        if address_refused(g.user_role, client_ip):
            return Response(f"Access denied for role {g.user_role} from {client_ip}", 403)

        # Connection Tracker update — only for human clients (not agents/devices)
        _agent_paths = ('/api/v1/', '/api/sentinel-hw/', '/api/sentinel-alert')
        _is_agent_request = any(request.path.startswith(p) for p in _agent_paths)
        _is_excluded_device = client_ip in getattr(config, 'EXCLUDED_CLIENT_IPS', [])
        # Sentinel's own self-check is not a client — otherwise it lists itself among
        # connected users as "admin @ SSH tunel".
        # only from this machine, as in the API audit: otherwise anybody signed in could hide with the header
        _is_self_check = client_ip in ('127.0.0.1', '::1') and bool(request.headers.get(
            getattr(config, 'SELF_CHECK_HEADER', 'X-Sentinel-Self-Check')))
        if not _is_agent_request and not _is_excluded_device and not _is_self_check:
            now = time.time()
            device_id = client_device_id(request.headers.get('X-Device-ID'), client_ip)
            with global_active_clients_lock:
                # the id is chosen by the client: one that somebody else is using now is not taken over
                _seen = global_active_clients.get(device_id)
                if _seen and now - _seen["last_seen"] < 120 and device_id != client_ip \
                        and client_name(_seen["user"]) != client_name(tracked_user):
                    device_id = client_ip
                global_active_clients[device_id] = {
                    "user": tracked_user,
                    "ip": client_ip,
                    "device_id": device_id,
                    "connected_since": global_active_clients.get(device_id, {}).get("connected_since", now),
                    "last_seen": now,
                    "is_mobile": is_mobile
                }

        return f(*args, **kwargs)
    return decorated

IGNORED_FILE = os.path.join(config.LOG_DIR, "ignored_issues.json")

# Session cache for sentinel-hw device proxying (avoids login on every request)
_hw_sessions: dict = {}
_hw_sessions_lock = threading.Lock()

def _hw_get_session(base_url: str, hostname: str) -> requests.Session:
    """Return an authenticated requests.Session for a sentinel-hw device, re-logging in if needed."""
    _session = requests.Session()
    # The device gets its own login (hw.web_user / hw.web_pass), never the Sentinel
    # superadmin account: that used to be sent to every device, over plain HTTP.
    # Without it the proxy does not log in and the device answers as for anyone else.
    user = str(getattr(config, 'HW_WEB_USER', '') or '')
    passwd = str(getattr(config, 'HW_WEB_PASS', '') or '')
    for user, passwd in ([(user, passwd)] if user and passwd else []):
        try:
            resp = _session.post(f"{base_url}/login",
                                data={'username': user, 'password': passwd},
                                allow_redirects=False, timeout=5)
            if resp.status_code == 302:
                return _session
        except Exception:
            pass
    return _session


def can_read_logs() -> bool:
    """Raw log files are for admins: they hold data a viewer does not see in the
    UI (ROOT findings, addresses, commands). Background tasks have no user."""
    from flask import has_request_context
    if not has_request_context():
        return True
    access = getattr(g, 'access', None)        # a log is about every machine
    return getattr(g, 'user_role', None) in ('admin', 'superadmin') and (access is None or (access.scope is None and access.has('admin')))
