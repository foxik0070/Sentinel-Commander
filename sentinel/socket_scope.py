"""Live events (Socket.IO) honour the permissions and the machine scope of whoever is connected.

A connection that is not restricted joins the rooms `auth` (and `root` for administrators) as before: one emit reaches all of them.
A restricted connection (a machine scope, or fewer permissions) joins NO shared room. For each event the server looks at who is
connected and sends it, to that connection only, if the machine of the event is in their scope and the permission fits.
Events that belong to no machine (the API watch, general alerts) reach unrestricted connections only.
"""
import threading

_lock = threading.Lock()
_sockets = {}                        # sid -> permissions.Access of the connected person
_sessions = {}                       # sid -> web session of the connection (only those signed in through the web)
_server = None
RESERVED_ROOMS = ("auth", "root")    # nobody may join them by name (join_private)

# event -> permission a restricted connection needs to receive it
PERM_FOR = {"new_issue": "incidents.read", "new_alert": "incidents.read", "issue_resolved": "incidents.read", "ai_alert": "incidents.read"}


def remember(socketio, sid, session_id):
    global _server
    with _lock:
        _server = socketio.server
        _sessions[sid] = session_id


def disconnect_session(session_id):
    """A revoked session takes its live connections with it: they would keep receiving events otherwise."""
    with _lock:
        sids = [sid for sid, s in _sessions.items() if s == session_id]
        server = _server
    for sid in sids:
        try:
            server.disconnect(sid, namespace="/")
        except Exception:                                    # noqa: BLE001
            pass
        unregister(sid)


def disconnect_keys(owner=None, key_id=None):
    """Closes the live connections of a deleted key, or of every key of a person whose rights changed."""
    with _lock:
        tags = {s for s in _sessions.values() if str(s).startswith("key:")}
    for tag in tags:
        kid, _, who = tag[4:].partition("|")
        if (owner is not None and who == owner) or (key_id is not None and kid == str(key_id)):
            disconnect_session(tag)


def register(sid, access):
    with _lock:
        _sockets[sid] = access


def unregister(sid):
    with _lock:
        _sockets.pop(sid, None)
        _sessions.pop(sid, None)


def restricted_sockets():
    with _lock:
        return [(sid, a) for sid, a in _sockets.items() if not a.unrestricted]


def is_restricted(sid):
    with _lock:
        return sid in _sockets


def is_reserved(room):
    room = str(room or "")
    with _lock:
        return room in RESERVED_ROOMS or room in _sockets


def emit(socketio, event, payload, host=None, cluster=None, root=False):
    """Sends `event` to everybody who may see it. `host` is the machine of the event (None = no machine)."""
    socketio.emit(event, payload, to="root" if root else "auth")
    if not host:
        return
    need = PERM_FOR.get(event)
    for sid, a in restricted_sockets():
        if need and not a.has(need):
            continue
        if root and not (a.has("root") and a.role in ("admin", "superadmin")):
            continue
        if not a.allows_host(host, cluster):
            continue
        try:
            socketio.emit(event, payload, to=sid)
        except Exception:                                    # noqa: BLE001
            pass
