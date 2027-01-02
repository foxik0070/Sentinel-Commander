import logging
import threading
import os
import html  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
import collections
import subprocess  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
import requests  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
import json
import base64  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
import re  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
import time
import shutil  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
import uuid  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
import platform  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
from datetime import datetime, timezone, timedelta  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
from flask import Flask, request, g, abort
from .auth import can_read_logs as _auth_can_read_logs  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
from werkzeug.exceptions import HTTPException
from flask_socketio import SocketIO
from werkzeug.utils import secure_filename  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)

try:
    from flask_ldap3_login import LDAP3LoginManager
except ImportError:
    LDAP3LoginManager = None

from . import state  # noqa: F401  (patched and re-exported)
from . import utils
from . import config
from . import background
from . import actions  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
from . import ai_guard  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
from . import ai_runtime  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
from . import rag  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
from .chat_shared import AIResult, global_active_clients, global_active_clients_lock, IGNORED_FILE, _last_digest_date  # noqa: F401  (re-exported; used by the chat_*.py mixins and tests)
from .chat_loops import LoopsMixin
from .chat_reports import ReportsMixin
from .chat_digest import DigestMixin
from .chat_metrics import MetricsMixin
from .chat_context import ContextMixin
from .chat_render import RenderMixin

# --- STRUCTURED LOGGING SETUP ---
class JsonFormatter(logging.Formatter):
    def format(self, record):
        log_entry = {
            "timestamp": datetime.fromtimestamp(record.created).isoformat(),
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


class ChatService(LoopsMixin, ReportsMixin, DigestMixin, MetricsMixin, ContextMixin, RenderMixin, threading.Thread):
    def __init__(self):
        super().__init__()
        self.daemon = True
        self.name = "Sentinel-WebChat"
        self.llm_semaphore = threading.Semaphore(1)
        self.chat_queue_depth = 0
        # Registry of currently running AI requests. The modal used to show the counter
        # `chat_queue_depth` next to a list from the DB table `task_queue` — two
        # unrelated things, so it reported "AI queue: 1" above an empty
        # list. This is what that counter really counts.
        self.active_ai_requests = {}
        self._ai_req_lock = threading.Lock()
        self._ai_req_seq = 0
        self.last_cleanup_time = None
        
        template_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), 'templates'))
        self.app = Flask(__name__, template_folder=template_dir)
        # Same origin only (or explicitly allowed): the connection carries alerts and
        # can log in with a session cookie, so a foreign site must not open it on the user's behalf.
        self.socketio = SocketIO(self.app, cors_allowed_origins=(config.SOCKETIO_ALLOWED_ORIGINS or None),
                                 async_mode='threading')
        from .auth import identify_local_callers, restrict_hosts
        identify_local_callers(self.app)            # after SocketIO, so that its requests pass through too
        restrict_hosts(self.app)                    # the same: Socket.IO requests are checked too

        # Gzip compression of static files and API responses
        try:
            from flask_compress import Compress
            self.app.config['COMPRESS_MIMETYPES'] = [
                'text/html', 'text/css', 'text/javascript', 'application/javascript',
                'application/json', 'text/plain',
            ]
            self.app.config['COMPRESS_LEVEL'] = 6
            self.app.config['COMPRESS_MIN_SIZE'] = 2048
            Compress(self.app)
        except ImportError:
            pass

        # Global request size cap: 16 MiB. Werkzeug aborts with 413 before reading body.
        self.app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

        def _audit_ip():
            """Caller address. X-Forwarded-For is honoured only from a trusted proxy
            (get_real_ip); taken from anyone, a caller could write any address into
            the audit."""
            from .auth import get_real_ip
            return (get_real_ip() or '')[:64]

        self.app.secret_key = getattr(config, 'SECRET_KEY', 'fallback-key')
        from .auth import apply_cookie_policy
        apply_cookie_policy(self.app)

        @self.app.before_request
        def _api_audit_start():
            g._audit_t0 = time.time()
            # Evaluated BEFORE authentication so that access without login
            # is recorded too.
            try:
                from . import api_guard
                hit = api_guard.match_path(request.path)
                if hit:
                    api_guard.record_event(
                        hit[0], what=hit[1], ip=_audit_ip(),
                        username=getattr(g, 'username', '') or '',
                        user_agent=request.headers.get('User-Agent', ''),
                        service=self)
                    # The response is the same as for any other non-existent
                    # path — the caller cannot tell that something was recorded.
                    abort(404)
            except HTTPException:
                raise
            except Exception as e:
                try:
                    utils.log_message('[api_watch] evaluation failed: %s: %s'
                                      % (type(e).__name__, e))
                except Exception:
                    pass

        @self.app.after_request
        def _api_audit_end(resp):
            try:
                if not getattr(config, 'API_AUDIT_ENABLED', False):
                    return resp
                req_path = request.path or ''
                # The API and anything that ended with an error is logged. Static
                # files and successful page views would drown the audit.
                from . import state_audit
                from .auth import actor
                own_check = bool(request.headers.get(config.SELF_CHECK_HEADER)) and _audit_ip() in ('127.0.0.1', '::1')
                if not state_audit.worth_logging(req_path, resp.status_code, own_check):
                    return resp
                t0 = getattr(g, '_audit_t0', None)
                state_audit.log_api_call(
                    request.method, req_path, resp.status_code,
                    ip=_audit_ip(),
                    username=actor(),
                    key_ref=getattr(g, 'api_key_ref', '') or '',
                    user_agent=request.headers.get('User-Agent', ''),
                    ms=int((time.time() - t0) * 1000) if t0 else 0)
            except Exception as e:
                # An audit failure must not cause a response error, but it must not be
                # SILENT either: an audit that keeps quiet about its own failure is worse
                # than none — people rely on records that are not being created.
                try:
                    utils.log_message('[api_audit] hook failed: %s: %s'
                                      % (type(e).__name__, e))
                except Exception:
                    pass
            return resp

        from .routes.errors import isolation_headers, retry_after, unhandled
        self.app.after_request(retry_after)
        self.app.after_request(isolation_headers)
        self.app.register_error_handler(500, unhandled)

        @self.app.after_request
        def _add_security_headers(resp):
            # Security HTTP headers
            resp.headers['X-Frame-Options'] = 'DENY'
            resp.headers['X-Content-Type-Options'] = 'nosniff'
            resp.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
            resp.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
            # HSTS only when asked for (hsts_seconds) and only over HTTPS: it also forbids clicking
            # through a certificate warning, which would lock people out where the certificate is self-signed.
            _hsts = int(getattr(config, 'HSTS_SECONDS', 0) or 0)
            if _hsts > 0:
                try:
                    from .auth import request_is_https
                    if request_is_https():
                        resp.headers['Strict-Transport-Security'] = f'max-age={_hsts}'
                except Exception:
                    pass
            # CSP: allow CDN for Chart.js, FontAwesome, Swagger UI; inline scripts for Jinja2
            resp.headers['Content-Security-Policy'] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; "
                "font-src 'self'; "
                "img-src 'self' data: blob:; "
                "connect-src 'self'; "                  # covers ws/wss of the same host
                "object-src 'none'; base-uri 'self'; form-action 'self'; "
                "frame-ancestors 'none';"
            )
            # 369: Cache-Control + ETag for static files — versioning via ?v= ensures invalidation
            if request.path.startswith('/static/'):
                ext = request.path.rsplit('.', 1)[-1].lower()
                if ext in ('js', 'css', 'woff', 'woff2', 'ttf', 'svg', 'ico', 'png'):
                    resp.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
                    # ETag from content hash if not already set
                    if not resp.headers.get('ETag') and resp.data:
                        import hashlib as _hl
                        _etag = _hl.md5(resp.data).hexdigest()[:16]
                        resp.headers['ETag'] = f'"{_etag}"'
                        # Conditional GET support
                        if request.headers.get('If-None-Match') == f'"{_etag}"':
                            resp.status_code = 304
                            resp.data = b''
            elif request.path in ('/', '/index'):
                resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
            return resp
        

        self.start_time = datetime.now()
        # 430: per-user conversation memory — {username: [lines]}; the global
        # conversation_history is kept for AI events without a user
        self.conversation_history = []
        self.user_conversations: dict = {}
        # 425: Register issue lifecycle callbacks
        from .state_base import _issue_lifecycle_callbacks
        _service_ref = self
        def _lifecycle_cb(event, issue):
            try:
                if event == 'ISSUE_CREATED':
                    background.submit("sync", _service_ref._sync_gitea_issue, issue)
            except Exception:
                pass
        _issue_lifecycle_callbacks.clear()
        _issue_lifecycle_callbacks.append(_lifecycle_cb)
        self.user_sessions = {}
  
        self.metrics = {
            "ai_requests": 0,
            "ai_errors": 0,
            "ai_latency_history": collections.deque(maxlen=50),
            "cmd_executed": 0,
            "active_users": set(),
            "start_timestamp": time.time()
        }

        self.setup_routes()
        self.ignored_issues = self.load_ignored_issues()
        state.IGNORE_LIFTED.append(lambda key: self.ignored_issues.discard(key))
        self.active_file = None 
        
        log = logging.getLogger('werkzeug')
        log.setLevel(logging.ERROR)

        self.socketio.start_background_task(self.broadcast_alerts_loop)
        self.socketio.start_background_task(self.socket_sweep_loop)
        self.socketio.start_background_task(self.daily_cleanup_loop)
        self.socketio.start_background_task(self.action_cleanup_loop)
        self.socketio.start_background_task(self.mqtt_telemetry_loop)
        self.socketio.start_background_task(self.ssh_update_check_loop)

    def log_event(self, event_type, message, user=None, duration_ms=None, level=logging.INFO):
        extra = {'event_type': event_type}
        if user: extra['user'] = user
        if duration_ms is not None: extra['duration_ms'] = round(duration_ms, 2)
        logger.log(level, message, extra=extra)
        try:
            from . import audit
            audit.from_event(event_type, message, user)
        except Exception:
            pass

    def run(self):
        # 374: Startup time profiling
        _startup_t0 = time.time()
        self.log_event("startup", f"Starting ChatService at http://{config.WEB_HOST}:{config.WEB_PORT}")
        # Start memory watchdog (375)
        threading.Thread(target=self._memory_watchdog, daemon=True, name="MemWatchdog").start()
        from . import notifier
        notifier.start()
        utils.mqtt_manager.start()
        
        # --- SAFE FIX FOR PYTHON 3.13 & WERKZEUG 3.X WSGI COMPATIBILITY ---
        class WSGISocketIOFix:
            def __init__(self, wsgi_app):
                self.wsgi_app = wsgi_app
            def __call__(self, environ, start_response):
                status_called = []
                def custom_start_response(status, headers, exc_info=None):
                    status_called.append(status)
                    return start_response(status, headers, exc_info)
                
                ret = self.wsgi_app(environ, custom_start_response)
                if not status_called and '/socket.io/' in environ.get('PATH_INFO', ''):
                    try:
                        start_response('200 OK', [('Content-Type', 'text/plain'), ('Content-Length', '0')])
                    except:
                        pass
                return ret

        try:
            # Fix: the wrapper must be injected into the FLASK app, not into SocketIO
            self.app.wsgi_app = WSGISocketIOFix(self.app.wsgi_app)
            # 374: Log startup duration
            _startup_dur = round(time.time() - _startup_t0, 2)
            self.log_event("startup_ready", f"Init complete in {_startup_dur}s")

            # Listen address: an address or the name of a network interface (web.host); see netbind.py.
            from . import netbind
            web_host = netbind.listen_address(config.WEB_HOST, log=utils.log_message)
            config.persist_initial_password(log=utils.log_message)

            from . import tls_server
            tls_server.raise_file_limit()
            ssl_ctx, tls_options = None, {"request_handler": tls_server.HandshakeRequestHandler}
            if config.HTTPS_ENABLED and config.HTTPS_CERT_FILE and config.HTTPS_KEY_FILE:
                ssl_ctx = tls_server.server_context(config.HTTPS_CERT_FILE, config.HTTPS_KEY_FILE)
                utils.log_message(f"HTTPS enabled: cert={config.HTTPS_CERT_FILE}")

            if config.HTTPS_ENABLED and config.HTTPS_USE_HTTP2:
                # HTTP/2 via hypercorn (must be installed separately)
                try:
                    import hypercorn.asyncio          # noqa: F401 - missing = fall back to Werkzeug
                    import hypercorn.config as hc
                    hcfg = hc.Config()
                    hcfg.bind = [f"{web_host}:{config.WEB_PORT}"]
                    hcfg.include_server_header = False
                    if config.HTTPS_CERT_FILE:
                        hcfg.certfile = config.HTTPS_CERT_FILE
                        hcfg.keyfile = config.HTTPS_KEY_FILE
                    utils.log_message("HTTP/2 mode via hypercorn")
                    self._serve_http2(hcfg)
                    return
                except ImportError:
                    utils.log_message("hypercorn not installed — falling back to Werkzeug HTTPS")
                except Exception as e:
                    utils.log_message(f"[!] hypercorn failed ({type(e).__name__}: {e}) — falling back to Werkzeug HTTPS")

            self.socketio.run(self.app, host=web_host, port=config.WEB_PORT,
                              debug=False, use_reloader=False, allow_unsafe_werkzeug=True,
                              ssl_context=ssl_ctx, **tls_options)
        except Exception as e:
            self.log_event("startup_error", f"Web Server failed: {e}", level=logging.CRITICAL)

    def _serve_http2(self, hcfg):
        import asyncio
        import hypercorn.asyncio

        async def _serve():
            # without a trigger of our own hypercorn sets signal handlers, which only the main thread may
            await hypercorn.asyncio.serve(self.app, hcfg, shutdown_trigger=asyncio.Event().wait)

        asyncio.run(_serve())

    def _emit_frontend_item(self, item: dict):
        """A new finding only to logged-in connections (room auth), the ROOT channel only
        to the root room (admin, superadmin); other queue items as new_alert."""
        from . import socket_scope, scope_policy
        host = scope_policy.issue_host(item) if isinstance(item, dict) else None
        root = str(item.get('channel_type', '')).upper() == 'ROOT'
        event = 'new_issue' if item.get('type') == 'new_issue' else 'new_alert'
        socket_scope.emit(self.socketio, event, item, host=host, root=root)

    def socket_sweep_loop(self):
        from . import socket_scope
        while True:
            time.sleep(15)
            try:
                socket_scope.sweep(self.socketio)
            except Exception as e:
                logger.debug(f"socket sweep: {e}")

    def get_uptime(self): return str(datetime.now() - self.start_time).split('.')[0]

    def setup_routes(self):
        from .routes import main as main_routes
        from .routes import issues as issues_routes
        from .routes import agents as agents_routes
        from .routes import actions as actions_routes
        from .routes import system as system_routes
        from .routes import export as export_routes
        from .routes import forensics as forensics_routes
        from .routes import integrations as integrations_routes
        from .routes import chat as chat_routes
        from .routes import windows_ingest as windows_ingest_routes
        from .routes import rt as rt_routes
        from .routes import overwatch as overwatch_routes
        from .routes import aegis as aegis_routes
        from .routes import docs as docs_routes
        from .routes import sso as sso_routes
        from .routes import dashboard as dashboard_routes
        from .routes import alert_app as alert_app_routes
        from .routes import messages as messages_routes
        from .routes import phone_keys as phone_keys_routes
        from .routes import team as team_routes

        self.app.register_blueprint(main_routes.create_blueprint(self, self.socketio))
        self.app.register_blueprint(issues_routes.create_blueprint(self))
        self.app.register_blueprint(agents_routes.create_blueprint(self))
        self.app.register_blueprint(actions_routes.create_blueprint(self))
        self.app.register_blueprint(system_routes.create_blueprint(self))
        self.app.register_blueprint(export_routes.create_blueprint(self))
        self.app.register_blueprint(forensics_routes.create_blueprint(self))
        self.app.register_blueprint(integrations_routes.create_blueprint(self))
        self.app.register_blueprint(chat_routes.create_blueprint(self))
        self.app.register_blueprint(windows_ingest_routes.create_blueprint(self))
        self.app.register_blueprint(rt_routes.create_blueprint(self))
        self.app.register_blueprint(overwatch_routes.create_blueprint(self))
        self.app.register_blueprint(aegis_routes.create_blueprint(self))
        self.app.register_blueprint(docs_routes.create_blueprint(self))
        self.app.register_blueprint(sso_routes.create_blueprint(self))
        self.app.register_blueprint(dashboard_routes.create_blueprint(self))
        self.app.register_blueprint(alert_app_routes.create_blueprint(self))
        self.app.register_blueprint(messages_routes.create_blueprint(self))
        self.app.register_blueprint(phone_keys_routes.create_blueprint(self))
        self.app.register_blueprint(team_routes.create_blueprint(self))

def start_chat_service():
    srv = ChatService(); srv.start(); return srv

