import os
import glob
import json
import hmac
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify
from .. import config, utils
from ..auth import get_real_ip

_BODY_BYTES = 4 << 20
_EVENT_CHARS = 64 << 10       # Windows itself ends at 32 K characters of a message
_FILE_BYTES = 50 << 20
_MAX_HOSTS = 500              # the sender chooses the name: made-up ones must not fill the disk

_LOG_DIR_CACHE = None

def _log_dir():
    global _LOG_DIR_CACHE
    if _LOG_DIR_CACHE is None:
        _LOG_DIR_CACHE = getattr(config, 'LOG_DIR', '/var/log/sentinel-commander/logs')
    return _LOG_DIR_CACHE

def _verify_key() -> bool:
    key = getattr(config, 'WINDOWS_INGEST_KEY', '')
    if not key:
        return False
    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return False
    token = auth[7:]
    return hmac.compare_digest(token.encode("utf-8", "replace"), str(key).encode())

def create_blueprint(_service):
    bp = Blueprint('windows_ingest', __name__)

    @bp.route('/api/ingest/windows', methods=['POST'])
    def ingest_windows():
        if not utils.security.check_rate_limit(get_real_ip(), 'ingest'):
            return jsonify({'error': 'Too many requests'}), 429
        if not _verify_key():
            return jsonify({'error': 'Unauthorized'}), 403
        if (request.content_length or 0) > _BODY_BYTES:
            return jsonify({'error': 'Body too large'}), 413

        try:
            body = utils.request_json(request, force=True)
        except Exception:
            body = None
        if not isinstance(body, dict) or 'host' not in body or 'events' not in body:
            return jsonify({'error': 'Invalid payload'}), 400

        host   = str(body['host']).lower().replace('/', '_').replace('..', '')[:64]
        events = body.get('events', [])
        if not isinstance(events, list):
            return jsonify({'error': 'events must be array'}), 400

        log_path = os.path.join(_log_dir(), f'windows-{host}.log')
        accepted = 0
        try:
            if not os.path.exists(log_path) and len(glob.glob(os.path.join(_log_dir(), 'windows-*.log'))) >= _MAX_HOSTS:
                utils.log_message(f'[windows_ingest] {_MAX_HOSTS} hosts already, events of a new one refused')
                return jsonify({'error': 'too many hosts'}), 403
            if os.path.exists(log_path) and os.path.getsize(log_path) > _FILE_BYTES:
                os.replace(log_path, log_path + '.1')       # one older file is kept
            with open(log_path, 'a', encoding='utf-8') as f:
                for ev in events[:500]:  # max 500 per request
                    if not isinstance(ev, dict):
                        continue
                    ev['_host'] = host
                    ev['_recv'] = datetime.now(timezone.utc).isoformat()
                    line = json.dumps(ev, ensure_ascii=False)
                    if len(line) > _EVENT_CHARS:
                        continue
                    f.write(line + '\n')
                    accepted += 1
        except Exception as e:
            utils.log_message(f'[windows_ingest] write error: {e}')
            return jsonify({'error': 'write failed'}), 500

        return jsonify({'accepted': accepted, 'dropped': len(events) - accepted}), 200

    return bp
