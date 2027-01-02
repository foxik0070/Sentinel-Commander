"""One answer for a request that failed unexpectedly: a sentence for the person, the detail only in the log."""
import logging
import secrets

from flask import abort, jsonify, make_response, request

from ..ai_runtime import request_lang
from ..auth import request_is_https

logger = logging.getLogger(__name__)


def body_int(data, name, default):
    """A whole number from the request body; ends the request with 400 when it is something else."""
    try:
        value = int(data.get(name, default))
        if abs(value) > 10 ** 7:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        abort(make_response(jsonify({"status": "error", "message": f"{name} must be a number",
                                     "error": f"{name} must be a number"}), 400))
    return value


def retry_after(resp):
    """Every 429 says when to try again; a handler that knows better has set it already."""
    if resp.status_code == 429 and "Retry-After" not in resp.headers:
        resp.headers["Retry-After"] = "60"
    return resp


def isolation_headers(resp):
    """Other sites can neither embed what this server sends nor keep a handle on its window, and the data of the API
    stays in no cache of a browser or a proxy."""
    resp.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    if request_is_https():                       # over plain HTTP a browser ignores it and complains
        resp.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    if request.path.startswith('/api/') or request.path == '/metrics':
        resp.headers.setdefault('Cache-Control', 'no-store')
    return resp


def unhandled(exc):
    """A failure nothing caught: the API answers in JSON like the others, pages as before."""
    if not request.path.startswith("/api/"):
        return exc
    return api_failure(getattr(exc, "original_exception", None) or exc, status="error")


def api_failure(exc, key="error", **body):
    """The 500 answer of a catch-all handler. `key` is the field the callers of the route read the text from."""
    code = "E-" + secrets.token_hex(3)
    logger.error("%s: %s %s failed", code, request.method, request.path, exc_info=exc)
    if request_lang("cs") == "en":
        body[key] = f"The request could not be processed (error {code}). Details are in the server log."
    else:
        body[key] = f"Požadavek se nepodařilo zpracovat (chyba {code}). Podrobnosti jsou v logu serveru."
    body["code"] = code
    return jsonify(body), 500
