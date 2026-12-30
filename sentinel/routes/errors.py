"""One answer for a request that failed unexpectedly: a sentence for the person, the detail only in the log."""
import logging
import secrets

from flask import jsonify, request

from ..ai_runtime import request_lang

logger = logging.getLogger(__name__)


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
