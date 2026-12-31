import os
import re

_ROOT = os.path.join(os.path.dirname(__file__), os.pardir, "sentinel")


def _read(*p):
    with open(os.path.join(_ROOT, *p), encoding="utf-8") as f:
        return f.read()


def test_every_login_error_has_an_english_text():
    page = _read("templates", "login.html")
    errors = set(re.findall(r'login\.html\'[^\n]*?error="([^"]+)"', _read("routes", "main.py")))
    assert errors
    for e in errors:
        assert f'"{e}": "' in page, e
