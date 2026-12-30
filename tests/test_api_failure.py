import glob
import os
import re

from flask import Flask

from sentinel.routes.errors import api_failure

_ROUTES = os.path.join(os.path.dirname(__file__), os.pardir, "sentinel", "routes")


def test_the_person_gets_a_sentence_and_the_log_the_detail(caplog):
    app = Flask(__name__)
    for url, word in (("/x", "Požadavek"), ("/x?lang=en", "The request")):
        with app.test_request_context(url):
            resp, status = api_failure(RuntimeError("table secret_things is locked"), "message", status="error")
            data = resp.get_json()
        assert status == 500 and data["status"] == "error"
        assert data["message"].startswith(word) and data["code"] in data["message"]
        assert "secret_things" not in resp.get_data(as_text=True)
        assert data["code"] in caplog.text
    assert "secret_things" in caplog.text


def test_no_route_answers_500_with_the_exception_text():
    for path in glob.glob(os.path.join(_ROUTES, "*.py")):
        with open(path, encoding="utf-8") as f:
            assert not re.search(r"str\((e|exc|ex)\)[^\n]*\}\), 500", f.read()), path
