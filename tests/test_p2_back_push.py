"""Browser notifications by new findings (S-019, S-020)."""
import base64
import os
import pathlib
import shutil
import subprocess

import pytest

from sentinel import state
from tests.test_routes import _create_test_app


@pytest.mark.skipif(not shutil.which("node"), reason="no node")
def test_page():
    subprocess.run(["node", str(pathlib.Path(__file__).with_name("push_newest.js"))], check=True, timeout=60)


def test_status_names_the_newest_findings():
    original = state.DB_FILE
    app, tmp = _create_test_app()
    try:
        state.save_problem("T|a", {"status": "active", "channel_type": "infra", "host": "srv-01", "plugin_name": "t", "last_line": "x"})
        headers = {"X-API-Key": state.create_api_key("push-test", "admin", None, "tester")}
        newest = app.test_client().get("/api/status_check", headers=headers).get_json()["newest"]
        assert [base64.urlsafe_b64decode(n["k"]).decode() for n in newest] == ["T|a"] and newest[0]["t"]
    finally:
        state.DB_FILE = original
        os.unlink(tmp)
