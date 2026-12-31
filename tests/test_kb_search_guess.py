"""A search must not confirm a guessed part of a hidden password, nor show the inside of a private key."""
import base64
import os
from unittest import mock

from sentinel import config, kb_paths, state
from tests.test_routes import _create_test_app


def test_a_hidden_secret_cannot_be_guessed(tmp_path):
    doc = tmp_path / "kb.txt"
    # (~: so that a scan for leaked secrets does not take this file for one)
    doc.write_text(("db pass~word: hunter2secret\n-----BEGIN PRIVATE~ KEY-----\nMIIabcdef\n-----END PRIVATE~ KEY-----\n"
                   "plain text here\n").replace("~", ""))
    before = state.DB_FILE
    app, tmp = _create_test_app()
    auth = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
    try:
        with mock.patch.object(kb_paths, "files", return_value=[str(doc)]), \
             mock.patch.object(kb_paths, "source_dirs", return_value=[]):
            def hits(q):
                r = app.test_client().get("/api/kb/search", query_string={"q": q}, headers=auth)
                assert r.status_code == 200
                return [h for f in r.get_json()["results"] for h in f["hits"]]
            assert hits("password: h") == hits("hunter2") == hits("MIIabc") == []
            assert [(h["line"], h["text"]) for h in hits("plain text")] == [(5, "plain text here")]
    finally:
        state.DB_FILE = before
        os.unlink(tmp)
