"""Global search: resolved findings and comments, literal % and _, no diacritics (S-023, S-024)."""
import os

from sentinel import state
from tests.test_routes import _create_test_app


def test_search():
    original = state.DB_FILE
    app, tmp = _create_test_app()
    try:
        for key, line in (("T|a", "služba ssh_d selhala na 100%"), ("T|b", "sshXd běží 1000x"), ("T|c", "disk plný")):
            state.save_problem(key, {"status": "active", "channel_type": "infra", "host": "srv-01", "plugin_name": "t", "last_line": line})
        state.mark_resolved("T|c")
        with state.db_lock:
            conn = state._get_conn()
            conn.execute("INSERT INTO issue_comments (problem_key, author, text) VALUES ('T|c', 'tester', 'pomohlo smazat žurnál')")
            conn.close()
        client = app.test_client()
        headers = {"X-API-Key": state.create_api_key("search-test", "admin", None, "tester")}

        def find(q):
            return client.get("/api/search", query_string={"q": q}, headers=headers).get_json()["results"]
        assert [r["key"] for r in find("sluzba")] == ["T|a"]
        assert [r["key"] for r in find("h_d")] == ["T|a"] and [r["key"] for r in find("0%")] == ["T|a"]
        assert [(r["type"], r["key"]) for r in find("disk plny")] == [("history", "srv-01")]
        c = find("zurnal")
        assert [(r["type"], r["kb"]) for r in c] == [("comment", "")] and c[0]["title"].startswith("srv-01: ")
    finally:
        state.DB_FILE = original
        os.unlink(tmp)
