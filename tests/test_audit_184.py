"""Fixes from the audit of 26 December 2026: ROOT findings and sessions kept from viewers, restore keeping file
ownership, complete backups, ingest that reads nothing from strangers, cheaper background work."""
import base64
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import backup, chat_digest, config, rag, ssh_utils, state, state_aegis, state_audit  # noqa: E402
from tests.test_scope_policy import _full_app  # noqa: E402

PW = "a-real-viewer-password-1"


def _basic(user, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


class _App(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _full_app()
        state.DB_FILE = cls._tmp
        state.init_db()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def setUp(self):
        self.patches = [mock.patch.object(config, "WEB_VIEWER_USER", "viewer"),
                        mock.patch.object(config, "WEB_VIEWER_PASS", PW)]
        for p in self.patches:
            p.start()
        self._sql("DELETE FROM problems", "DELETE FROM issue_history", "DELETE FROM user_roles WHERE username='viewer'",
                  "DELETE FROM ai_sessions", "DELETE FROM kv_settings WHERE key='ai_daily_digest'")
        self.viewer = _basic("viewer", PW)
        self.admin = _basic(config.WEB_USER, config.WEB_PASS)

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def _sql(self, *statements):
        conn = state._get_conn()
        for s in statements:
            conn.execute(s)
        conn.commit()
        conn.close()

    def _root_and_infra(self):
        self._sql("INSERT INTO problems (key, channel_type, host, plugin_name, last_line, last_seen, status) VALUES "
                  "('AGENT|srv01|agent_security_root_monitor', 'ROOT', 'srv01', 'agent_security_root_monitor', "
                  "'root@pts/0 from 192.0.2.66', datetime('now'), 'active')",
                  "INSERT INTO problems (key, channel_type, host, plugin_name, last_line, last_seen, status) VALUES "
                  "('T|srv02|disk', 'INFRA', 'srv02', 'disk', 'disk full', datetime('now'), 'active')",
                  "INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, resolved_at) VALUES "
                  "('AGENT|srv03|agent_root_monitor', 'root', 'srv03', 'agent_root_monitor', 'root login', "
                  "datetime('now'))",
                  "INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, resolved_at) VALUES "
                  "('T|srv04|swap', 'infra', 'srv04', 'swap', 'swap', datetime('now'))")


class Digest(_App):
    def _generate(self):
        seen = {}

        class Chat(chat_digest.DigestMixin):
            def execute_ollama(self, prompt, **kw):
                seen["prompt"] = prompt
                return "All quiet."

            def _send_notification(self, *a, **kw):
                seen["sent"] = True
        Chat()._generate_ai_daily_digest()
        return seen["prompt"]

    def test_the_model_is_not_told_about_root_findings(self):
        self._root_and_infra()
        prompt = self._generate()
        self.assertIn("disk full", prompt)
        self.assertIn("srv04", prompt)
        for secret in ("192.0.2.66", "root_monitor", "srv01", "srv03"):
            self.assertNotIn(secret, prompt)

    def test_a_digest_written_before_is_not_shown_to_a_viewer(self):
        state.set_setting("ai_daily_digest", json.dumps({"date": "x", "text": "root@pts/0 from 192.0.2.66"}))
        get = lambda h: self.client.get("/api/analyze/daily_digest", headers=h).get_json()["digest"]  # noqa: E731
        self.assertIsNone(get(self.viewer))
        self.assertIn("192.0.2.66", get(self.admin)["text"])
        self._root_and_infra()
        self._generate()
        self.assertEqual(get(self.viewer)["text"], "All quiet.")


class RootViews(_App):
    def test_ai_sessions_need_the_right_to_read_root(self):
        self.assertEqual(self.client.get("/api/ai_sessions", headers=self.viewer).status_code, 403)
        self.assertEqual(self.client.get("/api/ai_sessions", headers=self.admin).status_code, 200)

    def _chat(self, headers, message):
        self.app.sentinel_service.user_conversations = {}          # set up by ChatService.__init__, not by the test app
        r = self.client.post("/api/chat", headers=headers, json={"message": message})
        self.assertEqual(r.status_code, 200, r.data[:200])
        return r.get_json()["reply"]

    def test_chat_history_leaves_out_root(self):
        self._root_and_infra()
        reply = self._chat(self.viewer, "history")
        self.assertIn("srv04", reply)
        self.assertNotIn("srv03", reply)
        self.assertIn("srv03", self._chat(self.admin, "history"))

    def test_chat_list_of_ignored_leaves_out_root(self):
        self._root_and_infra()
        svc = self.app.sentinel_service
        svc.ignored_issues = {"AGENT|srv01|agent_security_root_monitor", "AGENT|srv09|agent_root_monitor", "T|srv02|disk"}
        try:
            reply = self._chat(self.viewer, "show_ignored")
            self.assertIn("T|srv02|disk", reply)
            self.assertNotIn("root_monitor", reply)
            self.assertIn("root_monitor", self._chat(self.admin, "show_ignored"))
        finally:
            svc.ignored_issues = set()


class Backups(unittest.TestCase):
    def setUp(self):
        self.orig = state.DB_FILE
        self.d = tempfile.mkdtemp()
        os.chmod(self.d, 0o755)
        state.DB_FILE = os.path.join(self.d, "sentinel_state.db")
        state.init_db()
        files = {"config.yaml": "web: {}\n", "secret_key": "s" * 64, "approval_signing.key": "KEY",
                 "approval_signing.pub": "PUB", "known_hosts": "srv01 ssh-ed25519 AAAA\n"}
        for name, text in files.items():
            with open(os.path.join(self.d, name), "w") as f:
                f.write(text)
        p = lambda n: os.path.join(self.d, n)  # noqa: E731
        self.patches = [mock.patch.object(config, "BACKUP", {"dir": os.path.join(self.d, "b")}, create=True),
                        mock.patch.object(config, "CONFIG_PATH", p("config.yaml")),
                        mock.patch.object(config, "SECRET_KEY_FILE", p("secret_key"), create=True),
                        mock.patch.object(config, "DATA_DIR", self.d),
                        mock.patch.object(ssh_utils, "KNOWN_HOSTS_PATH", p("known_hosts"))]
        for x in self.patches:
            x.start()

    def tearDown(self):
        for x in self.patches:
            x.stop()
        state.DB_FILE = self.orig
        shutil.rmtree(self.d)

    def test_a_backup_holds_the_settings_and_the_keys(self):
        path = backup.path_of(backup.create())
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with tarfile.open(path) as tar:
            names = set(tar.getnames())
            self.assertLessEqual({"config.yaml", "secret_key", "approval_signing.key", "approval_signing.pub",
                                  "known_hosts"}, names)
            self.assertTrue(all(m.mode & 0o077 == 0 for m in tar.getmembers()), "private inside the archive too")
        self.assertTrue(backup.verify(path)["ok"])

    def test_keys_are_left_out_when_the_config_is_switched_off(self):
        with mock.patch.object(config, "BACKUP", {"dir": os.path.join(self.d, "b"), "include_config": False}):
            path = backup.path_of(backup.create())
        with tarfile.open(path) as tar:
            self.assertEqual({n for n in tar.getnames() if not n.endswith(".db")}, {"manifest.json"})

    def test_restore_puts_back_only_databases(self):
        path = backup.path_of(backup.create())
        os.unlink(os.path.join(self.d, "secret_key"))
        backup.restore(path)
        self.assertFalse(os.path.exists(os.path.join(self.d, "secret_key")))

    @unittest.skipUnless(os.geteuid() == 0, "changes owners: run as root in a private namespace")
    def test_restore_as_root_keeps_the_owner_of_the_databases(self):
        # the thread that sends messages would create a database again while it is away
        from sentinel import notifier, notify_app
        for module, name in ((notify_app, "tick"), (notifier, "_send_outbox")):
            p = mock.patch.object(module, name, lambda now: 0)
            p.start()
            self.addCleanup(p.stop)
        path = backup.path_of(backup.create())
        os.chown(state.DB_FILE, 180, 180)
        done = backup.restore(path)
        for f in done:
            st = os.stat(f)
            if os.path.basename(f) == "sentinel_state.db":
                self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (180, 180, 0o600))
        os.chown(self.d, 180, 180)
        for f in done:
            os.unlink(f)                                    # nothing to copy the owner from: the directory's
        for f in backup.restore(path):
            self.assertEqual(os.stat(f).st_uid, 180, f)


class IngestReadsNothingFromStrangers(_App):
    BIG = json.dumps({"host": "sensor01", "pad": "x" * 2_000_000})

    def _post(self, url, headers=None, body=None):
        import flask
        parsed = []
        real = flask.Request.get_json

        def get_json(request, *a, **k):
            parsed.append(1)
            return real(request, *a, **k)
        with mock.patch.object(flask.Request, "get_json", get_json):
            r = self.client.post(url, data=self.BIG if body is None else body, headers=headers or {},
                                 content_type="application/json")
        return r.status_code, bool(parsed)

    def test_no_token_or_a_wrong_one_is_refused_before_the_body_is_read(self):
        for url, header in (("/api/aegis/ingest", "X-Aegis-Token"), ("/api/overwatch/ingest", "X-Overwatch-Token")):
            self.assertEqual(self._post(url), (401, False), url)
            self.assertEqual(self._post(url, {header: "0" * 64}), (401, False), url)

    def test_a_known_token_is_read(self):
        state.register_new_agent("sensor01", "t" * 64, category="sensor")
        status, parsed = self._post("/api/aegis/ingest", {"X-Aegis-Token": "t" * 64},
                                    json.dumps({"host": "sensor01"}))
        self.assertTrue(parsed)
        self.assertEqual(status, 200)

    def test_a_reporter_without_headers_may_send_a_small_body(self):
        state.register_new_agent("rep01", "u" * 64, category="overwatch")
        status, parsed = self._post("/api/overwatch/ingest", body=json.dumps({"host": "rep01", "token": "u" * 64}))
        self.assertEqual((status, parsed), (200, True))

    def test_the_ingest_is_rate_limited(self):
        with mock.patch.object(config, "SECURITY", dict(config.SECURITY, rate_limit_ingest=1, whitelist=[])):
            from sentinel import utils
            utils.security.request_history.clear()
            codes = [self.client.post("/api/aegis/ingest", environ_base={"REMOTE_ADDR": "198.51.100.7"}).status_code
                     for _ in range(2)]
            utils.security.request_history.clear()
        self.assertEqual(codes, [401, 429])


class ApiAudit(unittest.TestCase):
    def test_successful_reports_and_probes_are_not_audited(self):
        w = state_audit.worth_logging
        for path in ("/api/v1/agent/ingest", "/api/aegis/ingest", "/api/overwatch/ingest", "/api/status_check"):
            self.assertFalse(w(path, 200), path)
            for failed in (401, 403, 429, 500):
                self.assertTrue(w(path, failed), (path, failed))
        self.assertTrue(w("/api/status_check", 302))
        self.assertFalse(w("/api/status_check", 302, own_check=True))
        self.assertTrue(w("/api/status_check", 401, own_check=True))
        self.assertTrue(w("/api/config/update", 200))
        self.assertTrue(w("/api/v1/ingest/bulk", 200), "items can be refused inside a 200")
        self.assertTrue(w("/missing", 404))
        self.assertFalse(w("/index", 200))
        self.assertFalse(w("/static/x.js", 404))


class AegisNumbers(unittest.TestCase):
    def setUp(self):
        self.orig = state.DB_FILE
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False).name
        state.DB_FILE = self.tmp
        state.init_db()
        state_aegis._counts.clear()

    def tearDown(self):
        state.DB_FILE = self.orig
        os.unlink(self.tmp)

    def _alert(self, severity, suppressed):
        conn = state._get_conn()
        conn.execute("INSERT INTO aegis_alerts (host, ts, severity, suppressed) VALUES ('s', ?, ?, ?)",
                     (state_aegis._iso(state_aegis._now()), severity, suppressed))
        conn.commit()
        conn.close()

    def test_the_counts_match_the_full_statistics_and_are_cached(self):
        for sev, sup in ((1, 0), (1, 0), (2, 0), (None, 0), (3, 1)):
            self._alert(sev, sup)
        full = state_aegis.alert_stats(24)
        quick = state_aegis.alert_counts(24)
        for k in ("total", "by_severity", "suppressed"):
            self.assertEqual(quick[k], full[k], k)
        self._alert(1, 0)
        self.assertEqual(state_aegis.alert_counts(24)["total"], 4, "asked again within five minutes: not counted again")
        with mock.patch.object(state_aegis.time, "monotonic", return_value=time.monotonic() + 301):
            self.assertEqual(state_aegis.alert_counts(24)["total"], 5)

    def test_the_counts_are_read_from_an_index(self):
        conn = state._get_conn()
        plan = " ".join(str(r[-1]) for r in conn.execute("EXPLAIN QUERY PLAN " + state_aegis.COUNTS_SQL, ("x",)))
        conn.close()
        self.assertIn("COVERING INDEX", plan)


class OrphanSegments(unittest.TestCase):
    FILES = ("header.bin", "data_level0.bin", "length.bin", "link_lists.bin", "index_metadata.pickle")
    USED, GONE = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"

    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def _segment(self, name, files=FILES):
        os.makedirs(os.path.join(self.d, name))
        for f in files:
            open(os.path.join(self.d, name, f), "w").write("x")

    def _db(self, *ids):
        c = sqlite3.connect(os.path.join(self.d, "chroma.sqlite3"))
        c.execute("CREATE TABLE segments (id TEXT, type TEXT)")
        c.executemany("INSERT INTO segments VALUES (?, 'x')", [(i,) for i in ids])
        c.commit()
        c.close()

    def test_only_unreferenced_segment_directories_go(self):
        other = "33333333-3333-4333-8333-333333333333"
        for n in (self.USED, self.GONE):
            self._segment(n)
        self._segment(other, self.FILES + ("notes.txt",))           # not what Chroma writes: not ours to delete
        self._segment("backups")
        os.symlink(os.path.join(self.d, self.USED), os.path.join(self.d, "44444444-4444-4444-8444-444444444444"))
        self._db(self.USED)
        self.assertEqual(rag.remove_orphan_segments(self.d), 1)
        self.assertEqual(sorted(os.listdir(self.d)), sorted([self.USED, other, "backups", "chroma.sqlite3",
                                                             "44444444-4444-4444-8444-444444444444"]))
        self.assertEqual(len(os.listdir(os.path.join(self.d, self.USED))), 5)

    def test_nothing_is_deleted_when_the_table_cannot_be_read_or_is_empty(self):
        self._segment(self.GONE)
        self.assertEqual(rag.remove_orphan_segments(self.d), 0)                      # no database
        self._db()
        self.assertEqual(rag.remove_orphan_segments(self.d), 0)
        self.assertTrue(os.path.isdir(os.path.join(self.d, self.GONE)))

    def test_against_chroma_itself(self):
        try:
            import chromadb
        except ImportError:
            self.skipTest("chromadb is not installed")
        import random
        client = chromadb.PersistentClient(path=self.d)
        for i in range(3):
            col = client.get_or_create_collection("kbase", metadata={"hnsw:space": "cosine"})
            col.add(ids=[str(n) for n in range(1500)], embeddings=[[random.random() for _ in range(8)]
                                                                  for _ in range(1500)])
            if i < 2:
                client.delete_collection("kbase")
        dirs = [n for n in os.listdir(self.d) if os.path.isdir(os.path.join(self.d, n))]
        removed = rag.remove_orphan_segments(self.d)
        self.assertEqual(removed, len(dirs) - 1)
        self.assertEqual(col.count(), 1500)
        self.assertEqual(len(col.query(query_embeddings=[[0.5] * 8], n_results=3)["ids"][0]), 3)


if __name__ == "__main__":
    unittest.main()
