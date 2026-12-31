"""One message reads the people, their settings and rights once, however many people there are; nothing read is kept for
the next message (user_notify.one_reading)."""
import os
import sqlite3
import threading
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_notify_app as base  # noqa: E402

from sentinel import auth, config, notifier, permissions, state, user_notify as un  # noqa: E402

_real_role, _real_account = un._current_role, auth.account_role
KEY = "AGENT|web-1|agent_services_monitor"


class TestReads(base.Base):
    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(un, "_current_role", _real_role), mock.patch.object(auth, "account_role", _real_account),
                  mock.patch.object(config, "USER_SCOPE", {"enabled": True, "allow_incomplete": True})):
            p.start()
            self.addCleanup(p.stop)

    def people(self, n, **more):
        for i in range(n):
            self.store({**base.SETTINGS, "app_on": False, "lang": "en" if i % 2 else "cs", **more}, f"user{i}")
            state.set_user_role(f"user{i}", "admin")
            permissions.put(f"user{i}", ["incidents.read"], ["web-*"])

    def reads(self, **more):
        """Statements that read a table of people, and connections opened, before anything is sent."""
        asked, opened, connect = [], [], sqlite3.connect
        elsewhere = set(threading.enumerate())      # threads other tests left running open connections of their own

        def counted(*a, **k):
            c = connect(*a, **k)
            if threading.current_thread() in elsewhere - {threading.main_thread()}:
                return c
            opened.append(a[0])
            c.set_trace_callback(lambda q: asked.append(q) if "SELECT" in q and (" user_notify" in q or " user_roles" in q or " user_perms" in q or " local_users" in q) else None)
            return c
        with mock.patch.object(sqlite3, "connect", counted), \
                mock.patch.object(notifier, "_send_to_target", return_value=True) as sent:
            self.say(KEY, **more)
        return len(asked), len(opened), sent.call_count

    def test_the_number_of_reads_does_not_grow_with_people(self):
        found = {}
        for n in (3, 30):
            self.people(n)
            found[n] = self.reads()
        print("reads, connections, messages:", found)
        self.assertEqual((found[3][2], found[30][2]), (3, 30), "everybody is told")
        self.assertEqual((found[3][0], found[30][0]), (1, 1))
        self.assertEqual(found[3][1], found[30][1])

    def test_phones_are_looked_up_once(self):
        from sentinel import notify_app
        asked = []
        with mock.patch.object(notify_app, "ready", lambda: True), mock.patch.object(auth, "account_role", lambda u, *a, **k: "admin"), \
                mock.patch.object(notify_app, "_phones", lambda *a, **k: asked.append(a) or [{"username": "user1"}]):
            with un.one_reading():
                self.assertEqual([notify_app.has_phone("user%d" % i) for i in range(3)], [False, True, False])
                self.assertEqual(len(asked), 1)
                with mock.patch.object(auth, "account_role", lambda u, *a, **k: None):
                    self.assertFalse(notify_app.has_phone("user1"), "the account is always asked")
            self.assertTrue(notify_app.has_phone("user1"))
            self.assertEqual(asked[-1], ("user1",))

    def test_the_digest_uses_the_same_reading(self):
        # a digest loop left running by an earlier test would empty the queue after five minutes of a long run
        later = mock.patch.object(config, "NOTIFY_DIGEST_HOUR", 24)
        later.start()
        self.addCleanup(later.stop)
        for n in (3, 30):
            self.people(n, digest=["security:agent_services_monitor"])
            asked, _opened, sent = self.reads(sev="medium")
            self.assertEqual((asked, sent), (1, 0))
        c = sqlite3.connect(state.DB_FILE)
        self.addCleanup(c.close)
        self.assertEqual(c.execute("SELECT count(*) FROM notify_digest").fetchone()[0], 33)

    def test_a_change_applies_to_the_next_message(self):
        self.people(1)

        def told():
            self.sent.clear()
            self.say(KEY)
            return [t for _way, t, _b in self.sent]
        czech = told()
        self.assertEqual(len(czech), 1)
        self.store({**base.SETTINGS, "lang": "en"}, "user0")
        self.assertNotEqual(told(), czech, "the language")
        permissions.put("user0", ["incidents.read"], ["db-*"])
        self.assertEqual(told(), [], "the machine scope")
        permissions.put("USER0", ["overview"], ["web-*"])
        self.assertEqual(told(), [], "the right to read findings")
        permissions.delete("user0")
        self.assertEqual(len(told()), 1)
        state.set_user_role("user0", "viewer")
        self.assertEqual(told(), [], "the role")
        state.set_user_role("user0", "admin")
        c = sqlite3.connect(state.DB_FILE)
        c.execute("INSERT INTO local_users (username, password_hash, enabled) VALUES ('user0', 'x', 0)")
        c.commit()
        c.close()
        self.assertEqual(told(), [], "a disabled account")

    def test_the_reading_ends_even_after_an_error(self):
        self.people(1)
        with self.assertRaises(KeyError), un.one_reading():
            raise KeyError
        permissions.put("user0", [], [])
        self.assertEqual(un.recipients("incident", "security", "critical", "web-1"), [])


if __name__ == "__main__":
    unittest.main()
