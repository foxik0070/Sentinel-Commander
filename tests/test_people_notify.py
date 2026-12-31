"""Notifications about messages between people: who, by which way, how often, and what is in them."""
import os
import sqlite3
import sys
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pytest.importorskip("nacl")
from sentinel import notifier, people_messages as pm, people_notify as pn, state, user_notify as un  # noqa: E402
from tests import test_notify_app as base  # noqa: E402

BOTH = {"ha_on": True, "ha_url": "https://ha.example.org", "email_on": True, "email": "eva@example.org", "lang": "cs"}
SECRET = "tajny text"


class Notify(base.Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(pm._online.clear)
        self.addCleanup(pm._sent.clear)
        for p in (mock.patch.object(pm, "accounts", lambda: {u: u for u in self.roles}), mock.patch.object(pm, "canonical", lambda n: str(n or ""))):
            p.start()
            self.addCleanup(p.stop)
        self.roles["oper"] = "operator"

    def write(self, text=SECRET, author="jan", to="eva", flush=True):
        if flush:
            self.calm()
        d = pm.post_private(to, author, text)
        pn.tell(d["tell"], d["talk"], "m", d["message"]["id"])
        return d

    def calm(self):
        notifier._throttle.clear()
        notifier._groups.clear()
        pm._sent.clear()

    def notify_db(self):
        return sqlite3.connect(os.path.splitext(state.DB_FILE)[0] + "_notify_log.db")

    def log(self):
        c = self.notify_db()
        rows = [c.execute("SELECT * FROM " + t).fetchall() for t in ("notify_log", "notify_outbox")]
        c.close()
        return str(rows)


class TestWays(Notify):
    def test_one_way_and_no_text_outside_the_phone(self):
        self.store(BOTH)
        self.write()
        self.assertEqual([w for w, *_ in self.sent], ["ha"])
        self.assertIn("jan", self.sent[0][1])
        self.assertIn("Soukromá zpráva", self.sent[0][2])
        self.assertNotIn(SECRET, str(self.sent) + self.log())

    def test_the_chosen_way(self):
        self.store({**BOTH, "routes": {"messages": {"main": "email", "backup": "ha"}}})
        self.write()
        self.assertEqual([w for w, *_ in self.sent], ["email"])

    def test_the_phone_gets_the_text_and_never_rings(self):
        self.store({**BOTH, "app_on": True, "min_severity": "critical"})
        phone = self.phone()
        self.write()
        (head, content), = phone.read()
        self.assertEqual({k: content.get(k) for k in ("what", "kind", "severity", "title", "text", "talk", "from")},
                         {"what": "message", "kind": "digest", "severity": "info", "title": "jan", "text": SECRET, "talk": "1", "from": "jan"})
        self.assertEqual(self.sent, [])
        self.assertNotIn(SECRET, self.log())
        self.assertNotEqual(head.get("urgency"), "critical")

    def test_the_other_ways_lead_to_the_window(self):
        from sentinel import notify_web
        about = {"kind": pn.KIND, "severity": "info", "ref": "message #m1"}
        one = notify_web._facts("t", "b", about, "https://sentinel.example.org/")
        self.assertEqual((one["link"], one["severity"], one["resolved"]), ("https://sentinel.example.org/#messages", "info", False))
        self.assertNotEqual(one["event"], notify_web._facts("t", "b", {**about, "ref": "message #m2"}, "")["event"])     # not one incident

    def test_off(self):
        self.store({**BOTH, "categories_off": ["messages"]})
        self.write()
        self.assertEqual(self.sent, [])

    def test_on_without_being_chosen(self):
        self.store({**BOTH, "categories": []})
        self.write()
        self.assertEqual(len(self.sent), 1)

    def test_quiet_hours_hold_back_everything_but_the_phone(self):
        with mock.patch.object(un, "_in_quiet_hours", lambda s, now: True):
            self.store(BOTH)
            self.write()
            self.assertEqual(self.sent, [])
            self.store({**BOTH, "app_on": True})
            phone = self.phone()
            self.write()
            self.assertEqual(len(phone.read()), 1)

    def test_open_on_the_screen(self):
        self.store(BOTH)
        d = self.write()
        self.sent.clear()
        pm.connected("s1", "eva", "admin")
        pm.looks_at("s1", d["talk"])
        self.write()
        self.assertEqual(self.sent, [])
        pm.looks_at("s1", None)
        self.write()
        self.assertEqual(len(self.sent), 1)

    def test_a_mention_in_the_channel_and_at_a_finding(self):
        self.store(BOTH)
        self.store(BOTH, "jan")
        d = pm.post(pm.CHANNEL, "jan", "admin", "@eva " + SECRET)
        pn.tell(d["tell"], d["talk"], "m", d["message"]["id"])
        self.assertEqual(len(self.sent), 1)
        self.assertIn("společný kanál", self.sent[0][2])
        key = self.finding()
        cid = state.add_issue_comment(key, "jan (telefon)", "@eva " + SECRET)
        self.sent.clear()
        self.calm()
        pn.tell(["eva"], pm.finding_talk(key), "c", cid)
        self.assertIn("web-1", self.sent[0][2])
        self.assertNotIn(SECRET, str(self.sent) + self.log())

    def test_who_lost_the_right_meanwhile_is_not_told(self):
        self.store(BOTH)
        d = pm.post(pm.CHANNEL, "jan", "admin", "@eva x")
        self.roles["eva"] = None
        with mock.patch.object(un, "_current_role", lambda u, r: "admin"):
            pn.tell(d["tell"], d["talk"], "m", d["message"]["id"])
        self.assertEqual(self.sent, [])


class TestTogether(Notify):
    def test_more_messages_are_one_notification(self):
        self.store(BOTH)
        self.write("prvni")
        for i in range(3):
            self.write(str(i), flush=False)
        self.assertEqual(len(self.sent), 1)
        target = next(k for k in notifier._groups if k[2:] == ("messages",))
        notifier._flush_group(target)
        self.assertEqual(len(self.sent), 2)
        self.assertIn("3 nové zprávy", self.sent[1][1])

    def test_read_or_deleted_meanwhile(self):
        self.store(BOTH)
        self.write("prvni")
        a, b = self.write("a", flush=False), self.write("b", flush=False)
        pm.mark_read(a["talk"], a["message"]["id"], "eva", "admin")
        pm.delete(b["message"]["id"], "jan", "admin")
        self.assertIn("#m3", self.log())
        notifier._flush_group(next(k for k in notifier._groups if k[2:] == ("messages",)))
        self.assertEqual(len(self.sent), 1)
        self.assertNotIn("#m2", self.log())                      # it neither waits nor stands in the log as sent

    def test_messages_do_not_hold_back_a_finding(self):
        self.store({**BOTH, "categories": ["security"]})
        self.write()
        key = "AGENT|web-1|agent_services_monitor"
        state.save_problem(key, {"status": "active", "channel_type": "security", "plugin_name": "agent_services_monitor", "host": "web-1", "severity": "critical", "last_line": "x"})
        self.assertEqual([w for w, *_ in self.sent], ["ha", "ha", "email"])      # the finding at once, by both ways that are on

    def test_what_waited_in_the_outbox(self):
        """The way did not answer: the words are made again when it does, and not when it was read meanwhile."""
        self.store(BOTH)
        self.down.add("ha")
        d = self.write()
        self.assertEqual(self.sent, [])
        c = self.notify_db()
        c.row_factory = sqlite3.Row
        row = dict(c.execute("SELECT * FROM notify_outbox").fetchone())
        c.close()
        self.assertEqual((row["kind"], row["body"]), ("message", "#m%d" % d["message"]["id"]))
        self.down.clear()
        send = notifier._outbox_sender(row)
        send(row["title"], row["body"])
        self.assertIn("jan", self.sent[0][1])
        pm.mark_read(d["talk"], d["message"]["id"], "eva", "admin")
        self.assertIs(send(row["title"], row["body"]), False)
        self.store({**BOTH, "categories_off": ["messages"]})
        self.assertIsNone(notifier._outbox_sender(row))
