"""Operators and viewers have personal notifications of messages between people, and of nothing else."""
import os
import sqlite3
import subprocess
import sys
import time
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pytest.importorskip("nacl")
from flask import Flask, g  # noqa: E402

from sentinel import aegis_block, config, duty, notifier, notify_app as na, notify_log, people_messages as pm, people_notify as pn, \
    permissions, state, user_notify as un  # noqa: E402
from tests import test_people_notify as base  # noqa: E402

ALL = {**base.BOTH, "categories": list(un.CATEGORIES), "reports": list(un.REPORTS), "digest": ["infra:agent_disk"]}
MESSAGES_ONLY = ("viewer", "operator")


class Base(base.Notify):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", ["ha.example.org"])
        p.start()
        self.addCleanup(p.stop)

    def tell_private(self, to="eva"):
        self.sent.clear()
        self.write(to=to)
        return [w for w, *_ in self.sent]


class TestAllowedServers(Base):
    def test_home_assistant_has_a_list_of_its_own(self):
        ok = lambda host: not un.ha_refused("viewer", "https://" + host)          # noqa: E731
        for ha, expected in ((None, (True, False)), ([], (False, False)), (["home.example.org"], (False, True))):
            with mock.patch.object(config, "NOTIFY_HA_HOSTS", ha):
                self.assertEqual((ok("ha.example.org"), ok("home.example.org")), expected, ha)
                self.assertFalse(un.ha_refused("admin", "https://home.example.org"))
        from sentinel.routes.system_tools import is_private_url
        with mock.patch.object(config, "NOTIFY_HA_HOSTS", ["192.0.2.5", "10.0.0.5"]):
            self.assertTrue(is_private_url("https://10.0.0.5"))                     # not opened for webhooks

    def test_the_setting(self):
        import tempfile
        from pathlib import Path
        code = ("import sys; from pathlib import Path; from sentinel import config; config.CONFIG_PATH = Path(sys.argv[1]);"
                "config._load_config_file(); print(config.NOTIFY_HA_HOSTS)")
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "config.yaml"
            for text, expected in (("debug: false", "None"), ("notify_ha_hosts:", "[]"), ("notify_ha_hosts: x", "[]"),
                                   ("notify_ha_hosts: [' HA.example.org ']", "['ha.example.org']")):
                f.write_text(text + "\n")
                out = subprocess.run([sys.executable, "-c", code, str(f)], capture_output=True, text=True, check=True)
                self.assertEqual(out.stdout.strip().splitlines()[-1], expected, text)


class TestKinds(Base):
    def test_every_role_gets_messages(self):
        self.store(ALL)
        for role in un.MESSAGE_ROLES:
            self.roles["eva"] = role
            self.assertEqual(self.tell_private(), ["ha"], role)
            self.assertNotIn(base.SECRET, str(self.sent))
        d = pm.post_private("eva", "jan", "x")
        for role in (None, "", "nonsense"):
            self.roles["eva"] = role
            self.sent.clear()
            self.calm()
            pn.tell(d["tell"], d["talk"], "m", d["message"]["id"])
            self.assertEqual(self.sent, [], role)

    def test_a_mention_and_the_phone(self):
        self.store({**ALL, "app_on": True})
        for role in MESSAGES_ONLY:
            self.roles["eva"] = role
            self.calm()
            phone = self.phone(name=role)
            d = pm.post(pm.CHANNEL, "jan", "admin", "@eva " + base.SECRET)
            pn.tell(d["tell"], d["talk"], "m", d["message"]["id"])
            self.assertIn(base.SECRET, phone.read()[-1][1]["text"])
            na.disconnect("eva", phone.id)

    def test_nothing_else(self):
        self.store({**ALL, "app_on": True})
        self.phone()
        self.service.queue.clear()
        for role, some in (("viewer", False), ("operator", False), ("admin", True), ("superadmin", True)):
            self.roles["eva"] = role
            for channel in ("security", "root", "infra", "autonomy", "seccenter"):
                self.calm()
                got = un.recipients("incident", channel, "critical", "web-1", plugin="agent_x")
                self.assertEqual(bool(got), some, (role, channel))
            for report in un.REPORTS:
                self.assertEqual(bool(un.recipients("report:" + report, "", "info", "")), some, (role, report))
            self.assertEqual(un.wants_digest(un._normalize(ALL), role, "infra", "low", "web-1", plugin="agent_disk"), some)
            self.assertEqual(bool(un.sender("eva", "email")), some)
            with mock.patch.object(config, "DUTY", {"x": 1}), mock.patch.object(duty, "on_duty", lambda *a: {"eva": "2026-12-28"}), \
                    mock.patch.object(aegis_block, "sends_attacks", lambda *a: False):
                self.assertEqual(bool(un._duty_recipients("security", "critical", "web-1", "", "agent_x", set())), some, role)
        self.assertEqual(self.service.queue, [])

    def test_the_phone_itself_refuses_it(self):
        self.phone()
        self.roles["eva"] = "operator"
        self.service.queue.clear()
        for kind in ("incident", "digest", "reminder", "duty_start", "report:daily", ""):
            with self.assertRaises(RuntimeError):
                na.send("eva", "t", "b", {"kind": kind, "severity": "critical", "host": "web-1"})
        self.assertEqual(na.send_duty("eva", [{"from": "x"}], "2026-12-31"), set())
        self.assertEqual(self.service.queue, [])
        na.test("eva")
        self.assertEqual(len(self.service.queue), 1)

    def test_the_start_of_a_duty(self):
        self.store(ALL)
        found = [{"key": "K", "channel_type": "security", "host": "web-1", "last_line": "x"}]
        for role, n in (("operator", 0), ("admin", 1)):
            self.roles["eva"] = role
            with mock.patch.object(duty, "on_duty", lambda *a: {"eva": role}), mock.patch.object(duty, "_open_critical", lambda: found), \
                    mock.patch.object(duty, "_start_text", lambda *a: ("t", "b")):
                duty.tell_starts(duty.datetime.now())
            self.assertEqual(len(self.sent), n, role)

    def test_a_discussion_at_a_machine_they_may_not_see(self):
        self.roles["eva"] = "operator"
        self.store(ALL)
        key = self.finding()
        cid = state.add_issue_comment(key, "jan", "@eva " + base.SECRET)
        for scope, n in ((["web-1"], 1), (["db-9"], 0)):
            self.sent.clear()
            self.calm()
            limited = permissions.Access(perms=permissions.Access(role="operator").perms, scope=scope, role="operator")
            with mock.patch.object(permissions, "resolve", lambda *a, limited=limited, **k: limited):
                pn.tell(["eva"], pm.finding_talk(key), "c", cid)
            self.assertEqual(len(self.sent), n, scope)
        self.assertEqual(self.tell_private(), ["ha"], "limits on machines do not matter for a private message")


class TestHomeAssistant(Base):
    def test_the_address(self):
        for url, refused in (("https://ha.example.org", False), ("http://HA.example.org:8123/", False), ("https://other.example.org", True),
                             ("http://192.0.2.1", True), ("https://ha.example.org@192.0.2.1", True), ("https://192.0.2.1\\@ha.example.org", True),
                             ("https://ha.example.org/admin?x=", True), ("https://ha.example.org#", True), ("https://ha.example.org.", True), ("", True)):
            for role in MESSAGES_ONLY + ("", None):
                self.assertEqual(un.ha_refused(role, url), refused, url)
            self.assertFalse(un.ha_refused("admin", url))

    def test_asked_again_before_sending(self):
        self.store({**ALL, "routes": {"messages": {"main": "ha", "backup": ""}}})
        held = {}
        for role in un.MESSAGE_ROLES:
            self.roles["eva"] = role
            un._way("ha", *next((s, enc) for _u, _r, s, enc in un._all_users()), "eva")("t", "b")
            held[role] = un.sender("eva", "ha") if role in un.NOTIFY_ROLES else pn.sender("eva", "ha")
            self.assertTrue(held[role])
        with mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", []):
            self.assertEqual(un.test("eva", "ha")[:3], "Ode")
            for role in MESSAGES_ONLY:                       # also an administrator who became one
                self.roles["eva"] = role
                self.sent.clear()
                self.assertEqual(self.tell_private(), [])
                self.assertIsNone(pn.sender("eva", "ha"))
                with self.assertRaisesRegex(ValueError, "allow"):
                    un.test("eva", "ha")
                with self.assertRaisesRegex(ValueError, "allow"):
                    held["admin"]("t", "b")
                self.assertEqual(self.sent, [])


class TestRoleChanged(Base):
    def test_down_and_up(self):
        self.store({**ALL, "app_on": True, "routes": {"security": {"main": "app", "backup": ""}}})
        self.phone()
        self.finding()
        self.assertEqual(len(self.service.queue), 1)
        self.service.queue.clear()
        self.roles["eva"] = "operator"
        na.access_changed("eva")
        self.assertEqual(len(na._phones("eva")), 1)
        self.assertTrue(un.load_settings("eva")["app_on"])
        self.finding("AGENT|web-1|agent_other")
        c = sqlite3.connect(state.DB_FILE)
        c.execute("UPDATE problems SET status='resolved'")
        c.commit()
        c.close()
        na.send_resolved(time.time())
        self.assertEqual((self.service.queue, self.sent), ([], []))
        self.tell_private()
        self.assertEqual(len(self.service.queue), 1)
        self.roles["eva"] = "admin"
        na.access_changed("eva")
        self.finding("AGENT|web-1|agent_third")
        self.assertEqual(len(self.service.queue), 2)

    def test_the_stored_role_follows(self):
        self.store(ALL)
        self.roles["eva"] = "operator"
        na.access_changed("eva")
        c = sqlite3.connect(state.DB_FILE)
        self.assertEqual(c.execute("SELECT role FROM user_notify").fetchone()[0], "operator")
        c.close()

    def test_what_was_waiting_is_not_sent(self):
        self.store({**ALL, "routes": {"security": {"main": "email", "backup": ""}, "digest": {"main": "email", "backup": ""}}})
        self.down = {"email"}
        self.finding()
        un.queue_digest([("eva", "agent_disk", "t", "b", "web-1")])
        self.assertEqual(len(notify_log.outbox_rows(time.time())), 1)
        self.roles["eva"], self.down = "operator", set()
        notifier._send_waiting(notify_log.outbox_rows(time.time()), time.time())
        un.send_digests()
        self.assertEqual((self.sent, notify_log.outbox_rows(time.time())), ([], []))
        self.roles["eva"] = "admin"
        un.send_digests()
        self.assertEqual(self.sent, [], "the digest of an operator is dropped, not kept for later")

    def test_what_a_running_window_holds_is_not_sent(self):
        self.store({**ALL, "routes": {"security": {"main": "email", "backup": ""}}})
        self.finding()
        for i in range(8):
            notifier._throttle.clear()
            notifier.notify(f"AGENT|web-1|agent_n{i}", "security", "web-1", "x", severity="critical", plugin=f"agent_n{i}")
        held = [t for t, grp in notifier._groups.items() if grp["fronta"]]
        self.assertTrue(held)
        self.sent.clear()
        self.roles["eva"] = "viewer"
        for t in held:
            notifier._flush_group(t)
        self.assertEqual(self.sent, [])
        notifier._send_waiting(notify_log.outbox_rows(time.time()), time.time())
        self.assertEqual((self.sent, notify_log.outbox_rows(time.time())), ([], []))


class TestDirectory(Base):
    def test_the_lists_of_the_directory_beat_the_stored_role(self):
        with mock.patch.object(config, "LDAP_ENABLED", True), mock.patch("sentinel.auth._role_for_user", lambda *a, **k: None):
            self.roles["eva"] = "operator"
            self.assertEqual(_CURRENT_ROLE("eva", "admin"), "operator")
            self.roles["eva"] = None
            self.assertEqual(_CURRENT_ROLE("eva", "admin"), "")


_CURRENT_ROLE = un._current_role


class TestPage(Base):
    def setUp(self):
        super().setUp()
        from sentinel.routes import integrations
        with mock.patch.object(integrations, "requires_auth", lambda f: f), mock.patch("sentinel.routes.notify_app.requires_auth", lambda f: f):
            bp = integrations.create_blueprint(mock.Mock())
        app = Flask(__name__)
        self.role, self.key = "operator", {}

        @app.before_request
        def who():
            g.username, g.user_role = "eva", self.role
            for k, v in self.key.items():
                setattr(g, k, v)
        app.register_blueprint(bp)
        self.c = app.test_client()

    def test_only_messages_are_offered(self):
        for role in MESSAGES_ONLY:
            self.role = role
            d = self.c.get("/api/me/notify").get_json()
            self.assertEqual((d["messages_only"], d["options"]["categories"], d["options"]["reports"], d["root_visible"]), (True, ["messages"], [], False))
            self.assertEqual(len(d["options"]["ways"]), 6)
            self.assertEqual(self.c.get("/api/me/notify/detectors").status_code, 403)
        self.role = "admin"
        self.assertFalse(self.c.get("/api/me/notify").get_json()["messages_only"])

    def test_a_key_of_a_lower_role_reads_nothing(self):
        for self.key in ({"api_key_id": 7, "key_owner": "eva"}, {"client_key": True}):
            self.assertEqual(self.c.get("/api/me/notify").status_code, 403)
            self.assertEqual(self.c.get("/api/notify_log").status_code, 403)

    def test_saving_keeps_what_belongs_to_findings(self):
        self.store({**ALL, "routes": {"security": {"main": "ha", "backup": "email"}, "infra": {"main": "email", "backup": ""}}})
        r = self.c.post("/api/me/notify", json={"ha_on": False, "email_on": True, "email": "eva2@example.org", "lang": "en", "categories": [],
                                                "categories_off": ["messages", "security"], "reports": [], "off": ["security:x"], "servers": [{"pattern": "*"}],
                                                "routes": {"messages": {"main": "email"}, "root": {"main": "email"}}})
        self.assertEqual(r.status_code, 200, r.get_json())
        s = un.load_settings("eva")
        self.assertEqual((s["ha_on"], s["email"], s["lang"], s["categories_off"], s["off"], s["servers"]), (False, "eva2@example.org", "en", ["messages"], [], []))
        self.assertEqual((set(s["categories"]), s["reports"]), (set(un.CATEGORIES) - {"messages"}, list(un.REPORTS)))
        self.assertEqual(set(s["routes"]), {"messages", "infra"})
        self.assertEqual(self.c.post("/api/me/notify/undo", json={"undo": r.get_json()["undo"]}).status_code, 200)
        self.assertTrue(un.load_settings("eva")["ha_on"])

    def test_a_new_operator_switches_a_way_on(self):
        self.assertEqual(self.c.post("/api/me/notify", json={"email_on": True, "email": "eva@example.org"}).status_code, 200)
        self.roles["eva"] = "operator"
        self.assertEqual(self.tell_private(), ["email"])
        self.sent.clear()
        self.finding()
        self.assertEqual(self.sent, [])

    def test_home_assistant_only_where_an_administrator_allowed_it(self):
        self.assertEqual(self.c.get("/api/me/notify").get_json()["ha_hosts"], ["ha.example.org"])
        data = {"ha_on": True, "ha_url": "http://192.0.2.1:22", "ha_webhook": "sentinel_example_0123456789", "lang": "en"}
        r = self.c.post("/api/me/notify", json=data)
        self.assertEqual((r.status_code, "administrator" in r.get_json()["errors"][0]), (400, True))
        self.assertEqual(self.c.post("/api/me/notify", json={**data, "ha_on": False}).status_code, 400)
        self.assertEqual(self.c.post("/api/me/notify", json={**data, "ha_url": "https://ha.example.org"}).status_code, 200)
        self.role = "admin"
        self.assertNotIn("ha_hosts", self.c.get("/api/me/notify").get_json())
        self.assertEqual(self.c.post("/api/me/notify", json=data).status_code, 200)
        self.role = "operator"                               # the way of the past: may be switched off, not kept on
        self.assertEqual(self.c.post("/api/me/notify", json={"lang": "cs"}).status_code, 400)
        self.assertEqual(self.c.post("/api/me/notify", json={"ha_on": False}).status_code, 200)

    def test_the_history_tells_only_of_messages(self):
        for user, kind in (("*", "incident"), ("eva", "incident"), ("eva", "digest"), ("eva", "message"), ("eva", "test"), ("jan", "message")):
            notify_log.record_notification(user, "email", kind, "", "", kind + " of " + user, "", True)
        kinds = lambda q="": sorted(i["title"] for i in self.c.get("/api/notify_log" + q).get_json()["items"])  # noqa: E731
        for q in ("", "?all=1"):
            self.assertEqual(kinds(q), ["message of eva", "test of eva"])
        self.role = "admin"
        self.assertEqual(len(kinds()), 5)
        self.key = {"access": permissions.Access(scope=["web-1"], role="admin", perms=frozenset())}
        self.assertEqual(kinds(), ["message of eva", "test of eva"])
