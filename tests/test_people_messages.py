"""Messages between people: first of all who may read what, then the text, retention, erasure, live events and the AI."""
import base64
import json
import os
import re
import sqlite3
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import auth, config, duty_config, gdpr, local_users, people_messages as pm, people_notify, permissions, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PW = "Correct~Horse~Battery~9"
SECRET = "tajemstvi-mezi-dvema"
KEY = "AGENT|web-1|agent_services_monitor"
ROOT_KEY = "ROOT|web-1|session|1"


def b64(key):
    return base64.urlsafe_b64encode(key.encode()).decode()


class Base(unittest.TestCase):
    """eva and jan are administrators, sup a superadmin, oper an operator, view a viewer."""
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        from sentinel.routes import export, messages
        cls.app.register_blueprint(messages.create_blueprint(cls.app.sentinel_service))
        cls.app.register_blueprint(export.create_blueprint(cls.app.sentinel_service))
        for name, role in (("eva", "admin"), ("jan", "admin"), ("sup", "superadmin"), ("oper", "operator"), ("view", "viewer")):
            local_users.create(name, PW, role, "test")

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        for t in ("people_talks", "people_messages", "people_reads", "issue_comments", "problems", "api_keys", "user_perms"):
            self.q("DELETE FROM " + t)
        self.q("DELETE FROM sqlite_sequence WHERE name IN ('people_talks', 'people_messages')")
        pm._sent.clear()
        pm._online.clear()
        self.told = []
        p = mock.patch.object(people_notify, "tell", lambda names, talk, sort, mid: self.told.append((sorted(names), talk, sort, mid)))
        p.start()
        self.addCleanup(p.stop)

    def q(self, sql, *a):
        c = sqlite3.connect(state.DB_FILE)
        r = c.execute(sql, a).fetchall()
        c.commit()
        c.close()
        return r

    def session(self, user, role=None, src="local"):
        c = self.app.test_client()
        uid = "suuid-%s-%s" % (user, os.urandom(4).hex())
        role = role or auth.account_role(user)
        state.session_register(uid, user, role, "127.0.0.1", "ua")
        with c.session_transaction() as s:
            s.update(user=user, role=role, _suuid=uid, src=src, csrf_token="csrf")
        return c

    def call(self, user, path, method="GET", body=None, client=None, key=None, code=200):
        c = client or (self.app.test_client() if key else self.session(user))
        r = c.open(path, method=method, json=body, headers={"X-API-Key": key} if key else {"X-CSRF-Token": "csrf"})
        self.assertEqual(r.status_code, code, r.get_data(as_text=True)[:300])
        return r.get_json(silent=True)

    def private(self, a="eva", b="jan", text=SECRET):
        return self.call(a, "/api/messages/private", "POST", {"to": b, "text": text})

    def finding(self, key=KEY, channel="agent"):
        self.q("INSERT OR REPLACE INTO problems (key, channel_type, host, plugin_name, last_line, last_seen, status) VALUES (?,?,'web-1','agent_services_monitor','x',datetime('now'),'active')", key, channel)
        return key


class TestRights(Base):
    def test_nobody_signed_in_reads_nothing(self):
        for path in ("", "/unread", "/people", "/duty", "/export", "/talks/channel", "/talks/1"):
            r = self.app.test_client().get("/api/messages" + path, headers={"X-Requested-With": "XMLHttpRequest"})
            self.assertEqual(r.status_code, 401, path)

    def test_a_private_conversation_belongs_to_its_two_people(self):
        sent = self.private()
        talk, mid = sent["talk"], sent["message"]["id"]
        for who in ("eva", "jan"):
            self.assertEqual(self.call(who, f"/api/messages/talks/{talk}")["messages"][0]["text"], SECRET)
        for who in ("sup", "oper", "view", config.WEB_USER):
            role = "superadmin" if who == config.WEB_USER else None
            c = self.session(who, role, "config" if role else "local")
            self.call(who, f"/api/messages/talks/{talk}", client=c, code=404)
            self.call(who, f"/api/messages/talks/{talk}", "POST", {"text": "x"}, client=c, code=404)
            self.call(who, "/api/messages/read", "POST", {"talk": talk, "id": mid}, client=c, code=404)
            self.call(who, f"/api/messages/{mid}", "DELETE", client=c, code=404)
            for path in ("", "/export", "/people"):
                self.assertNotIn(SECRET, json.dumps(self.call(who, "/api/messages" + path, client=c)))
            self.assertEqual([t for t in self.call(who, "/api/messages", client=c)["talks"] if t["kind"] == "private"], [])
        self.assertEqual(self.q("SELECT COUNT(*) FROM people_messages")[0][0], 1)

    def test_the_channel_is_for_every_role(self):
        for n, who in enumerate(("eva", "sup", "oper", "view"), 1):
            self.call(who, "/api/messages/talks/channel", "POST", {"text": "ahoj od " + who})
            for reader in ("jan", "sup", "oper", "view"):
                self.assertEqual(len(self.call(reader, "/api/messages/talks/channel")["messages"]), n)
        self.assertEqual({who: self.call(who, "/api/messages/unread")["unread"] for who in ("jan", "oper", "view")}, {"jan": 4, "oper": 3, "view": 3})
        self.assertEqual([t["talk"] for t in self.call("view", "/api/messages")["talks"]], ["channel"])
        mid = self.call("jan", "/api/messages/talks/channel")["messages"][0]["id"]
        for who in ("jan", "sup", "oper", "view"):
            self.call(who, f"/api/messages/{mid}", "DELETE", code=404)                   # not even an administrator

    def test_a_link_to_a_finding_in_the_channel_opens_nothing_by_itself(self):
        self.q("INSERT INTO problems (key, channel_type, host, plugin_name, last_line, last_seen, status) VALUES (?,'root','web-1','x','tajny radek nalezu',datetime('now'),'active')", ROOT_KEY)
        self.call("eva", "/api/messages/talks/channel", "POST", {"text": "https://sentinel.example.org/#issue/" + b64(ROOT_KEY)})
        for who in ("oper", "view"):
            seen = json.dumps([self.call(who, "/api/messages"), self.call(who, "/api/messages/talks/channel")])
            self.assertIn("#issue/", seen)
            self.assertNotIn("tajny radek", seen)
            self.call(who, f"/api/issues/{b64(ROOT_KEY)}/comments", code=404)
            r = self.session(who).get(f"/api/issues/{b64(ROOT_KEY)}/detail")
            self.assertNotIn("tajny radek", r.get_data(as_text=True))
            self.assertIn(r.status_code, (403, 404))

    def test_a_viewer_may_write_to_a_person(self):
        self.private("view", "jan", "dobry den")
        self.assertEqual(self.call("jan", "/api/messages/unread")["unread"], 1)

    def test_a_key_has_no_messages_by_itself_whatever_its_scope(self):
        self.private()
        for scope in ("read", "read:root", "write", "admin"):
            key = state.create_api_key("k" + scope, scope, None, "eva")
            for path in ("", "/unread", "/people", "/talks/1", "/talks/channel", "/export"):
                self.assertEqual(self.call("", "/api/messages" + path, key=key, code=403)["code"], "key_right")
            self.call("", "/api/messages/talks/channel", "POST", {"text": "x"}, key=key, code=403)

    def test_a_key_with_the_right_is_its_owner(self):
        self.private()
        key = state.create_api_key("telefon", "read", None, "eva", messages=True)
        self.assertEqual(self.call("", "/api/messages/talks/1", key=key)["messages"][0]["me"], True)
        self.call("", "/api/messages/talks/1", "POST", {"text": "z telefonu"}, key=key)
        self.assertEqual(self.q("SELECT author FROM people_messages WHERE text='z telefonu'"), [("eva",)])
        other = state.create_api_key("cizi", "admin", None, "sup", messages=True)
        self.call("", "/api/messages/talks/1", key=other, code=404)
        nobody = state.create_api_key("sluzba", "admin", None, auth.CLIENT_OWNER, messages=True)
        self.call("", "/api/messages", key=nobody, code=403)
        local_users.set_enabled("eva", False)
        self.addCleanup(local_users.set_enabled, "eva", True)
        self.call("", "/api/messages", key=key, code=302)           # refused before this module: to the sign-in page

    def test_the_shared_client_key_is_no_person(self):
        with mock.patch.object(config, "CLIENT_API_KEY", "client~key~example"):
            r = self.app.test_client().get("/api/messages", headers={"X-API-Key": "client~key~example", "X-Client-User": "eva"})
        self.assertEqual(r.status_code, 403)

    def test_only_the_owner_gives_the_right_to_a_key(self):
        key = state.create_api_key("telefon", "admin", None, "eva")
        kid = self.q("SELECT id FROM api_keys")[0][0]
        path = f"/api/apikeys/{kid}/messages"
        self.call("sup", path, "PUT", {"on": True}, code=404)
        self.call("", path, "PUT", {"on": True}, key=key, code=403)
        self.call("eva", path, "PUT", {"on": "yes"}, code=400)
        self.call("", "/api/messages", key=key, code=403)
        self.call("eva", path, "PUT", {"on": True})
        self.call("", "/api/messages", key=key)
        self.call("eva", path, "PUT", {"on": False})
        self.call("", "/api/messages", key=key, code=403)

    def test_a_new_key_gets_the_right_only_when_asked_for(self):
        for more, there in (({}, 0), ({"messages": True}, 1), ({"messages": "1"}, 0)):
            self.q("DELETE FROM api_keys")
            self.call("eva", "/api/apikeys", "POST", {"name": "telefon", "scope": "read", **more})
            self.assertEqual(self.call("eva", "/api/apikeys")["keys"][0]["messages"], there)

    def test_a_namesake_from_the_directory_is_somebody_else(self):
        self.private()
        with mock.patch.object(config, "LDAP_ENABLED", True), mock.patch.object(config, "LDAP_ADMINS", ["Eva"]):
            for name in ("eva", "Eva"):
                c = self.session(name, "admin", "ldap")
                self.call(name, "/api/messages", client=c, code=403)
                self.call(name, "/api/messages/talks/1", client=c, code=403)

    def test_a_name_from_the_directory_is_one_person_in_any_case(self):
        with mock.patch.object(config, "LDAP_ENABLED", True), mock.patch.object(config, "LDAP_ADMINS", ["petr"]):
            self.private("eva", "Petr", "ahoj")
            c = self.session("PETR", "admin", "ldap")
            self.assertEqual(self.call("PETR", "/api/messages/unread", client=c)["unread"], 1)

    def test_limited_people_keep_their_own_messages(self):
        with mock.patch.object(config, "USER_SCOPE", {"enabled": True}):
            permissions.put("oper", ["overview"], [])
            self.private("oper", "jan", "ahoj")
            self.assertEqual([t["kind"] for t in self.call("oper", "/api/messages")["talks"]], ["private", "channel"])

    def test_a_write_needs_the_token_of_the_page(self):
        r = self.session("eva").post("/api/messages/talks/channel", json={"text": "x"})
        self.assertEqual(r.status_code, 403)


class TestMessages(Base):
    def test_who_can_be_written_to(self):
        self.assertEqual(self.call("eva", "/api/messages/private", "POST", {"to": "nikdo", "text": "x"}, code=404)["code"], "no_person")
        self.assertEqual(self.call("eva", "/api/messages/private", "POST", {"to": "eva", "text": "x"}, code=400)["code"], "self")
        for bad in (None, 5, ["jan"], {"a": 1}):
            self.call("eva", "/api/messages/private", "POST", {"to": bad, "text": "x"}, code=404)
        names = {p["login"] for p in self.call("eva", "/api/messages/people")["people"]}
        self.assertLessEqual({"jan", "sup", "oper", "view"}, names)
        self.assertNotIn("eva", names)
        # with a default role any name would pass for an account
        with mock.patch.object(config, "LDAP_ENABLED", True), mock.patch.object(config, "LDAP_DEFAULT_ROLE", "viewer", create=True):
            self.call("eva", "/api/messages/private", "POST", {"to": "nikdo", "text": "x"}, code=404)

    def test_both_sides_share_one_conversation(self):
        self.assertEqual(self.private("eva", "jan")["talk"], self.private("jan", "eva", "odpoved")["talk"])
        d = self.call("jan", "/api/messages")["talks"][0 if self.call("jan", "/api/messages")["talks"][0]["kind"] == "private" else 1]
        self.assertEqual((d["with"], d["gone"], d["last"]["me"]), ("eva", False, True))

    def test_the_text_is_plain_and_without_tricks(self):
        cases = (("  ahoj\r\nsvete  ", "ahoj\nsvete"), ("a\u202egnp.exe", "agnp.exe"), ("a\u200bb\u2066c\ufeff", "abc"), ("a\x00\x1b[31mb", "a[31mb"), ("<b>x</b>", "<b>x</b>"))
        for raw, kept in cases:
            self.assertEqual(self.private(text=raw)["message"]["text"], kept)
        for bad, code in (("", "empty"), ("\u200b\u202e \n", "empty"), ("x" * 4001, "too_long"), ("x" * 20000, "too_long"), (None, "bad"), (["x"], "bad"), (5, "bad")):
            self.assertEqual(self.call("eva", "/api/messages/talks/channel", "POST", {"text": bad}, code=400)["code"], code, repr(bad)[:30])
        self.call("eva", "/api/messages/talks/channel", "POST", {"text": "ž" * 4000})
        self.call("eva", "/api/messages/talks/channel", "POST", ["x"], code=400)

    def test_pages_by_id(self):
        with mock.patch.object(pm, "RATE", ((60, 100),)):
            ids = [self.private(text=str(i))["message"]["id"] for i in range(7)]
        get = lambda more: self.call("jan", "/api/messages/talks/1?" + more)      # noqa: E731
        d = get("limit=3")
        self.assertEqual(([m["id"] for m in d["messages"]], d["more"]), (ids[4:], True))
        d = get("limit=4&before=%d" % ids[4])
        self.assertEqual(([m["id"] for m in d["messages"]], d["more"]), (ids[:4], False))
        d = get("limit=3&after=%d" % ids[1])
        self.assertEqual(([m["id"] for m in d["messages"]], d["more"]), (ids[2:5], True))
        self.assertEqual(len(get("limit=99999&before=x")["messages"]), 7)
        for bad in ("0", "-1", "1.5", "x", "9" * 40, "%C2%B2"):
            self.call("jan", "/api/messages/talks/" + bad, code=404)

    def test_unread_and_read_up_to(self):
        ids = [self.private(text=str(i))["message"]["id"] for i in range(3)]
        self.call("sup", "/api/messages/talks/channel", "POST", {"text": "vsem"})
        self.assertEqual(self.call("jan", "/api/messages/unread")["unread"], 4)
        self.assertEqual(self.call("eva", "/api/messages/unread")["unread"], 1)          # own messages are not unread
        read = lambda talk, mid, code=200: self.call("jan", "/api/messages/read", "POST", {"talk": talk, "id": mid}, code=code)   # noqa: E731
        self.assertEqual(read(1, ids[1])["unread"], 2)
        self.assertEqual(read(1, ids[0])["unread"], 2)                                    # it only grows
        self.assertEqual(read(1, 10 ** 9)["unread"], 1)                                   # what comes later stays unread
        self.private(text="dalsi")
        self.assertEqual(self.call("jan", "/api/messages/unread")["unread"], 2)
        self.assertEqual(self.call("jan", "/api/messages")["unread"], 2)
        for bad in (0, -1, "1", None, True, 2 ** 70):
            read(1, bad, 400)

    def test_only_the_author_deletes_and_the_place_stays(self):
        mid = self.private()["message"]["id"]
        self.call("jan", f"/api/messages/{mid}", "DELETE", code=404)
        self.call("eva", f"/api/messages/{mid}", "DELETE")
        m = self.call("jan", "/api/messages/talks/1")["messages"][0]
        self.assertEqual((m["text"], m["deleted"]), ("", True))
        self.assertEqual(self.call("jan", "/api/messages/unread")["unread"], 0)
        cid = self.call("eva", "/api/messages/talks/channel", "POST", {"text": "vsem"})["message"]["id"]
        self.call("sup", f"/api/messages/{cid}", "DELETE", code=404)
        self.assertNotIn(SECRET, str(self.q("SELECT * FROM people_messages")))

    def test_one_person_cannot_flood(self):
        for i in range(20):
            self.private(text=str(i))
        d = self.call("eva", "/api/messages/private", "POST", {"to": "jan", "text": "x"}, code=429)
        self.assertEqual(d["code"], "slow_down")
        self.assertTrue(0 < d["retry_after"] <= 61)
        self.private("jan", "eva", "ja jeste muzu")
        self.finding()
        self.call("eva", f"/api/issues/{b64(KEY)}/comments", "POST", {"text": "x"}, code=429)

    def test_who_is_told(self):
        self.private()
        self.assertEqual(self.told.pop(), (["jan"], 1, "m", 1))
        d = self.call("eva", "/api/messages/talks/channel", "POST", {"text": "@jan, @SUP. a @oper @nikdo @eva mail x@jan @jan"})
        self.assertEqual(sorted(d["mentions"]), ["jan", "oper", "sup"])
        self.assertEqual(self.told.pop()[0], ["jan", "oper", "sup"])
        self.call("eva", "/api/messages/talks/channel", "POST", {"text": "jen tak"})
        self.assertEqual(self.told.pop()[0], [])
        self.assertNotIn("tell", d)

    def test_one_insert_per_message(self):
        self.private()
        writes = []
        real = pm._write
        with mock.patch.object(pm, "_write", lambda fn: (writes.append(1), real(fn))[1]):
            self.private()
            self.call("eva", "/api/messages/talks/channel", "POST", {"text": "x"})
        self.assertEqual(len(writes), 2)

    def test_reading_uses_the_index(self):
        plan = str(self.q("EXPLAIN QUERY PLAN SELECT * FROM people_messages WHERE talk=? AND id<? ORDER BY id DESC LIMIT 50", 1, 5))
        self.assertIn("idx_people_messages", plan)
        self.assertNotIn("TEMP B-TREE", plan)


class TestDuty(Base):
    def on(self, *rows):
        conf, wrong = duty_config.parse({"url": "https://docs.google.com/spreadsheets/d/" + "a" * 30 + "/edit", "key_file": "/k.json"})
        self.assertFalse(wrong)
        from sentinel import duty
        for p in (mock.patch.object(config, "DUTY", conf), mock.patch.object(duty, "now_on", lambda: list(rows))):
            p.start()
            self.addCleanup(p.stop)

    def test_who_is_there_and_who_has_no_account(self):
        self.assertEqual(self.call("eva", "/api/messages/duty"), {"configured": False, "duty": []})
        self.on(("l1", "JN", "jan"), ("l2", "XY", ""), ("l2", "PP", "petr"), ("l1", "EM", "eva"))
        d = self.call("eva", "/api/messages/duty")["duty"]
        self.assertEqual([(x["login"], x["problem"]) for x in d], [("jan", ""), ("", "no_account"), ("", "no_account"), ("eva", "me")])
        self.assertEqual(d[1]["name"], "XY")

    def test_nobody(self):
        self.on()
        self.assertEqual(self.call("eva", "/api/messages/duty"), {"configured": True, "duty": []})


class TestFindings(Base):
    def comment(self, who, text, key=KEY, code=200):
        return self.call(who, f"/api/issues/{b64(key)}/comments", "POST", {"text": text}, code=code)

    def test_a_discussion_is_listed_for_who_takes_part(self):
        self.finding()
        self.comment("eva", "podivam se, @jan")
        self.assertEqual(self.told.pop(), (["jan"], "f:" + b64(KEY), "c", self.q("SELECT id FROM issue_comments")[0][0]))
        mine = lambda who: [t for t in self.call(who, "/api/messages")["talks"] if t["kind"] == "finding"]    # noqa: E731
        self.assertEqual([(t["talk"], t["host"], t["unread"]) for t in mine("jan")], [("f:" + b64(KEY), "web-1", 1)])
        self.assertEqual(mine("eva")[0]["unread"], 0)
        self.assertEqual(mine("sup"), [])
        state.add_issue_comment(KEY, "AI analýza (eva)", "@jan rozbor")
        self.assertEqual(mine("jan")[0]["unread"], 1)                                    # an analysis is no message
        newest = self.comment("sup", "ja taky")["id"]
        self.assertEqual(self.call("jan", "/api/messages/unread")["unread"], 2)
        self.assertEqual(self.call("jan", "/api/messages/read", "POST", {"talk": "f:" + b64(KEY), "id": newest})["unread"], 0)

    def test_who_may_not_see_the_finding_is_not_told_and_does_not_see_the_discussion(self):
        self.finding(ROOT_KEY, "root")
        d = self.comment("eva", "@jan @view @oper", ROOT_KEY)
        self.assertEqual(d["mentions"], ["jan"])
        for who in ("view", "oper"):
            self.assertEqual([t["kind"] for t in self.call(who, "/api/messages")["talks"]], ["channel"])
            self.call(who, "/api/messages/read", "POST", {"talk": "f:" + b64(ROOT_KEY), "id": 1}, code=404)
            self.call(who, f"/api/issues/{b64(ROOT_KEY)}/comments", code=404)

    def test_the_scope_of_machines_holds(self):
        self.finding()
        with mock.patch.object(config, "USER_SCOPE", {"enabled": True}):
            permissions.put("jan", ["incidents.read", "incidents.act"], ["db-*"])
            permissions.put("oper", ["incidents.read", "incidents.act"], ["web-*"])
            permissions.put("view", ["overview"], ["web-*"])
            d = self.comment("eva", "@jan @oper @view")
            self.assertEqual(d["mentions"], ["oper"])
            self.assertEqual([t for t in self.call("jan", "/api/messages")["talks"] if t["kind"] == "finding"], [])
            self.assertEqual([t["kind"] for t in self.call("oper", "/api/messages")["talks"]], ["finding", "channel"])
            self.call("jan", f"/api/issues/comments/{d['id']}", "DELETE", code=404)

    def test_deleting_a_comment(self):
        self.finding()
        cid = self.comment("oper", "moje")["id"]
        flags = lambda who: [(c["me"], c["can_delete"]) for c in self.call(who, f"/api/issues/{b64(KEY)}/comments")["comments"]]     # noqa: E731
        self.assertEqual((flags("oper"), flags("view"), flags("eva")), ([(True, True)], [(False, False)], [(False, True)]))
        self.call("view", f"/api/issues/comments/{cid}", "DELETE", code=403)
        self.call("oper", f"/api/issues/comments/{cid}", "DELETE")
        self.assertEqual(flags("eva"), [])
        self.comment("view", "nesmim", code=403)

    def test_a_namesake_from_the_directory_owns_no_comment(self):
        self.finding()
        cid = self.comment("oper", "moje")["id"]
        with mock.patch.object(config, "LDAP_ENABLED", True), mock.patch.object(config, "LDAP_OPERATORS", ["Oper"]):
            c = self.session("Oper", "operator", "ldap")
            self.assertFalse(self.call("", f"/api/issues/{b64(KEY)}/comments", client=c)["comments"][0]["me"])
            self.call("", f"/api/issues/comments/{cid}", "DELETE", client=c, code=403)

    def test_the_text_of_a_comment(self):
        self.finding()
        self.comment("eva", "x" * 4000)
        self.assertEqual(self.comment("eva", "x" * 4001, code=400)["code"], "too_long")
        self.comment("eva", "a\u202eb")
        self.assertEqual(self.call("eva", f"/api/issues/{b64(KEY)}/comments")["comments"][-1]["text"], "ab")


class TestKeeping(Base):
    def test_thirty_days(self):
        self.finding()
        self.private()
        self.call("eva", "/api/messages/talks/channel", "POST", {"text": "stara"})
        state.add_issue_comment(KEY, "eva", "stary komentar")
        self.call("jan", "/api/messages/read", "POST", {"talk": 1, "id": 1})
        self.call("jan", "/api/messages/read", "POST", {"talk": "f:" + b64(KEY), "id": 1})
        self.q("UPDATE people_messages SET created_at=datetime('now','-31 days')")
        self.q("UPDATE issue_comments SET created_at=datetime('now','-31 days')")
        new = self.private("eva", "sup", "nova")
        self.assertEqual(pm.prune(), 2)
        self.assertEqual(self.q("SELECT id, text FROM people_messages"), [(new["message"]["id"], "nova")])
        self.assertEqual(self.q("SELECT id FROM people_talks"), [(new["talk"],)])
        self.assertEqual(self.q("SELECT talk FROM people_reads"), [("f:" + KEY,)])
        self.assertEqual(self.q("SELECT COUNT(*) FROM issue_comments")[0][0], 1)          # comments keep their lifetime
        self.assertGreater(self.private()["talk"], new["talk"])                          # a number is never used again

    def test_the_nightly_job_does_it(self):
        src = open(os.path.join(os.path.dirname(pm.__file__), "chat_loops.py"), encoding="utf-8").read()
        self.assertIn("people_messages.prune()", src[src.index("def daily_cleanup_loop"):])

    def test_a_deleted_account_and_a_new_one_of_the_same_name(self):
        local_users.create("pavel", PW, "admin", "test")
        self.private("pavel", "jan", SECRET)
        self.private("jan", "pavel", "odpoved jana")
        self.call("sup", "/api/local_users/pavel", "DELETE")
        d = self.call("jan", "/api/messages/talks/1")["messages"]
        self.assertEqual([m["text"] for m in d], ["", "odpoved jana"])
        self.assertTrue(d[0]["author"].startswith("deleted-"))
        self.assertTrue([t for t in self.call("jan", "/api/messages")["talks"] if t["kind"] == "private"][0]["gone"])
        self.call("jan", "/api/messages/talks/1", "POST", {"text": "x"}, code=404)
        local_users.create("pavel", PW, "admin", "test")
        self.addCleanup(local_users.delete, "pavel")
        self.assertEqual([t for t in self.call("pavel", "/api/messages")["talks"] if t["kind"] == "private"], [])
        self.call("pavel", "/api/messages/talks/1", code=404)

    def test_a_new_local_account_does_not_get_the_messages_of_a_namesake_from_the_directory(self):
        with mock.patch.object(config, "LDAP_ENABLED", True), mock.patch.object(config, "LDAP_ADMINS", ["tomas"]):
            self.private("eva", "tomas")
        local_users.create("Tomas", PW, "admin", "test")
        local_users.create("tomas", PW, "admin", "test")
        self.addCleanup(local_users.delete, "Tomas")
        self.addCleanup(local_users.delete, "tomas")
        for name in ("tomas", "Tomas"):
            self.assertEqual([t for t in self.call(name, "/api/messages")["talks"] if t["kind"] == "private"], [])
        self.private("eva", "tomas", "jen malemu")
        self.assertEqual(self.call("Tomas", "/api/messages/unread")["unread"], 0)
        local_users.delete("Tomas")                                                      # another account by its case
        local_users.create("Tomas", PW, "admin", "test")
        self.assertEqual(self.call("tomas", "/api/messages/unread")["unread"], 1)

    def test_personal_data(self):
        self.private()
        self.call("eva", "/api/messages/talks/channel", "POST", {"text": "vsem"})
        d = self.call("sup", "/api/gdpr/export?username=eva")
        self.assertNotIn(SECRET, json.dumps(d))
        self.assertNotIn("jan", json.dumps({k: v for k, v in d["tables"].items() if k.startswith("people")}))
        self.assertEqual((d["private_messages_written"], [m["text"] for m in d["tables"]["people_messages"]]), (1, ["vsem"]))
        own = self.call("eva", "/api/messages/export")
        self.assertIn(SECRET, json.dumps(own))
        gdpr.erase("eva", by="sup")
        self.addCleanup(local_users.create, "eva", PW, "admin", "test")
        everything = str([self.q("SELECT * FROM " + t) for t in ("people_messages", "people_talks", "people_reads")])
        self.assertNotIn("eva", everything)
        self.assertNotIn(SECRET, everything)

    def test_the_sql_export_leaves_private_texts_out(self):
        self.private()
        self.call("eva", "/api/messages/talks/channel", "POST", {"text": "vsem-ve-vypisu"})
        text = self.session("sup").get("/api/export/db_backup").get_data(as_text=True)
        self.assertIn("vsem-ve-vypisu", text)
        self.assertNotIn(SECRET, text)
        self.assertEqual(self.call("eva", "/api/messages/talks/1")["messages"][0]["text"], SECRET)     # only in the copy


class TestLive(Base):
    def sock(self, user=None, key=None):
        s = self.app.sentinel_service.socketio
        c = s.test_client(self.app, headers={"X-API-Key": key}) if key else s.test_client(self.app, flask_test_client=self.session(user))
        self.assertTrue(c.is_connected())
        self.addCleanup(lambda: c.is_connected() and c.disconnect())
        c.get_received()
        return c

    def got(self, c):
        return [e["args"][0] for e in c.get_received() if e["name"] == "people_message"]

    def test_a_private_message_goes_to_its_two_people_only(self):
        socks = {u: self.sock(u) for u in ("eva", "jan", "sup", "oper", "view")}
        without = self.sock(key=state.create_api_key("bez", "admin", None, "jan"))
        phone = self.sock(key=state.create_api_key("telefon", "read", None, "jan", messages=True))
        with mock.patch.object(config, "CLIENT_API_KEY", "client~key~example"):
            client = self.sock(key="client~key~example")
        self.private()
        event = [{"talk": 1, "id": 1, "what": "new"}]
        self.assertEqual({u: self.got(c) for u, c in socks.items()}, {"eva": event, "jan": event, "sup": [], "oper": [], "view": []})
        self.assertEqual((self.got(phone), self.got(without), self.got(client)), (event, [], []))
        self.call("eva", "/api/messages/1", "DELETE")
        self.assertEqual((self.got(socks["jan"]), self.got(socks["sup"])), ([{"talk": 1, "id": 1, "what": "deleted"}], []))

    def test_nothing_is_ever_broadcast_and_no_text_is_in_an_event(self):
        self.sock("jan")
        s = self.app.sentinel_service.socketio
        with mock.patch.object(s, "emit") as emit:
            self.private()
            self.call("eva", "/api/messages/talks/channel", "POST", {"text": SECRET})
        self.assertEqual(emit.call_count, 2)
        for call in emit.call_args_list:
            self.assertIn(call.kwargs["to"], pm._online)
            self.assertNotIn(SECRET, str(call))

    def test_the_channel_and_a_finding(self):
        self.finding(ROOT_KEY, "root")
        socks = {u: self.sock(u) for u in ("jan", "sup", "oper")}
        self.call("eva", "/api/messages/talks/channel", "POST", {"text": "x"})
        self.assertEqual({u: len(self.got(c)) for u, c in socks.items()}, {"jan": 1, "sup": 1, "oper": 1})
        self.call("eva", f"/api/issues/{b64(ROOT_KEY)}/comments", "POST", {"text": "@jan @oper"})
        self.assertEqual({u: len(self.got(c)) for u, c in socks.items()}, {"jan": 1, "sup": 0, "oper": 0})

    def test_who_has_the_conversation_open(self):
        c = self.sock("jan")
        self.assertFalse(pm.sees("jan", 1))
        c.emit("people_viewing", {"talk": 1})
        self.assertTrue(pm.sees("jan", 1))
        self.assertFalse(pm.sees("jan", 2) or pm.sees("eva", 1))
        c.emit("people_viewing", {"talk": "f:" + base64.b64encode(KEY.encode()).decode()})
        self.assertTrue(pm.sees("jan", "f:" + b64(KEY)))
        for bad in (None, "x", {"talk": ["a"]}, {"talk": True}, {"talk": None}):
            c.emit("people_viewing", bad)
            self.assertFalse(pm.sees("jan", "f:" + b64(KEY)))
        c.emit("people_viewing", {"talk": "channel"})
        c.disconnect()
        self.assertFalse(pm.sees("jan", "channel"))

    def test_taking_the_right_from_a_key_closes_its_connection(self):
        c = self.sock(key=state.create_api_key("telefon", "read", None, "eva", messages=True))
        self.call("eva", f"/api/apikeys/{self.q('SELECT id FROM api_keys')[0][0]}/messages", "PUT", {"on": False})
        self.assertFalse(c.is_connected())


class TestTheAiNeverReadsThem(Base):
    MAY = {"state_base.py", "people_messages.py", "people_notify.py", "gdpr.py", "chat_loops.py", "local_users.py", "auth.py", "scope_policy.py",
           os.path.join("routes", "messages.py"), os.path.join("routes", "issues_core.py"), os.path.join("routes", "main.py"), os.path.join("routes", "export.py")}

    def test_no_other_module_touches_the_tables(self):
        root, found = os.path.dirname(pm.__file__), set()
        for folder, _dirs, files in os.walk(root):
            for f in files:
                if f.endswith(".py"):
                    path = os.path.join(folder, f)
                    if re.search(r"people_(messages|talks|reads)", open(path, encoding="utf-8").read()):
                        found.add(os.path.relpath(path, root))
        self.assertEqual(found - self.MAY, set())
        # the loop of the AI digest shares a module with the nightly job: only the deleting is there
        loops = open(os.path.join(root, "chat_loops.py"), encoding="utf-8").read()
        self.assertEqual(set(re.findall(r"people_messages\.(\w+)", loops)), {"prune", "KEEP_DAYS"})

    def test_a_secret_is_nowhere_else(self):
        """Not in findings, telemetry, settings, the audit or what the AI is given."""
        self.finding()
        with self.assertLogs(level="DEBUG") as logs:
            import logging
            logging.getLogger("test").debug("start")
            self.private()
            self.call("eva", "/api/messages/talks/channel", "POST", {"text": SECRET + " @jan"})
            self.call("jan", "/api/messages")
            pm.prune()
        self.assertNotIn(SECRET, "\n".join(logs.output))
        for (t,) in self.q("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
            if t != "people_messages":
                self.assertNotIn(SECRET, str(self.q(f'SELECT * FROM "{t}"')), t)
        from sentinel import chat_context, issue_timeline, overview
        svc = self.app.sentinel_service
        with self.app.test_request_context():
            texts = [json.dumps(issue_timeline.data(KEY), default=str)]
        for name in dir(chat_context.ContextMixin):
            if "context" in name and callable(getattr(svc, name, None)):
                for args in ((), ("tajemstvi",), ("tajemstvi", "eva")):
                    try:
                        texts.append(str(getattr(svc, name)(*args)))
                        break
                    except Exception:                      # noqa: BLE001 - another signature, or needs a running model
                        continue
        self.assertGreater(len(texts), 1)
        self.assertNotIn(SECRET, "\n".join(texts))
        self.assertTrue(overview)


if __name__ == "__main__":
    unittest.main()
