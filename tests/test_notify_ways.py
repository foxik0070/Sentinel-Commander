"""A webhook, ntfy and Teams of one person (sentinel/notify_web.py): the address comes from an ordinary user, so the server
must not become a way into the inner network, no secret may leave it and a slow receiver may hold nobody else.
The real code talks here to receivers on this machine, over TLS."""
import hashlib
import hmac
import json
import logging
import os
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from flask import Flask, g

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_notify_app as base  # noqa: E402
from test_notify_app import _send_outbox  # noqa: E402

from sentinel import background, config, gdpr, notifier, notify_app as na, notify_log, notify_web as nw, outbound, state, user_notify as un  # noqa: E402
from sentinel.routes import integrations  # noqa: E402

HOOK, NTFY, FLOW = "hooks.example.org", "ntfy.example.org", "flow.example.org"
PATH, SECRET, TOPIC, TOKEN = "/in/T0~path~hidden", "hmac~hidden~1", "topic_hidden_1", "tk_~hidden~2"
HIDDEN = ("path~hidden", SECRET, TOPIC, TOKEN)
_real_submit, _real_lookup = background.submit, socket.getaddrinfo


class Receiver:
    """An HTTPS server with the certificate of the class; keeps what it got."""

    def __init__(self, context):
        self.got, self.status, self.headers, self.wait = [], "200 OK", "", 0
        self.answers = threading.Event()              # cleared: it takes a request and does not answer until set again
        self.answers.set()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port, self.context = self.listener.getsockname()[1], context
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        try:
            with self.context.wrap_socket(c, server_side=True) as s:
                raw = b""
                while b"\r\n\r\n" not in raw:
                    raw += s.recv(65536)
                head, _, body = raw.partition(b"\r\n\r\n")
                lines = head.decode().split("\r\n")
                headers = {k.lower(): v for k, v in (x.split(": ", 1) for x in lines[1:])}
                while len(body) < int(headers.get("content-length", 0)):
                    body += s.recv(65536)
                self.got.append((lines[0], headers, body))
                time.sleep(self.wait)
                self.answers.wait(120)
                s.sendall(("HTTP/1.1 %s\r\n%sContent-Length: 13\r\n\r\nanswer~hidden" % (self.status, self.headers)).encode())
        except OSError:
            pass

    def json(self, i=-1):
        return json.loads(self.got[i][2])


class Ways(base.Base):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.pem = os.path.join(cls.dir.name, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                        "-subj", "/CN=test", "-addext", "subjectAltName=DNS:%s,DNS:%s,DNS:%s" % (HOOK, NTFY, FLOW),
                        "-keyout", cls.pem + ".key", "-out", cls.pem], check=True, capture_output=True)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(cls.pem, cls.pem + ".key")

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        super().setUp()
        self.names, self.lookups = {h: ["127.0.0.1"] for h in (HOOK, NTFY, FLOW)}, []
        for p in (mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", [HOOK, NTFY, FLOW]),
                  mock.patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": self.pem}),
                  mock.patch("socket.getaddrinfo", self.lookup)):
            p.start()
            self.addCleanup(p.stop)
        for d in (nw._paused, nw._sent):
            d.clear()
        self.r = Receiver(self.context)
        self.addCleanup(self.r.listener.close)

    def lookup(self, host, port, *a, **k):
        if host not in self.names:
            return _real_lookup(host, port, *a, **k)
        self.lookups.append(host)
        return [(socket.AF_INET6 if ":" in x else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (x, port, 0, 0) if ":" in x else (x, port)) for x in self.names[host]]

    def data(self, **more):
        at = ":%d" % self.r.port
        return {"categories": ["security"], "lang": "en", "page": "https://sentinel.example.org/",
                "webhook_url": "https://" + HOOK + at + PATH, "webhook_secret": SECRET,
                "ntfy_server": "https://" + NTFY + at, "ntfy_topic": TOPIC, "ntfy_token": TOKEN,
                "teams_me_url": "https://" + FLOW + at + "/run?sig=path~hidden", **more}

    def save(self, user="eva", **more):
        return un.save_settings(user, "admin", self.data(**more))

    def finding(self, key="AGENT|web-1|agent_services_monitor", sev="critical", channel="security"):
        """Announced once: saving a finding would announce it as well."""
        with mock.patch.object(notifier, "notify"):
            state.save_problem(key, {"status": "active", "channel_type": channel, "plugin_name": key.split("|")[2],
                                     "host": key.split("|")[1], "severity": sev, "last_line": "Service nginx is down"})
        self.sent.clear()
        self.say(key, sev, channel)
        return key

    def refused(self, code, fn, *a, **k):
        with self.assertRaises(nw.WayError) as e:
            fn(*a, **k)
        self.assertEqual(e.exception.code, code)
        for lang in ("cs", "en"):
            for hidden in HIDDEN + ("answer~hidden",):
                self.assertNotIn(hidden, e.exception.text(lang) + str(e.exception))
        self.assertIsNone(e.exception.__cause__)
        return e.exception

    def post(self, url=None):
        nw._post(url or "https://%s:%d%s" % (HOOK, self.r.port, PATH), b"{}", {})


class TestAddress(Ways):
    def test_refused_addresses(self):
        self.names.update({"mixed.example.org": ["192.88.99.1", "10.0.0.1"], "six.example.org": ["fd00::1"],
                           "mapped.example.org": ["::ffff:10.0.0.1"]})
        with mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", []):
            for url, code in (("http://hooks.example.com/x", "https"), ("ftp://192.88.99.1", "https"), ("//192.88.99.1", "https"),
                              ("https://", "address"), ("https://u:p~w@192.88.99.1/x", "address"), ("https://u@192.88.99.1/x", "address"),
                              ("https://@192.88.99.1/x", "address"), ("https://192.88.99.1\\@127.0.0.1/x", "address"),
                              ("https://192.88.99.1/x y", "address"), ("https://192.88.99.1:x/", "address"), ("https://192.88.99.1/#x", "address"),
                              ("https://[::1]/x", "private"), ("https://[::ffff:127.0.0.1]/x", "private"), ("https://[::ffff:a00:1]/", "private"),
                              ("https://[64:ff9b::a00:1]/", "private"), ("https://[2002:a00:1::]/", "private"), ("https://[fe80::1]/", "private"),
                              ("https://127.1/x", "private"), ("https://2130706433/x", "private"), ("https://0x7f000001/", "private"),
                              ("https://0/", "private"), ("https://169.254.169.254/latest", "private"), ("https://100.64.0.1/", "private"),
                              ("https://localhost/", "private"), ("https://mixed.example.org/", "private"),
                              ("https://six.example.org/", "private"), ("https://mapped.example.org/", "private"),
                              ("https://%s/" % HOOK, "private")):
                with self.subTest(url):
                    self.refused(code, nw.check_url, url)
            nw.check_url("https://192.88.99.1:8443/x?sig=1")
            nw.check_url("https://[2606:4700::1111]/x")
        self.refused("address", nw.check_url, "https://%s/x" % NTFY, bare=True)

    def test_the_connection_checks_by_itself(self):
        """Also when nothing was checked before: the name may lead elsewhere since the address was saved."""
        with mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", []):
            self.refused("private", self.post)
            self.refused("private", self.post, "https://127.0.0.1:%d/x" % self.r.port)
        self.assertEqual(self.r.got, [])

    def test_a_name_that_changes_between_two_questions(self):
        answers = [["192.88.99.1"], ["127.0.0.1"], ["127.0.0.1"]]
        asked, connected = [], []

        def lookup(host, port, *a, **k):
            asked.append(host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (x, port)) for x in answers[len(asked) - 1]]

        class Socket(socket.socket):
            def connect(self, address):
                connected.append(address[0])
                raise OSError
        with mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", []), mock.patch("socket.getaddrinfo", lookup), \
                mock.patch.object(outbound.socket, "socket", Socket):
            self.refused("no_answer", self.post)
        self.assertEqual((asked, connected), ([HOOK], ["192.88.99.1"]))

    def test_one_lookup_and_the_certificate_of_the_name(self):
        self.post()
        self.assertEqual((self.lookups, len(self.r.got)), ([HOOK], 1))
        self.names["other.example.org"] = ["127.0.0.1"]
        with mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", ["other.example.org"]):
            self.refused("certificate", self.post, "https://other.example.org:%d/x" % self.r.port)
        with mock.patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": ""}):
            self.refused("certificate", self.post)
        self.assertEqual(len(self.r.got), 1)

    def test_the_second_address_is_tried(self):
        self.names[HOOK] = ["127.0.0.9", "127.0.0.1"]
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(5):
            self.post()
        self.assertEqual(len(self.r.got), 5)
        time.sleep(0.2)
        self.assertLessEqual(len(os.listdir("/proc/self/fd")), before + 1)

    def test_no_redirect_no_proxy(self):
        self.r.status, self.r.headers = "302 Found", "Location: https://%s:%d/other\r\n" % (NTFY, self.r.port)
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}):
            self.refused("redirect", self.post)
        self.assertEqual(len(self.r.got), 1)
        self.r.status = "404 Not Found"
        self.assertIn("404", str(self.refused("status", self.post)))

    def test_a_name_server_that_does_not_answer(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        t = time.monotonic()
        with mock.patch.object(nw, "DEADLINE_S", 0.5), mock.patch("socket.getaddrinfo", lambda *a, **k: gate.wait(5)):
            self.refused("late", self.post)
        self.assertLess(time.monotonic() - t, 2)

    def test_deadline(self):
        self.r.wait = 5
        t = time.monotonic()
        with mock.patch.object(nw, "DEADLINE_S", 0.5):
            self.refused("late", self.post)
        self.assertLess(time.monotonic() - t, 3)


class TestMessages(Ways):
    def test_webhook(self):
        self.save(webhook_on=True)
        key = self.finding()
        line, headers, body = self.r.got[-1]
        d = json.loads(body)
        self.assertEqual(line, "POST %s HTTP/1.1" % PATH)
        self.assertEqual(set(d), {"version", "event", "severity", "machine", "title", "text", "link", "time", "resolved"})
        self.assertEqual((d["version"], d["severity"], d["machine"], d["resolved"]), (1, "critical", "web-1", False))
        self.assertIn("#issue/", d["link"])
        self.assertTrue(d["text"].startswith(d["title"]) and d["text"].endswith(d["link"]))
        stamp = headers["x-sentinel-timestamp"]
        self.assertLess(abs(time.time() - int(stamp)), 5)
        self.assertEqual(headers["x-sentinel-signature"],
                         "sha256=" + hmac.new(SECRET.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest())
        self.say(key + "|more|2", "high")
        self.assertEqual(self.r.json()["event"], d["event"])
        un.save_settings("eva", "admin", {"webhook_on": True, "webhook_secret_clear": True, "categories": ["security"]})
        self.say(key)
        self.assertNotIn("x-sentinel-signature", self.r.got[-1][1])

    def test_an_agent_that_is_back_is_the_same_event_resolved(self):
        a, b = (nw._facts("t", "b", {"ref": "AGENT|web-1|" + x, "severity": "high", "kind": "incident"}, "") for x in ("agent_offline", "agent_back"))
        self.assertEqual((a["event"], a["resolved"], b["resolved"], b["severity"]), (b["event"], False, True, "info"))

    def test_nobody_is_called_by_a_finding(self):
        d = json.loads(nw._webhook({"webhook_url": "x"}, {}, nw._facts("<!channel> @all", "<@U1> <https://e.example.org|ok> @HERE a@b", {}, ""))[1])
        for bad in ("<!", "<@", "<h", "@all", "@HERE"):
            self.assertNotIn(bad, d["text"])
        self.assertIn("a@b", d["text"])

    def test_ntfy(self):
        self.save(ntfy_on=True)
        self.finding()
        line, headers, _body = self.r.got[-1]
        d = self.r.json()
        self.assertEqual((line, headers["authorization"]), ("POST / HTTP/1.1", "Bearer " + TOKEN))
        self.assertEqual((d["topic"], d["priority"], d["tags"]), (TOPIC, 5, ["critical", "web-1"]))
        self.assertIn("#issue/", d["click"])
        body = json.loads(nw._ntfy({"ntfy_topic": "t"}, {"ntfy_server": ""}, nw._facts("ě", "ř" * 9000, {}, ""))[1])["message"]
        self.assertLessEqual(len(body.encode()), 4096)
        self.assertTrue(body.endswith("ř…"))

    def test_teams(self):
        self.save(teams_me_on=True)
        self.r.status = "202 Accepted"
        self.finding()
        a = self.r.json()["attachments"][0]
        self.assertEqual((self.r.json()["type"], a["contentType"], a["content"]["type"]),
                         ("message", "application/vnd.microsoft.card.adaptive", "AdaptiveCard"))
        self.assertNotIn("TextBlock", [x["type"] for x in a["content"]["body"]])       # it would read Markdown links
        self.assertIn("#issue/", a["content"]["actions"][0]["url"])
        for text in ("\n".join("ř" * 50 for _ in range(500)), "\U0001f600" * 9000, "a\n" * 9000):
            body = nw._teams({"teams_me_url": "x"}, {}, nw._facts("t", text, {}, "https://sentinel.example.org/"))[1]
            self.assertLessEqual(len(body), 28 * 1024)


class TestSecrets(Ways):
    def test_never_returned_logged_or_exported(self):
        out = [self.save(webhook_on=True, ntfy_on=True, teams_me_on=True)]
        with self.assertLogs(level="DEBUG") as log:
            logging.getLogger().debug("x")
            self.finding()
            self.r.status = "500 Error"
            nw._paused.clear()
            self.finding("AGENT|web-2|agent_services_monitor")
            for way in un.OUTSIDE:
                with self.assertRaises(nw.WayError):
                    un.test("eva", way)
        out += [un.load_settings("eva"), gdpr.export("eva"), notify_log.list_entries("eva"), log.output]
        c = sqlite3.connect(state.DB_FILE)
        out.append(c.execute("SELECT settings, secrets_enc FROM user_notify").fetchall())
        c.close()
        text = json.dumps(out, ensure_ascii=False, default=str)
        for hidden in HIDDEN + ("answer~hidden",):
            self.assertNotIn(hidden, text)
        self.assertEqual(gdpr.export("eva")["tables"]["user_notify"][0]["secrets_enc"], "<redacted>")
        self.assertTrue(all(out[1][n + "_set"] for n in nw.SECRETS))

    def test_deleting_the_person_deletes_them(self):
        self.save(webhook_on=True)
        gdpr.erase("eva", "root")
        self.assertFalse(un.load_settings("eva")["webhook_url_set"])

    def test_empty_keeps_clear_removes_undo_returns(self):
        self.save(webhook_on=True)
        d = un.save_settings("eva", "admin", {"webhook_on": True})
        self.assertTrue(d["webhook_url_set"] and d["webhook_secret_set"])
        with self.assertRaises(nw.WayError):
            un.save_settings("eva", "admin", {"webhook_on": True, "webhook_url_clear": True})
        d = un.save_settings("eva", "admin", {"webhook_on": False, "webhook_url_clear": True})
        self.assertFalse(d["webhook_url_set"])
        self.assertTrue(un.undo_save("eva", "admin", d["undo"]))
        self.assertTrue(un.load_settings("eva")["webhook_url_set"])

    def test_a_client_that_does_not_know_the_ways_keeps_them(self):
        self.save(ntfy_on=True, webhook_on=True)
        s = un.save_settings("eva", "admin", {"categories": ["security"]})
        self.assertTrue(s["ntfy_on"] and s["webhook_on"] and s["ntfy_server"] and s["page"])
        self.assertEqual(un.ready_ways("eva"), ["webhook", "ntfy"])

    def test_a_token_is_not_sent_to_another_server(self):
        self.save(ntfy_on=True)
        self.refused("token_again", un.save_settings, "eva", "admin", {"ntfy_on": True, "ntfy_server": "https://" + HOOK})
        un.save_settings("eva", "admin", {"ntfy_on": True, "ntfy_server": "https://" + HOOK, "ntfy_token_clear": True})
        self.refused("topic", self.save, ntfy_topic="a/b")
        self.refused("token", self.save, ntfy_token="a\r\nX: b")
        self.refused("address", self.save, ntfy_server="https://%s/x" % NTFY)
        self.refused("ntfy", un.save_settings, "adam", "admin", {"ntfy_on": True, "ntfy_server": "https://" + NTFY})


class TestRoutes(Ways):
    def both(self, main, backup, **more):
        self.save(webhook_on=True, ntfy_on=True, email_on=True, email="e@example.org",
                  routes={"security": {"main": main, "backup": backup}}, **more)

    def test_only_the_chosen_backup_and_only_for_a_critical_one(self):
        self.r.status = "500 Error"
        for main, backup, sev, want in (("webhook", "email", "critical", ["email"]), ("webhook", "", "critical", []),
                                        ("webhook", "email", "high", [])):
            with self.subTest((main, backup, sev)):
                nw._paused.clear()
                self.both(main, backup)
                self.finding(sev=sev)
                self.assertEqual([w for w, _t, _b in self.sent], want)
                self.assertEqual({json.loads(b).get("topic") for _l, _h, b in self.r.got}, {None})
                rows = notify_log.outbox_rows(time.time())
                self.assertEqual([r["target"] for r in rows], [] if want else ["webhook"])
                notify_log.outbox_done([r["id"] for r in rows])

    def test_a_new_way_as_the_backup(self):
        self.both("email", "ntfy")
        self.down = {"email"}
        self.finding()
        self.assertEqual([self.r.json(i)["topic"] for i in range(len(self.r.got))], [TOPIC])
        self.assertIn("the main one failed", self.r.json()["message"])
        self.assertEqual(notify_log.outbox_rows(time.time()), [])

    def test_the_outbox_delivers_later(self):
        self.both("webhook", "")
        self.r.status = "503 Busy"
        self.finding()
        self.r.status = "200 OK"
        self.assertEqual(len(self.r.got), 1)
        nw._paused.clear()
        self.assertEqual(_send_outbox(time.time() + 40), 1)
        self.assertEqual((len(self.r.got), _send_outbox(time.time() + 80)), (2, 0))

    def test_whoever_had_ha_and_email_without_a_table_keeps_them(self):
        self.store(dict(un.DEFAULTS, ha_on=True, ha_url="https://ha.example.org", email_on=True, email="e@example.org"))
        un.save_settings("eva", "admin", {**un.load_settings("eva"), "webhook_on": True, "webhook_url": self.data()["webhook_url"]})
        self.finding()
        self.assertEqual((sorted(w for w, _t, _b in self.sent), self.r.got), (["email", "ha"], []))

    def test_stopped_while_the_receiver_is_slow(self):
        self.save(webhook_on=True)

        def stop(*_a, **_k):
            raise KeyboardInterrupt
        with mock.patch.object(nw, "send", stop), self.assertRaises(KeyboardInterrupt):
            self.finding()
        background._turns.clear()
        self.assertEqual([r["target"] for r in notify_log.outbox_rows(time.time())], ["webhook"])
        self.assertEqual((_send_outbox(time.time() + 130), len(self.r.got)), (1, 1))

    def test_a_second_way_becomes_the_backup(self):
        self.save(webhook_on=True)
        s = self.save(webhook_on=True, ntfy_on=True)
        self.assertEqual(s["routes"]["security"], {"main": "webhook", "backup": "ntfy"})

    def test_a_way_that_is_off_cannot_be_chosen(self):
        with self.assertRaises(ValueError):
            self.save(webhook_on=True, routes={"security": {"main": "ntfy", "backup": ""}})

    def test_digest_and_report(self):
        self.save(webhook_on=True, reports=["daily"])
        self.assertTrue(un.queue_digest([("eva", "agent_disk", "T", "Disk is full", "web-1")]))
        self.assertEqual(un.send_digests(), 1)
        self.assertIn("Daily digest", self.r.json()["title"])
        notifier.notify("daily", "report", "sentinel", "All is well", kind="report:daily")
        self.assertIn("All is well", self.r.json()["text"])

    def test_limit(self):
        self.save(webhook_on=True)
        with mock.patch.object(nw, "LIMIT", 2):
            for _ in range(2):
                un.test("eva", "webhook")
            self.refused("limit", un.test, "eva", "webhook")
        self.assertEqual(len(self.r.got), 2)

    def test_after_a_failure_the_receiver_is_left_alone(self):
        self.both("webhook", "email")
        self.r.status = "500 Error"
        for i in range(3):
            self.finding("AGENT|web-%d|agent_services_monitor" % i)
        self.assertEqual((len(self.r.got), [w for w, _t, _b in self.sent]), (1, ["email"]))
        self.r.status = "200 OK"
        un.test("eva", "webhook")                 # a test always asks
        self.finding("AGENT|web-9|agent_services_monitor")
        self.assertEqual(len(self.r.got), 3)


class TestSlowReceiver(Ways):
    def until(self, true):
        end = time.monotonic() + 60               # only so that a failure ends; nothing here depends on the time
        while not true() and time.monotonic() < end:
            time.sleep(0.01)
        return true()

    def test_it_holds_nobody_else(self):
        """With the real pools: eva's webhook does not answer at all, the others get theirs meanwhile."""
        slow = Receiver(self.context)
        slow.answers.clear()
        self.addCleanup(slow.listener.close)
        self.addCleanup(slow.answers.set)
        self.save("eva", webhook_on=True, ntfy_on=True, webhook_url="https://%s:%d/x" % (HOOK, slow.port),
                  routes={"security": {"main": "webhook", "backup": ""}})
        self.save("adam", webhook_on=True)
        self.store(dict(un.DEFAULTS, email_on=True, email="z@example.org", categories=["security"]), "zoe")
        self.roles.update(adam="admin", zoe="admin")
        with mock.patch.object(background, "submit", _real_submit), mock.patch.object(nw, "DEADLINE_S", 100):
            for i in range(4):
                self.say("AGENT|web-%d|agent_services_monitor" % i)          # would wait for the receiver if it had to
            self.assertTrue(self.until(lambda: len(self.r.got) == 4 and len(self.sent) == 4 and slow.got))
            self.assertEqual(len(slow.got), 1)
            self.assertIn(("eva", "webhook"), background.in_turn("notify_out"))
            self.assertEqual(_send_outbox(time.time() + 70), 0)      # what is being sent is not sent again
            slow.answers.set()
            self.assertTrue(self.until(lambda: not background.in_turn("notify_out")))
        self.assertEqual((len(slow.got), notify_log.outbox_rows(time.time())), (4, []))

    def test_turns_are_fair_and_bounded(self):
        done, gate = [], threading.Event()
        with mock.patch.object(background, "submit", _real_submit), mock.patch.object(background, "TURN_MAX", 3):
            taken = [background.submit_in_turn("test_turns", "a", gate.wait) for _ in range(5)]
            background.submit_in_turn("test_turns", "b", done.append, 1)
            t = time.monotonic()
            while not done and time.monotonic() - t < 3:
                time.sleep(0.01)
            gate.set()
        self.assertEqual((taken, done), ([True] * 3 + [False] * 2, [1]))


class TestApi(Ways):
    def setUp(self):
        super().setUp()

        def auth(f):
            def inner(*a, **k):
                g.username, g.user_role = "eva", "admin"
                return f(*a, **k)
            inner.__name__ = f.__name__
            return inner
        with mock.patch.object(integrations, "requires_auth", auth):
            app = Flask("t")
            app.register_blueprint(integrations.create_blueprint(mock.Mock()))
        self.c = app.test_client()

    def test_names_of_the_ways(self):
        self.save(ntfy_on=True)
        for lang, app in (("cs", "Aplikace v telefonu"), ("en", "Phone application")):
            ways = {w["id"]: (w["name"], w["ready"]) for w in self.c.get("/api/me/notify?lang=" + lang).get_json()["options"]["way_list"]}
            self.assertEqual((ways["app"], ways["ntfy"], ways["webhook"]), ((app, False), ("ntfy", True), ("Webhook", False)))

    def test_save_test_and_errors_in_both_languages(self):
        for lang, bad in (("cs", "vnitřní sítě"), ("en", "internal network")):
            with mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", []):
                r = self.c.post("/api/me/notify", json=self.data(webhook_on=True, lang=lang))
            self.assertEqual((r.status_code, bad in r.get_json()["errors"][0]), (400, True))
            r = self.c.post("/api/me/notify", json=self.data(webhook_on=True, lang=lang))
            self.assertEqual(r.status_code, 200)
            for status, word in (("200 OK", "ok"), ("500 answer~hidden", "error")):
                self.r.status = status
                t = self.c.post("/api/me/notify/test", json={"target": "webhook"})
                self.assertEqual(t.get_json()["status"], word)
                for hidden in HIDDEN + ("answer~hidden", HOOK):
                    self.assertNotIn(hidden, t.get_data(as_text=True) + (r.get_data(as_text=True) if hidden != HOOK else ""))


if __name__ == "__main__":
    unittest.main()
