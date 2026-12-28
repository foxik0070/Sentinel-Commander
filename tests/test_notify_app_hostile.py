"""The phone application against a service that is slow, down, lying or just unlucky, and against Sentinel being stopped."""
import json
import os
import socket
import sqlite3
import sys
import threading
import time
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (_ROOT, os.path.dirname(os.path.abspath(__file__))):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import pytest  # noqa: E402

pytest.importorskip("nacl")
import notify_service as ns  # noqa: E402
from flask import Flask, g  # noqa: E402
import test_notify_app as base  # noqa: E402
from test_notify_app import SETTINGS, _send_outbox, _tick  # noqa: E402

from sentinel import background, notifier, notify_app as na, notify_log, permissions, state, user_notify as un  # noqa: E402
from sentinel.routes import system_tools  # noqa: E402


class Raw:
    """A service on a bare socket: answer(connection) for every request."""

    def __init__(self, answer):
        self.answer, self.requests = answer, 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.url = "http://127.0.0.1:%d" % self.listener.getsockname()[1]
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
            c.recv(65536)
            self.requests += 1
            self.answer(c)
        except OSError:
            pass
        finally:
            c.close()


def says(text, status="200 OK"):
    raw = text.encode()
    return lambda c: c.sendall(b"HTTP/1.1 %s\r\nContent-Length: %d\r\n\r\n" % (status.encode(), len(raw)) + raw)


def drips(first):
    def answer(c):
        c.sendall(first)
        for _ in range(100):
            c.sendall(b"a")
            time.sleep(0.1)
    return answer


class Case(base.Base):
    def point(self, answer):
        raw = Raw(answer)
        self.addCleanup(raw.listener.close)
        na._conf()["url"] = raw.url
        return raw

    def fails(self, fn, *a):
        with self.assertRaises(na.ServiceError) as e:
            fn(*a)
        return e.exception.code

    def count(self, sql):
        return na._db(lambda c: c.execute(sql).fetchone()[0])

    def close_quietly(self, key):
        """Closed without telling anybody, so that only the regular look finds it."""
        c = state._get_conn()
        with c:
            c.execute("UPDATE problems SET status='resolved' WHERE key=?", (key,))
        c.close()


class TestSlow(Case):
    def test_a_dripping_answer_ends_at_the_deadline(self):
        for first in (b"", b"HTTP/1.1 200 OK\r\nX: ", b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"):
            na._health.update(since=None)
            self.point(drips(first))
            t = time.monotonic()
            with mock.patch.object(na, "DEADLINE_S", 0.5, create=True):
                self.assertEqual(self.fails(na._call, "GET", "/v1/devices"), "no_answer")
            self.assertLess(time.monotonic() - t, 3, first)
            self.assertIn("does not finish", na._health["error"])

    def test_the_greeting_of_tls_as_well(self):
        raw = self.point(drips(b"\x16\x03\x03\x40\x00"))
        na._conf()["url"] = raw.url.replace("http:", "https:")
        t = time.monotonic()
        with mock.patch.object(na, "DEADLINE_S", 0.5, create=True):
            self.fails(na._call, "GET", "/v1/devices")
        self.assertLess(time.monotonic() - t, 3)

    def test_known_to_be_down_fails_at_once_until_a_probe_succeeds(self):
        self.store()
        phone = self.phone()
        self.service.status = 503
        self.finding()
        asked = len(self.service.calls)
        self.finding("AGENT|web-2|agent_services_monitor")
        self.assertEqual(len(self.service.calls), asked, "not asked again")
        self.assertEqual([w for w, _t, _b in self.sent], ["email"])
        self.service.status = None
        _tick(time.time() + 61)
        self.assertIsNone(na._health["since"])
        self.finding("AGENT|web-3|agent_services_monitor")
        self.assertEqual([c["host"] for _h, c in phone.read()], ["web-3"])

    def test_the_common_thread_only_starts_the_work(self):
        self.phone()
        with mock.patch.object(background, "submit") as submit, mock.patch.object(na, "_call") as call:
            _tick(time.time())
            _tick(time.time())
        self.assertEqual((submit.call_count, call.call_count), (1, 0), "and not twice at the same time")
        self.assertEqual(submit.call_args.args[0], "notify_app")
        submit.call_args.args[1](*submit.call_args.args[2:])
        self.assertIn(("POST", "/v1/alive"), self.service.calls)
        self.assertEqual(background.LIMITS["notify_app"], 1)

    def test_too_many_requests_for_long_is_a_failure(self):
        self.service.status = 429
        now = time.time()
        for at, down in ((0, False), (60, False), (121, True)):
            with mock.patch.object(na.time, "time", lambda: now + at):
                self.assertEqual(self.fails(na._call, "GET", "/v1/devices"), "slow_down")
            self.assertIs(bool(na._health["since"]), down, at)


class TestNonsense(Case):
    def test_answers_that_are_not_an_object(self):
        for text in ("[" * 100000, "[1]", "7", "x"):
            na._health.update(since=None)
            self.point(says(text))
            self.assertEqual(self.fails(na._call, "GET", "/v1/devices"), "no_answer", text[:5])
            self.assertTrue(na._health["since"])

    def test_an_answer_without_devices_deletes_no_phone(self):
        self.phone()
        for text in ("{}", '{"devices": null}', '{"devices": {}}'):
            self.point(says(text))
            self.fails(na.refresh_devices, time.time())
        self.assertEqual(len(na._phones()), 1)

    def test_pairing(self):
        for expires in ('"abc"', "[1]", "1e999", "null"):
            na._pair = None
            na._spare.clear() if hasattr(na, "_spare") else None
            self.point(says('{"devices": [], "code": "x", "expires": %s}' % expires))
            self.assertGreater(na.pair_start("eva")["left"], 590)
        for code in ("null", '""', '"%s"' % ("x" * 5000), '"a&k=b"'):
            na._pair = None
            na._spare.clear()
            self.point(says('{"devices": [], "code": %s}' % code))
            self.assertEqual(self.fails(na.pair_start, "eva"), "no_answer")

    def test_a_name_that_is_no_text(self):
        for name in ("\ud800x", None, ["a"], 5):
            uri = na.pair_start("eva")["uri"]
            phone = ns.Phone(self.service, uri)
            self.service.devices[phone.id]["name"] = name
            na.pair_state("eva")
            self.assertTrue(na.pair_finish("eva", phone.id, True))

    def test_results(self):
        self.store()
        self.phone()
        self.point(says('{"results": [{"ok": true, "id": [1]}, {"ok": true, "id": {}}]}'))
        with self.assertRaises(RuntimeError):
            na.send("eva", "t", "b")



class TestPairingLimits(Case):
    def test_the_service_is_asked_every_few_seconds_at_most(self):
        na.pair_start("eva")
        self.service.calls.clear()
        for _ in range(20):
            self.assertEqual(na.pair_state("eva")["state"], "waiting")
        self.assertEqual(len(self.service.calls), 1)

    def test_an_unused_code_is_offered_again(self):
        first = na.pair_start("eva")["uri"]
        for _ in range(9):
            na.pair_cancel("eva")
            self.assertEqual(na.pair_start("eva")["uri"], first)
        na.pair_cancel("eva")
        self.assertNotEqual(na.pair_start("jan")["uri"], first, "another person gets another one")
        self.assertEqual(self.service.calls.count(("POST", "/v1/pairings")), 2)

    def test_a_used_code_is_not_offered_again(self):
        first = na.pair_start("eva")["uri"]
        ns.Phone(self.service, first)
        na.pair_cancel("eva")
        self.assertNotEqual(na.pair_start("eva")["uri"], first)
        self.assertEqual(self.service.devices, {}, "nobody compared that phone")

    def test_an_old_code_is_not_offered_again(self):
        first = na.pair_start("eva")["uri"]
        na._pair["until"] = time.monotonic() + 60
        na.pair_cancel("eva")
        self.assertNotEqual(na.pair_start("eva")["uri"], first)

    def test_another_service_gets_no_old_code(self):
        first = na.pair_start("eva")["uri"]
        na.pair_cancel("eva")
        other = ns.Service()
        self.addCleanup(other.close)
        na.save({"on": True, "url": other.url, "source_key": ns.KEY})
        self.assertNotEqual(na.pair_start("eva")["uri"], first)

    def test_ten_phones_of_one_person(self):
        for i in range(10):
            self.phone(name=str(i))
        self.assertEqual(self.fails(na.pair_start, "eva"), "phones_many")
        self.phone("jan")

    def test_a_phone_of_somebody_else_cannot_be_taken_over(self):
        jan = self.phone("jan")
        na.pair_start("eva")
        na._pair["before"] = set()                        # a service that hid the phone from the first list
        self.service.devices[jan.id].update(state="pending", pairing=na._pair["pairing"])
        self.assertEqual(na.pair_state("eva")["state"], "waiting")
        na._pair["device"] = {"id": jan.id, "name": "x", "public_key": "AA", "fingerprint": ""}
        with self.assertRaises(sqlite3.IntegrityError):
            na.pair_finish("eva", jan.id, True)
        self.assertEqual([p["username"] for p in na._phones()], ["jan"])


class TestStopped(Case):
    """Sentinel stopped, or the service lost, at the worst moment."""

    def test_a_failed_message_leaves_no_second_backup(self):
        self.store()
        self.phone()
        with mock.patch.object(na, "_post", side_effect=na.ServiceError("no_answer")):
            self.finding()
        self.assertEqual([w for w, _t, _b in self.sent], ["email"])
        self.assertEqual(notify_log.outbox_rows(time.time()), [])

    def test_only_the_answer_was_lost(self):
        self.store()
        phone = self.phone()
        real = na._post

        def post(messages):
            real(messages)
            raise na.ServiceError("no_answer")
        with mock.patch.object(na, "_post", post):
            key = self.finding()
        self.assertEqual([w for w, _t, _b in self.sent], ["email"])
        self.say(key)
        self.assertEqual(len(phone.read()), 1, "the second attempt replaces the first")

    def lost(self, fn, *a, **k):
        self.service.lose = True
        fn(*a, **k)
        self.service.lose = False
        na._health.update(since=None)                     # the probe found it working again

    def test_a_message_whose_answer_was_lost_is_shown_once(self):
        self.store(dict(SETTINGS, routes={"security": {"main": "app", "backup": ""}}))
        phone = self.phone()
        self.lost(self.finding)
        self.assertEqual(len(phone.read()), 1)
        self.assertEqual(len(notify_log.outbox_rows(time.time())), 1, "nobody said that it was taken")
        _send_outbox(time.time() + 3600)
        self.assertEqual((phone.read(), notify_log.outbox_rows(time.time())), ([], []))
        self.assertEqual(self.sent, [])

    def test_the_backup_to_the_phone_with_a_lost_answer_is_shown_once(self):
        self.store(dict(SETTINGS, routes={"security": {"main": "email", "backup": "app"}}))
        phone = self.phone()
        self.down.add("email")
        self.lost(self.finding)
        self.assertEqual(len(phone.read()), 1)
        _send_outbox(time.time() + 3600)
        self.assertEqual((phone.read(), notify_log.outbox_rows(time.time())), ([], []))

    def test_what_may_have_arrived_is_not_joined_with_the_rest(self):
        self.store(dict(SETTINGS, routes={"security": {"main": "app", "backup": ""}}))
        phone = self.phone()
        self.lost(self.finding, "A|web-1|x", sev="high")
        for n in (2, 3):                                  # known not to be sent at all
            na._health.update(since=time.time())
            self.finding(f"A|web-{n}|x", sev="high")
        na._health.update(since=None)
        self.assertEqual(len(phone.read()), 1)
        _send_outbox(time.time() + 3600)
        (_h, content), = phone.read()
        self.assertNotIn("web-1", content["text"])
        self.assertTrue("web-2" in content["text"] and "web-3" in content["text"])

    def test_a_joined_message_with_a_lost_answer_stays_the_same(self):
        self.store(dict(SETTINGS, routes={"security": {"main": "app", "backup": ""}}))
        phone = self.phone()
        for n in (1, 2):
            na._health.update(since=time.time())
            self.finding(f"A|web-{n}|x", sev="high")
        na._health.update(since=None)
        self.lost(_send_outbox, time.time() + 3600)
        self.assertEqual(len(phone.read()), 1)
        na._health.update(since=time.time())
        self.finding("A|web-3|x", sev="high")
        na._health.update(since=None)
        _send_outbox(time.time() + 7100)
        (_h, content), = phone.read()
        self.assertIn("web-3", content["host"])
        self.assertEqual(notify_log.outbox_rows(time.time()), [])

    def test_a_series_with_a_lost_answer_is_shown_once(self):
        self.store(dict(SETTINGS, routes={"security": {"main": "app", "backup": ""}}))
        phone = self.phone()
        fn = un.sender("eva", "app")
        fn = notify_log.wrap_logged(fn, "eva", "app", "incident", "security", "high")
        for n in range(3):
            notifier._send_to_target(("eva", "app"), fn, f"T{n}", "b", "high")
        self.assertEqual(len(phone.read()), 1)
        self.lost(notifier._flush_group, ("eva", "app"))
        self.assertEqual(len(phone.read()), 1)
        _send_outbox(time.time() + 3600)
        self.assertEqual((phone.read(), notify_log.outbox_rows(time.time())), ([], []))

    def test_a_digest_with_a_lost_answer_is_shown_once(self):
        self.store(dict(SETTINGS, email_on=False, ha_on=False, routes={}, digest=["security:x"]))
        phone = self.phone()
        notifier.notify("K|h1|x", "security", "h1", "something", severity="high", plugin="x")
        self.lost(un.send_digests)
        self.assertEqual(len(phone.read()), 1)
        un.send_digests()
        _send_outbox(time.time() + 3600)
        self.assertEqual((phone.read(), notify_log.outbox_rows(time.time())), ([], []))

    def test_the_end_of_a_finding_whose_answer_was_lost(self):
        self.store(dict(SETTINGS, routes={"security": {"main": "app", "backup": ""}}))
        phone = self.phone()
        self.service.lose = True
        key = self.finding()
        (head, _c), = phone.read()
        self.service.lose = False
        self.close_quietly(key)
        na._health.update(since=None)
        self.lost(self.fails, na.send_resolved, time.time() + 60)
        (end, content), = phone.read()
        self.assertEqual((end["event"], content["kind"]), (head["event"], "resolved"))
        _tick(time.time() + 120)
        self.assertEqual(phone.read(), [])

    def test_the_end_is_never_older_than_the_finding(self):
        self.store()
        self.phone()
        key = self.finding(sev="high")
        found = json.loads(self.service.queue[0]["head"])
        self.close_quietly(key)
        _tick(time.time() - 60)                           # this round of the worker began before the finding
        end = json.loads(self.service.queue[0]["head"])
        self.assertEqual(end["event"], found["event"])
        self.assertGreater(end["iat"], found["iat"])

    def test_the_clock_was_corrected_back(self):
        self.store()
        self.phone()
        self.finding(sev="high")
        event = json.loads(self.service.queue[0]["head"])["event"]
        real = time.time()
        with mock.patch.object(na.time, "time", lambda: real - 60):
            self.assertGreater(na._stamp(event), real - 1)
        with mock.patch.object(na.time, "time", lambda: real - 86400):
            self.assertLessEqual(na._stamp(event), real - 86400 + 300, "the service refuses what is too far ahead")


class TestRefused(Case):
    def test_messages_refused_for_the_clock_are_a_failure(self):
        """The service answers 200 and refuses each message inside; the clock here is too far ahead."""
        from sentinel import finding_text, selfcheck
        self.store(dict(SETTINGS, routes={"security": {"main": "app", "backup": ""}}))
        self.phone()
        self.service.refuse = "bad_request"
        self.finding()
        now = time.time()
        self.assertIsNone(na.down(now))
        self.assertIn("clock", na.down(now + 1000))
        with mock.patch.object(na, "down", lambda *_a: "refuses messages, the clock of this server may be wrong"):
            text = "Sentinel health [notify_app_down]: " + selfcheck._notify_app_down()[1]
        for lang, word in (("cs", "hodiny"), ("en", "clock")):
            self.assertIn(word, finding_text.text(text, lang))
        self.assertTrue(na.settings_view()["down_since"])
        self.service.refuse = None
        na.test("eva")
        self.assertIsNone(na.down(now + 1000))

    def test_a_phone_that_is_gone_is_no_failure(self):
        self.store()
        phone = self.phone()
        del self.service.devices[phone.id]
        self.finding()
        self.assertIsNone(na.down(time.time() + 1000))


class TestLookup(Case):
    def test_a_slow_name_server_ends_at_the_deadline(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        na._conf()["url"] = "https://notify.example.org"
        t = time.monotonic()
        with mock.patch.object(na, "DEADLINE_S", 0.5), mock.patch("socket.getaddrinfo", lambda *a, **k: gate.wait(5)):
            self.assertEqual(self.fails(na._call, "GET", "/v1/devices"), "no_answer")
        self.assertLess(time.monotonic() - t, 2)

    def test_one_lookup_checked_at_the_connection(self):
        na._conf()["url"] = "https://notify.example.org"
        asked = []

        def lookup(host, *_a, **_k):
            asked.append(host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443))]
        with mock.patch("socket.getaddrinfo", lookup), mock.patch.object(socket.socket, "connect", side_effect=AssertionError) as c:
            self.assertEqual(self.fails(na._call, "GET", "/v1/devices"), "no_answer")
        self.assertEqual((asked, c.call_count), (["notify.example.org"], 0))
        self.assertIn("internal", na._health["error"])


class TestWhoIsTold(Case):
    def test_more_than_two_thousand_open_findings(self):
        self.store()
        phone = self.phone()
        c = state._get_conn()
        with c:
            c.executemany("INSERT INTO problems (key, status, channel_type, plugin_name, host, severity, last_line) VALUES "
                          "(?, 'active', 'security', 'x', 'h', 'high', 'x')", [(f"K|{i}|x",) for i in range(2100)])
        c.close()
        na._db(lambda c: c.executemany("INSERT INTO app_events (event, username, ref, channel, host, title, created, devices) "
                                       "VALUES (?, 'eva', ?, 'security', 'h', 't', ?, ?)",
                                       [(f"{i:032x}", f"K|{i}|x", time.time() - 1000, phone.id) for i in range(2100)]))
        key = self.finding(sev="high")
        phone.read()
        self.close_quietly(key)
        _tick(time.time() + 60)
        self.assertEqual([c["kind"] for _h, c in phone.read()], ["resolved"])

    def test_the_application_switched_off(self):
        self.store()
        phone = self.phone()
        key = self.finding(sev="high")
        phone.read()
        self.store(dict(SETTINGS, app_on=False))
        self.close_quietly(key)
        _tick(time.time() + 60)
        self.assertEqual(phone.read(), [])
        self.assertEqual(self.count("SELECT count(*) FROM app_events WHERE closed IS NULL"), 0)

    def test_only_a_phone_that_got_the_finding_is_told_its_end(self):
        self.store()
        first = self.phone()
        key = self.finding(sev="high")
        second = self.phone()
        self.close_quietly(key)
        _tick(time.time() + 60)
        self.assertEqual(([c["kind"] for _h, c in first.read()], second.read()), (["resolved"], []))

    def test_a_finding_that_went_another_way(self):
        self.store()
        phone = self.phone()
        self.service.status = 503
        key = self.finding()
        self.service.status = None
        self.close_quietly(key)
        na._health.update(since=None)
        _tick(time.time() + 61)
        self.assertEqual(phone.read(), [])

    def test_a_narrowed_scope_is_asked_before_a_stored_message_goes(self):
        self.store()
        self.phone()
        now = time.time() + 121
        for access, sent in ((permissions.Access(perms=frozenset(("incidents.read",)), scope=["db-*"]), 0),
                             (permissions.Access(perms=frozenset(), scope=None), 0),
                             (permissions.Access(perms=frozenset(("incidents.read",)), scope=["web-*"]), 1)):
            self.service.status = 503
            self.finding(sev="high")
            self.service.status = None
            na._health.update(since=None)
            with mock.patch.object(permissions, "resolve", lambda u, r, *_: access):
                self.assertEqual(_send_outbox(now), sent)
            self.assertEqual(notify_log.outbox_rows(now), [])

    def test_a_scope_of_a_cluster(self):
        self.store()
        phone = self.phone()
        cluster = permissions.Access(perms=frozenset(("incidents.read",)), scope=["cluster:one"])
        with mock.patch.object(permissions, "resolve", lambda u, r, *_: cluster), \
                mock.patch.object(permissions, "cluster_of", lambda h: "one"):
            self.assertTrue(un.still_allowed("eva", "security", "web-1"))
            c = state._get_conn()
            with c:
                c.execute("INSERT INTO problems (key, status, host) VALUES ('K|web-1|x', 'active', 'web-1')")
            c.close()
            notifier.notify("K|web-1|x", "security", "web-1", "x", severity="high", plugin="x", cluster="one")
            self.assertEqual([c["kind"] for _h, c in phone.read()], ["finding"])
            self.close_quietly("K|web-1|x")
            _tick(time.time() + 60)
        self.assertEqual([c["kind"] for _h, c in phone.read()], ["resolved"])


class TestAccess(Case):
    def test_a_changed_role_does_not_wait_for_the_service(self):
        phone = self.phone()
        self.roles["eva"] = "viewer"
        later = []
        with mock.patch.object(background, "submit", lambda kind, fn, *a: later.append((kind, fn, a))), \
                mock.patch.object(na, "_call", side_effect=AssertionError), na._pair_lock:
            t = threading.Thread(target=na.access_changed, args=("eva",))
            t.start()
            t.join(5)
            self.assertFalse(t.is_alive(), "somebody is pairing just now")
        self.assertEqual(na._phones(), [])
        self.assertEqual({k for k, _f, _a in later}, {"notify_app"})
        for _k, fn, a in later:
            fn(*a)
        self.assertNotIn(phone.id, self.service.devices)

    def test_sessions_end_before_the_phones(self):
        from sentinel.routes import system_users
        import inspect
        source = inspect.getsource(system_users)
        for part in source.split("@bp.route(")[1:]:
            at = part.find("notify_app.")
            if at > 0:
                self.assertLess(part.find("_logout_user_sessions(u"), at)
                self.assertLess(part.find("socket_scope.disconnect_keys("), at)

    def test_the_shared_key_of_clients_has_no_phones(self):
        from sentinel.routes import integrations
        with mock.patch.object(integrations, "requires_auth", lambda f: f), \
                mock.patch("sentinel.routes.notify_app.requires_auth", lambda f: f):
            bp = integrations.create_blueprint(mock.Mock())
        app = Flask(__name__)
        app.register_blueprint(bp)
        who = {}

        @app.before_request
        def _who():
            g.username, g.user_role, g.client_key, g.api_key_id = "eva", "admin", who["client"], who["key"]
        phone, client = self.phone(), app.test_client()
        for client_key, key, code in ((True, None, 403), (False, 7, 403), (False, None, 200)):
            who.update(client=client_key, key=key)
            self.assertEqual(client.get("/api/me/phones").status_code, code)
            self.assertEqual(client.delete("/api/me/phones/" + phone.id).status_code, code)


class TestAddresses(unittest.TestCase):
    def test_internal_addresses(self):
        for url in ("https://100.64.1.1", "https://localhost.", "https://a.localhost", "https://[::ffff:10.0.0.1]",
                    "https://[64:ff9b::a00:1]", "https://[fd00::1]"):
            self.assertTrue(system_tools.is_private_url(url), url)
        for url in ("https://192.88.99.1", "https://[2606:4700::1]"):
            self.assertFalse(system_tools.is_private_url(url), url)

    def test_every_address_of_a_name(self):
        for found, private in ((["192.88.99.1", "10.0.0.1"], True), (["fd00::1"], True), (["fe80::1%eth0"], True),
                               (["192.88.99.1", "2606:4700::1"], False)):
            with mock.patch("socket.getaddrinfo", return_value=[(0, 1, 6, "", (a, 0)) for a in found]), \
                    mock.patch("socket.gethostbyname", side_effect=OSError):
                self.assertIs(system_tools.is_private_url("https://notify.example.org"), private, found)
                with mock.patch.object(na.config, "NOTIFY_INTERNAL_HOSTS", ["notify.example.org"]):
                    self.assertFalse(system_tools.is_private_url("https://Notify.example.org/hook"))
