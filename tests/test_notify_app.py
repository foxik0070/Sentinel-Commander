"""The phone application: settings, pairing, sealed messages, the backup way, and phones that have to go."""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (_ROOT, os.path.join(_ROOT, "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

pytest.importorskip("nacl")
import nacl.bindings  # noqa: E402
import nacl.signing  # noqa: E402
import notify_service as ns  # noqa: E402
from flask import Flask, g  # noqa: E402

from sentinel import auth, background, config, finding_view, gdpr, notifier, notify_app as na, notify_log, selfcheck, state, state_issues_problems, user_notify as un  # noqa: E402

_send_outbox, _tick = notifier._send_outbox, na.tick      # the background thread must not work in the middle of a test
SETTINGS = {"ha_on": True, "ha_url": "https://ha.example.org", "email_on": True, "email": "eva@example.org", "app_on": True,
            "categories": ["security", "infra"], "min_severity": "low", "lang": "en",
            "routes": {"security": {"main": "app", "backup": "email"}, "infra": {"main": "email", "backup": "app"}}}
WH = "sentinel_example_0123456789"


def test_vectors():
    v = json.load(open(os.path.join(os.path.dirname(__file__), "notify_vectors.json"), encoding="utf-8"))
    key = nacl.signing.SigningKey(ns.raw(v["sign_seed"]))
    assert na.fingerprint(bytes(key.verify_key), ns.raw(v["box_public"])) == v["fingerprint"]
    m = v["message"]
    box = na.seal(key, ns.raw(v["box_public"]), m["head"], json.loads(m["text"]))
    plain = nacl.bindings.crypto_box_seal_open(ns.raw(box), ns.raw(v["box_public"]), ns.raw(v["box_private"]))
    assert plain[:64] == ns.raw(m["sig"])                  # Ed25519 signs the same text the same way every time
    assert len(plain) - 64 == m["padded_length"]


def test_the_longest_text_fits():
    key, box = nacl.signing.SigningKey.generate(), nacl.public.PrivateKey.generate()
    for text in ("x" * 60000, "ž\n" * 9000, "🚨" * 9000, "\x01" * 9000):
        sealed = na.seal(key, bytes(box.public_key), "{}", {"title": "t", "text": text})
        assert len(ns.raw(sealed)) <= 16 * 1024


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.service = ns.Service()
        self.addCleanup(self.service.close)
        self.sent, self.down, self.roles = [], set(), {"eva": "admin", "jan": "admin"}
        for p in (mock.patch.object(state, "DB_FILE", os.path.join(self.dir, "s.db")),
                  mock.patch.object(notifier.threading, "Timer"), mock.patch.object(notifier, "_send_outbox"),
                  mock.patch.object(na, "tick"),
                  mock.patch.object(un, "send_ha", lambda u, w, ti, bo, extra=None: self.arrive("ha", ti, bo)),
                  mock.patch.object(un, "send_email", lambda a, ti, bo: self.arrive("email", ti, bo)),
                  mock.patch.object(un, "_current_role", lambda u, r: self.roles.get(u, "")),
                  mock.patch.object(auth, "account_role", lambda u, *a, **k: self.roles.get(u)),
                  mock.patch.object(background, "submit", lambda kind, fn, *a, **k: (fn(*a, **k), True)[1]),
                  mock.patch.object(background, "submit_urgent", lambda kind, fn, *a, **k: fn(*a, **k))):
            p.start()
            self.addCleanup(p.stop)
        state.init_db()
        self.reset()
        self.addCleanup(self.reset)
        na.save({"on": True, "url": self.service.url, "source_key": ns.KEY})
        self.service.calls.clear()

    def reset(self):
        for d in (notifier._throttle, notifier._groups, notifier._retry_queue, un._before_save, na._last, na._no_access, na._spare, na._strange,
                  state_issues_problems._notify_turns):   # the 31st finding of a machine is announced differently
            d.clear()
        na._cache.update(db=None, conf={})
        na._health.update(since=None, error="", told=False, slow=None, refused=None)
        notify_log._outbox_used["maybe"] = True
        na._pair = None

    def arrive(self, way, title, body):
        if way in self.down:
            raise RuntimeError("no answer")
        self.sent.append((way, title, body))

    def store(self, settings=SETTINGS, user="eva"):
        c = sqlite3.connect(state.DB_FILE)
        c.execute("INSERT OR REPLACE INTO user_notify (username, role, settings, ha_token_enc) VALUES (?,'admin',?,?)",
                  (user, json.dumps(settings), un._encrypt(WH)))
        c.commit()
        c.close()

    def phone(self, user="eva", name="My phone"):
        phone = ns.Phone(self.service, na.pair_start(user)["uri"], name)
        found = na.pair_state(user)
        self.assertEqual((found["state"], found["device"]["fingerprint"]), ("found", phone.fingerprint))
        self.assertTrue(na.pair_finish(user, phone.id, True))
        return phone

    def finding(self, key="AGENT|web-1|agent_services_monitor", sev="critical", channel="security"):
        state.save_problem(key, {"status": "active", "channel_type": channel, "plugin_name": key.split("|")[2],
                                 "host": key.split("|")[1], "severity": sev, "last_line": "Service nginx is down"})
        notifier._throttle.clear()
        notifier._groups.clear()
        self.sent.clear()
        self.say(key, sev, channel)
        return key

    def say(self, key, sev="critical", channel="security"):
        notifier._throttle.clear()
        notifier._groups.clear()
        return notifier.notify(key, channel, key.split("|")[1], "Service nginx is down", severity=sev, plugin=key.split("|")[2])


class TestSettings(Base):
    def test_keys_are_stored_encrypted_and_never_returned(self):
        c = sqlite3.connect(state.DB_FILE)
        stored = c.execute("SELECT value FROM kv_settings WHERE key='notify_app'").fetchone()[0]
        c.close()
        signing = na._conf()["signing_key"]
        self.assertEqual(len(ns.raw(signing)), 32)
        for secret in (ns.KEY, signing):
            self.assertNotIn(secret, stored)
            self.assertNotIn(secret, json.dumps(na.settings_view()))
        self.assertTrue(na.settings_view()["source_key_set"])

    def test_saving_without_a_key_keeps_it_and_the_signing_key(self):
        before = dict(na._conf())
        na.save({"on": False, "url": self.service.url})
        self.assertFalse(na.ready())
        na.save({"on": True, "url": self.service.url, "source_key": ""})
        self.assertEqual(na._conf(), before)

    def test_without_an_address_the_key_is_gone(self):
        na.save({"on": False, "url": ""})
        self.assertEqual(na._conf()["source_key"], "")

    def test_only_https_to_a_public_address_or_this_machine(self):
        for url, why in (("http://notify.example.org", "https"), ("ftp://127.0.0.1", "https"), ("https://10.1.2.3", "private"),
                         ("https://169.254.169.254", "private"), ("https://u:p~w@notify.example.org", "address"),
                         ("https://notify.example.org/x", "address"), ("https://", "address"), ("", "address"),
                         ("https://notify.example.org:x", "address")):
            self.assertEqual(na.url_problem(url), why, url)
            with self.assertRaises(ValueError):
                na.save({"on": True, "url": url})
        for url in ("https://notify.example.org", "https://192.88.99.1:8443", "http://127.0.0.1:5058", "http://[::1]:5058"):
            self.assertEqual(na.url_problem(url), "", url)

    def test_one_internal_host_named_in_the_configuration(self):
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.1.2.3", 0))]):
            self.assertEqual(na.url_problem("https://notify.example.org"), "private")
            with mock.patch.object(na.config, "NOTIFY_INTERNAL_HOSTS", ["notify.example.org"]):
                self.assertEqual(na.url_problem("https://Notify.example.org"), "")
                self.assertEqual(na.url_problem("http://notify.example.org"), "https")
                self.assertEqual(na.url_problem("https://other.example.org"), "private")

    def test_no_redirects_and_verified_tls(self):
        with mock.patch("requests.Session.request", side_effect=OSError) as r, self.assertRaises(na.ServiceError):
            na._call("GET", "/v1/devices")
        self.assertIs(r.call_args.kwargs["allow_redirects"], False)
        self.assertNotIn("verify", r.call_args.kwargs)
        self.assertTrue(r.call_args.kwargs["timeout"])

    def test_another_service_disconnects_the_phones_only_after_a_question(self):
        self.phone()
        other = ns.Service()
        self.addCleanup(other.close)
        for on in (True, False):              # the stored key is not for another address
            with self.assertRaisesRegex(ValueError, "source_key"):
                na.save({"on": on, "url": other.url, "disconnect": True})
        with self.assertRaisesRegex(ValueError, "phones"):
            na.save({"on": True, "url": other.url, "source_key": ns.KEY})
        self.assertEqual((len(na._phones()), other.calls), (1, []))
        na.save({"on": True, "url": other.url, "source_key": ns.KEY, "disconnect": True})
        self.assertEqual((na._phones(), na._phones(state="removing"), self.service.devices), ([], [], {}))

    def test_without_the_library(self):
        self.store()
        self.phone()
        with mock.patch.object(na, "nacl", None):
            self.assertEqual(na.why_not(), "library")
            with self.assertRaisesRegex(ValueError, "library"):
                na.save({"on": True, "url": self.service.url})
            self.finding()
            self.assertEqual([w for w, _t, _b in self.sent], ["email"], "the backup takes the critical one")
            _tick(time.time())

    def test_a_way_that_cannot_be_used_is_a_finding_and_critical_ones_go_elsewhere(self):
        self.phone()
        for broken, word in ((mock.patch.object(na, "nacl", None), "library"), (mock.patch.object(na, "why_not", return_value="keys"), "SECRET_KEY")):
            for backup in ("email", ""):                      # a chosen backup, or none and another way that is ready
                self.store({**SETTINGS, "routes": {"security": {"main": "app", "backup": backup}}, "ha_on": False})
                self.sent.clear()
                notifier._throttle.clear()
                with broken:
                    self.assertIn(word, selfcheck._notify_app_down()[1])
                    self.finding()
                self.assertEqual([w for w, _t, _b in self.sent], ["email"], (word, backup))
        with mock.patch.object(na, "why_not", return_value="off"):
            self.assertIsNone(selfcheck._notify_app_down())   # switched off on purpose

    def test_changed_secret_key_is_said(self):
        with mock.patch.object(un, "_decrypt", return_value=""):
            na._cache["db"] = None
            self.assertEqual(na.settings_view()["problem"], "keys")


class TestPairing(Base):
    def test_a_phone_only_the_service_knows_is_told_and_after_a_week_disconnected(self):
        phone, other, now = self.phone(), self.phone("jan"), time.time()
        na._write("DELETE FROM user_phones WHERE id=?", (phone.id,))         # a database from before the pairing
        na.refresh_devices(now)
        self.assertIsNone(selfcheck._notify_app_phones())                     # it may be a pairing that is just ending
        na.refresh_devices(now + 3600)
        self.assertIn("1 phone(s)", selfcheck._notify_app_phones()[1])
        self.assertIn(phone.id, self.service.devices)
        na.refresh_devices(now + 8 * 86400)
        self.assertEqual(list(self.service.devices), [other.id])              # now the phone itself says it is not connected
        na.refresh_devices(now + 8 * 86400 + 60)
        self.assertIsNone(selfcheck._notify_app_phones())

    def test_nothing_goes_to_a_phone_nobody_confirmed(self):
        self.store()
        phone = ns.Phone(self.service, na.pair_start("eva")["uri"])
        self.assertEqual(phone.instance, un.config.INSTANCE_NAME)
        na.pair_state("eva")
        self.finding()
        self.assertEqual(phone.service.waiting(phone.id), [])
        self.assertEqual([w for w, _t, _b in self.sent], ["email"])

    def test_the_key_that_was_shown_is_the_one_used(self):
        self.store()
        phone = ns.Phone(self.service, na.pair_start("eva")["uri"])
        na.pair_state("eva")
        self.service.devices[phone.id]["public_key"] = ns.b64(b"\x07" * 32)      # a service that changes the key afterwards
        na.pair_state("eva")
        na.pair_finish("eva", phone.id, True)
        na.refresh_devices(time.time())
        self.finding()
        self.assertEqual(phone.read()[0][1]["kind"], "finding")

    def test_a_different_fingerprint_deletes_the_phone(self):
        phone = ns.Phone(self.service, na.pair_start("eva")["uri"])
        na.pair_state("eva")
        self.assertFalse(na.pair_finish("eva", phone.id, False))
        self.assertEqual((self.service.devices, na._phones(), na.pair_state("eva")["state"]), ({}, [], "none"))

    def test_one_person_at_a_time_and_nobody_sees_a_phone_of_another(self):
        uri = na.pair_start("eva")["uri"]
        with self.assertRaisesRegex(na.ServiceError, "busy"):
            na.pair_start("jan")
        phone = ns.Phone(self.service, uri)
        self.assertEqual(na.pair_state("jan")["state"], "none")
        na.pair_state("eva")
        with self.assertRaisesRegex(na.ServiceError, "gone"):
            na.pair_finish("jan", phone.id, True)
        na.pair_cancel("jan")
        self.assertEqual(na.pair_state("eva")["state"], "found")
        na.pair_cancel("eva")
        self.assertEqual(self.service.devices, {})
        na.pair_start("jan")

    def test_an_abandoned_window_does_not_block_the_others(self):
        na.pair_start("eva")
        na._pair["asked"] -= 121
        na.pair_start("jan")

    def test_the_time_runs_out(self):
        phone = ns.Phone(self.service, na.pair_start("eva")["uri"])
        na.pair_state("eva")
        na._pair["until"] = time.monotonic() - 1
        with self.assertRaisesRegex(na.ServiceError, "gone"):
            na.pair_finish("eva", phone.id, True)
        self.assertEqual(na.pair_state("eva")["state"], "none")
        self.assertEqual(self.service.devices, {})

    def test_an_older_pending_phone_is_not_offered(self):
        ns.Phone(self.service, na.pair_start("eva")["uri"])
        na._pair = None                                   # Sentinel was restarted
        na.pair_start("eva")
        self.assertEqual(na.pair_state("eva")["state"], "waiting")

    def test_failed_confirmation_can_be_repeated(self):
        phone = ns.Phone(self.service, na.pair_start("eva")["uri"])
        na.pair_state("eva")
        self.service.status = 500
        with self.assertRaises(na.ServiceError):
            na.pair_finish("eva", phone.id, True)
        self.assertEqual(na._phones(), [])
        self.service.status = None
        self.assertTrue(na.pair_finish("eva", phone.id, True))


class TestMessages(Base):
    def test_finding(self):
        self.store()
        phones = [self.phone(name="One"), self.phone(name="Two")]
        self.phone("jan")
        key = self.finding()
        got = [p.read()[0] for p in phones]
        for head, content in got:
            self.assertEqual((content["kind"], content["severity"], content["host"], content["key"], head["urgent"]),
                             ("finding", "critical", "web-1", key, True))
            self.assertIn("severity: critical", content["text"], "in the language of the person")
            self.assertLessEqual(head["exp"] - head["iat"], 7 * 86400)
        self.assertEqual(self.sent, [])
        self.assertEqual(len(self.service.queue), 0, "Jan has no settings, so nothing for him")

    def test_the_service_sees_no_content(self):
        self.store()
        self.phone()
        self.finding()
        # The box and the identifiers are random, a word of three letters stands there by chance now and then.
        for m in self.service.queue:
            box, head = ns.raw(m["box"]), json.loads(m["head"])
            for word in ("web-1", "nginx", "agent_services_monitor", "severity"):
                self.assertNotIn(word.encode(), box)
            rest = json.dumps([{k: v for k, v in m.items() if k not in ("box", "head", "device")}, {k: v for k, v in head.items() if k not in ("id", "dev", "event")}])
            for word in ("web-1", "nginx", "agent_services_monitor", "eva"):
                self.assertNotIn(word, rest + ("" if word == "eva" else m["head"]))
        self.assertEqual(set(json.loads(self.service.queue[0]["head"])), {"v", "id", "dev", "iat", "exp", "urgent", "event"})

    def test_the_title_says_what_happened(self):
        """The phone shows the name of the Sentinel and the severity itself; the other ways keep both in the title."""
        for lang, last in (("cs", "závažnost: kritická"), ("en", "severity: critical")):
            self.store(dict(SETTINGS, lang=lang, routes={"infra": {"main": "app"}}))
            phone = self.phone()
            key, text = "AGENT|web-1|agent_storage_capacity_monitor", "Partition /var is at critical capacity: 93%"
            state.save_problem(key, {"status": "WARNING", "channel_type": "infra", "plugin_name": "agent_storage_capacity_monitor",
                                     "host": "web-1", "last_line": text})
            phone.read()
            notifier._throttle.clear()
            notifier._groups.clear()
            self.sent.clear()
            notifier.notify(key, "infra", "web-1", text, status="WARNING", plugin="agent_storage_capacity_monitor")
            content = phone.read()[-1][1]
            shown = finding_view.view(text, lang, plugin="agent_storage_capacity_monitor", key=key)["title"]
            self.assertEqual(content["title"], shown + " — web-1")
            self.assertNotIn(shown, content["text"], "not said twice")
            self.assertIn(last, content["text"])
            self.assertEqual(content["severity"], "critical")
            state.delete_problem(key)
            na._db(lambda c: c.execute("DELETE FROM app_events"))

    def test_marks_are_left_out_only_for_the_phone(self):
        with mock.patch.object(config, "INSTANCE_NAME", "Home (1)"):
            self.assertEqual(na._for_phone("📦 [Home (1)] 2 hlášení za 2 min", "• 🚨 [Home (1)] Služby — web-1\n  x [Home (1)] y", "", False),
                             ("2 hlášení za 2 min", "• Služby — web-1\n  x [Home (1)] y"))
            self.assertEqual(na._for_phone("⚠️ [Home (1)] Dostupnost — web-1", "Stroj web-1 neodpovídá\nInfra", "web-1", True),
                             ("Stroj web-1 neodpovídá", "Infra"))

    def test_resolved_replaces_the_finding_once(self):
        self.store()
        phone = self.phone()
        key = self.finding(sev="high")
        event = phone.read()[0][0]["event"]
        _tick(time.time())
        self.assertEqual(phone.read(), [], "still open")
        state.mark_resolved(key)
        _tick(time.time() + 60)
        (head, content), = phone.read()
        self.assertEqual((head["event"], content["kind"], head["urgent"]), (event, "resolved", False))
        self.assertTrue(content["title"].startswith("✅ ") and "[" not in content["title"], content["title"])
        _tick(time.time() + 120)
        self.assertEqual(phone.read(), [])
        self.finding(sev="high")
        self.assertNotEqual(phone.read()[0][0]["event"], event, "a new occurrence is a new notification")

    def test_who_resolved_it_gets_no_text(self):
        self.store()
        phone = self.phone()
        key = self.finding(sev="high")
        phone.read()
        user = na._db(lambda c: c.execute("SELECT username FROM app_events ORDER BY rowid DESC LIMIT 1").fetchone()[0], "")
        state.mark_resolved(key, resolved_by="%s (phone)" % user)
        _tick(time.time() + 60)
        (_head, content), = phone.read()
        self.assertEqual((content["what"], content["title"], content["text"]), ("own", "", ""))

    def test_the_same_finding_again_is_the_same_notification(self):
        self.store()
        phone = self.phone()
        key = self.finding()
        self.say(key)
        self.assertEqual(len(self.service.queue), 1)
        self.say(key + "|more|0123456789abcdef")
        both = phone.read()
        self.assertEqual({c["key"] for _h, c in both}, {key})
        self.assertEqual(len({h["event"] for h, _c in both}), 2, "a further change does not hide the first message")

    def test_agent_back_replaces_the_outage(self):
        self.store(dict(SETTINGS, categories=["agent"], routes={"agent": {"main": "app", "backup": ""}}))
        phone = self.phone()
        self.finding("AGENT|web-1|agent_offline", "high", "agent")
        event = phone.read()[0][0]["event"]
        state.mark_resolved("AGENT|web-1|agent_offline")
        notifier._groups.clear()
        notifier.notify_agent_back("web-1")
        (head, content), = phone.read()
        self.assertEqual((head["event"], content["kind"]), (event, "resolved"))
        _tick(time.time() + 60)
        self.assertEqual(phone.read(), [])

    def test_a_group_says_critical_and_names_no_single_finding(self):
        self.store()
        phone = self.phone()
        for i in range(6):
            key = f"AGENT|web-{i}|agent_services_monitor"
            state.save_problem(key, {"status": "active", "channel_type": "security", "plugin_name": "agent_services_monitor",
                                     "host": f"web-{i}", "severity": "critical", "last_line": "x"})
            notifier.notify(key, "security", f"web-{i}", "x", severity="critical")
        self.assertEqual(len(phone.read()), 3)
        notifier._flush_group(("eva", "app"))
        (head, content), = phone.read()
        self.assertEqual((content["severity"], content["key"], content["host"], head["urgent"]), ("critical", "", "", True))
        self.assertIn("3 reports in 2 min", content["title"], content["text"])

    def test_digest_and_report(self):
        self.store(dict(SETTINGS, email_on=False, ha_on=False, routes={}, digest=["security:x"], reports=["daily"]))
        phone = self.phone()
        notifier.notify("r", "report", "sentinel", "All is well", kind="report:daily")
        notifier.notify("K|h1|x", "security", "h1", "something", severity="high", plugin="x")
        self.assertEqual(un.send_digests(), 1)
        self.assertEqual([c["kind"] for _h, c in phone.read()], ["report", "digest"])

    def test_scope_and_permissions_apply_as_for_the_other_ways(self):
        from sentinel import permissions
        self.store()
        phone = self.phone()
        only_db = permissions.Access(perms=frozenset(("incidents.read",)), scope=["db-*"])
        with mock.patch.object(permissions, "resolve", lambda u, r, *_: only_db):
            self.finding()
            self.finding("AGENT|db-1|agent_services_monitor")
        got = phone.read()
        self.assertEqual([c["host"] for _h, c in got], ["db-1"])
        state.mark_resolved("AGENT|db-1|agent_services_monitor")
        with mock.patch.object(permissions, "resolve", lambda u, r, *_: permissions.Access(perms=frozenset(), scope=["db-*"])):
            _tick(time.time() + 60)
        self.assertEqual(phone.read(), [], "the permission was taken away meanwhile")

    def test_undelivered_waits_in_the_outbox(self):
        self.store(dict(SETTINGS, routes={"security": {"main": "app", "backup": ""}}))
        phone = self.phone()
        self.service.status = 503
        key = self.finding(sev="high")
        self.service.status = None
        _tick(time.time() + 60)
        self.assertEqual(_send_outbox(time.time() + 60), 1)
        (_head, content), = phone.read()
        self.assertEqual(content["key"], key, "the link survives the outbox")

    def test_app_as_the_backup(self):
        self.store()
        phone = self.phone()
        self.down = {"email"}
        self.finding(channel="infra")
        self.assertIn("the main one failed", phone.read()[0][1]["text"])

    def test_test_message(self):
        phone, other = self.phone(), self.phone()
        na.test("eva", phone.id)
        self.assertEqual(phone.read()[0][1]["kind"], "test")
        self.assertEqual(other.read(), [])
        with self.assertRaises(LookupError):
            na.test("jan", phone.id)


class TestBackup(Base):
    def test_what_the_service_took_needs_no_backup(self):
        self.store()
        self.phone()
        self.finding()
        self.assertEqual((len(self.service.queue), notify_log.outbox_rows(time.time())), (1, []))
        now = time.time()
        for later in (121, 3600):
            _tick(now + later)
            self.assertEqual(_send_outbox(now + later), 0)
        self.assertEqual(self.sent, [])

    def test_service_down_the_backup_goes_at_once_and_only_once(self):
        self.store()
        self.phone()
        self.service.status = 500
        self.finding()
        self.assertEqual([w for w, _t, _b in self.sent], ["email"])
        self.service.status = None
        self.assertEqual(_send_outbox(time.time() + 600), 0)
        self.assertEqual(self.service.queue, [])

    def test_quiet_hours_do_not_hold_the_application(self):
        """The phone has its own schedule and decides itself; the other ways keep the quiet hours."""
        quiet = dict(SETTINGS, quiet_from="00:00", quiet_to="23:59")
        for main, sev, phone_got, other in (("app", "high", 1, []), ("email", "high", 0, []), ("email", "critical", 0, ["email"])):
            with self.subTest((main, sev)), mock.patch.object(un, "_in_quiet_hours", lambda s, now: bool(s.get("quiet_from"))):
                self.store(dict(quiet, routes={"security": {"main": main, "backup": ""}}))
                phone = self.phone()
                self.finding(sev=sev)
                self.assertEqual((len(phone.read()), [w for w, _t, _b in self.sent]), (phone_got, other))
                na.disconnect("eva", phone.id)

    def test_nothing_is_asked_about_the_phones(self):
        self.store()
        self.phone()
        self.service.calls.clear()
        self.finding()
        _tick(time.time())
        self.assertEqual(set(self.service.calls), {("POST", "/v1/messages"), ("POST", "/v1/alive"), ("GET", "/v1/devices")})
        self.assertEqual(set(na.phones_of("eva")[0]), {"id", "name", "created"})


class TestPhonesThatGo(Base):
    def test_only_their_own(self):
        phone = self.phone()
        self.assertEqual(na.phones_of("jan"), [])
        with self.assertRaises(LookupError):
            na.disconnect("jan", phone.id)
        self.assertTrue(na.disconnect("eva", phone.id))
        self.assertEqual((self.service.devices, na.phones_of("eva")), ({}, []))

    def test_disconnected_while_the_service_is_down(self):
        self.store()
        phone = self.phone()
        self.service.status = 500
        self.assertFalse(na.disconnect("eva", phone.id))
        self.service.status = None
        self.finding()
        self.assertEqual(self.service.queue, [])
        na._health.update(since=None)
        _tick(time.time())
        self.assertEqual((self.service.devices, na._phones(state="removing")), ({}, []))

    def test_account_without_access(self):
        self.store()
        self.phone()
        self.finding()
        self.roles["eva"] = None
        na.access_changed("eva")
        self.assertEqual((self.service.devices, na._phones()), ({}, []))
        self.assertEqual(na._db(lambda c: c.execute("SELECT COUNT(*) FROM app_events").fetchone()[0]), 0)

    def test_regular_check_wants_to_see_it_twice(self):
        self.store()
        self.phone()
        self.roles["eva"] = None
        now = time.time()
        _tick(now)
        self.assertEqual(len(self.service.devices), 1)
        self.finding()
        self.assertEqual(self.service.queue, [], "nothing is sent meanwhile")
        _tick(now + 301)
        self.assertEqual(self.service.devices, {})

    def test_role_kept_nothing_happens(self):
        self.phone()
        na.access_changed("eva")
        self.assertEqual(len(self.service.devices), 1)

    def test_erased_person(self):
        self.phone("jan")
        na.disconnect_user("jan")
        gdpr.erase("jan", by="eva")
        self.assertEqual(self.service.devices, {})
        self.assertIn("user_phones", gdpr.OWN_TABLES)

    def test_phone_that_disconnected_itself_is_told_another_way(self):
        self.store()
        phone = self.phone()
        del self.service.devices[phone.id]
        na.refresh_devices(time.time())
        na.refresh_devices(time.time())
        self.assertEqual(na._phones(), [])
        self.assertEqual([w for w, _t, _b in self.sent], ["ha"])
        self.assertIn("My phone", self.sent[0][2])



class TestDown(Base):
    def test_a_finding_after_a_while_and_its_end(self):
        key = selfcheck.KEY + "|notify_app_down"
        now = time.time()
        self.service.status = 500
        with mock.patch.object(na.time, "time", lambda: now):
            _tick(now)
        self.assertIsNone(na.down(now + 300))
        for at in (301, 602, 903):
            self.assertIsNone(state.get_problem(key))
            with mock.patch.object(na.time, "time", lambda: now + at):
                _tick(now + at)
        self.assertIn("HTTP 500", state.get_problem(key)["last_line"])
        self.assertEqual(un.notify_severity("infra", "high", "active", "sentinel_self_check", state.get_problem(key)["last_line"]),
                         "critical", "so that it takes the backup way")
        self.service.status = None
        _tick(now + 1300)
        self.assertIsNone(state.get_problem(key))

    def test_switched_off_does_nothing(self):
        na.save({"on": False, "url": self.service.url})
        self.service.calls.clear()
        _tick(time.time())
        self.assertEqual(self.service.calls, [])


class TestExistingUsers(Base):
    BOTH = {k: v for k, v in SETTINGS.items() if k not in ("app_on", "routes")}

    def ways(self, phone):
        self.finding(sev="high")
        return [w for w, _t, _b in self.sent] + ["app"] * len(phone.read())

    def test_both_ways_stay_and_the_phone_gets_only_what_is_chosen(self):
        self.store(self.BOTH)
        phone = self.phone()
        self.assertEqual(self.ways(phone), ["ha", "email"], "a phone alone changes nothing")
        un.save_settings("eva", "admin", dict(self.BOTH, app_on=True))
        self.assertEqual(self.ways(phone), ["ha", "email"])
        un.save_settings("eva", "admin", dict(self.BOTH, app_on=True, routes={"security": {"main": "app", "backup": "ha"}}))
        self.assertEqual(self.ways(phone), ["app"])

    def test_the_only_way(self):
        self.store({"categories": ["security"]})
        phone = self.phone()
        un.save_settings("eva", "admin", {"categories": ["security"], "app_on": True})
        self.assertEqual(self.ways(phone), ["app"])

    def test_second_way_becomes_the_backup(self):
        self.store(dict(self.BOTH, ha_on=False))
        self.phone()
        out = un.save_settings("eva", "admin", dict(self.BOTH, ha_on=False, app_on=True))
        self.assertEqual(out["routes"]["security"], {"main": "email", "backup": "app"})

    def test_a_client_that_does_not_know_the_application(self):
        self.store()
        self.phone()
        out = un.save_settings("eva", "admin", dict(self.BOTH, min_severity="high"))
        self.assertTrue(out["app_on"])
        self.assertEqual(out["routes"]["security"], {"main": "app", "backup": "email"})

    def test_no_phone_no_way(self):
        with self.assertRaisesRegex(ValueError, "phone"):
            un.save_settings("eva", "admin", dict(self.BOTH, app_on=True))

    def test_attacks_with_the_button_stay_with_home_assistant(self):
        from sentinel import aegis_block, utils
        channel = utils.channel_for_plugin("aegis_ids")
        self.store(dict(SETTINGS, categories=[un.channel_category(channel)],
                        routes={un.channel_category(channel): {"main": "app", "backup": "email"}}))
        self.phone()
        for offered, ways in ((True, []), (False, ["app"])):
            with mock.patch.object(aegis_block, "sends_attacks", return_value=offered):
                self.assertEqual([w for _u, w, _f in un.recipients("incident", channel, "critical", "s1", plugin="aegis_ids")], ways)


class TestPages(Base):
    def setUp(self):
        super().setUp()
        from sentinel.routes import integrations
        with mock.patch.object(integrations, "requires_auth", lambda f: f), \
                mock.patch("sentinel.routes.notify_app.requires_auth", lambda f: f):
            bp = integrations.create_blueprint(mock.Mock())
        self.app = Flask(__name__)
        self.app.register_blueprint(bp)
        self.who = ("eva", "admin")

        @self.app.before_request
        def _who():
            g.username, g.user_role = self.who
        self.client = self.app.test_client()

    def test_settings_are_for_a_superadmin(self):
        for method, path in (("get", ""), ("post", ""), ("post", "/check")):
            self.assertEqual(getattr(self.client, method)("/api/integrations/app" + path, json={}).status_code, 403)
        self.who = ("root~", "superadmin")
        answer = self.client.get("/api/integrations/app").get_data(as_text=True)
        self.assertNotIn(ns.KEY, answer)
        self.assertNotIn(na._conf()["signing_key"], answer)
        self.assertEqual(self.client.post("/api/integrations/app/check").status_code, 200)
        r = self.client.post("/api/integrations/app", json={"on": True, "url": "http://notify.example.org"})
        self.assertEqual((r.status_code, r.get_json()["error"]), (400, "https"))
        self.service.status = 401
        self.assertEqual(self.client.post("/api/integrations/app/check").get_json()["error"], "refused")

    def check(self, **form):
        r = self.client.post("/api/integrations/app/check", json=form)
        return r.status_code, r.get_json().get("error")

    def test_the_form_is_checked_before_it_is_saved(self):
        self.who = ("root~", "superadmin")
        other = ns.Service()
        self.addCleanup(other.close)
        before, health = dict(na._conf()), dict(na._health)
        self.assertEqual(self.check(url=other.url + "/", source_key=ns.KEY), (200, None))
        self.assertEqual(self.check(url=other.url, source_key=ns.KEY + "x"), (502, "refused"))
        self.assertEqual(self.check(url=other.url, source_key="x"), (400, "source_key"))
        other.status = 503
        self.assertEqual(self.check(url=other.url, source_key=ns.KEY), (502, "no_answer"))
        self.assertEqual((self.service.calls, na._conf(), na._health), ([], before, health))

    def test_nothing_is_set_up_yet(self):
        self.who = ("root~", "superadmin")
        c = sqlite3.connect(state.DB_FILE)
        c.execute("DELETE FROM kv_settings WHERE key='notify_app'")
        c.commit()
        c.close()
        na._cache.update(db=None, conf={})
        self.assertEqual(self.check(url=self.service.url, source_key=ns.KEY), (200, None))
        self.assertEqual(self.check(url=self.service.url), (400, "source_key"))
        self.assertEqual(na._conf(), {})

    def test_the_stored_key_goes_only_to_the_stored_address(self):
        self.who = ("root~", "superadmin")
        other = ns.Service()
        self.addCleanup(other.close)
        self.assertEqual(self.check(url=other.url, source_key=""), (400, "source_key"))
        self.assertEqual(self.check(url=self.service.url.replace("127.0.0.1", "localhost")), (400, "source_key"))
        self.assertEqual((other.calls, self.service.calls), ([], []))
        self.assertEqual(self.check(url=self.service.url, source_key=""), (200, None))
        na.save({"on": False, "url": self.service.url})
        self.assertEqual(self.check(url=self.service.url), (200, None))        # switched off, the settings can be checked

    def test_the_check_has_the_same_rules_for_addresses(self):
        self.who = ("root~", "superadmin")
        with mock.patch.object(na, "_request") as sent:
            for url, why in (("http://notify.example.org", "https"), ("https://10.1.2.3", "private"), ("", "address"),
                             ("https://notify.example.org/x", "address")):
                self.assertEqual(self.check(url=url, source_key=ns.KEY), (400, why), url)
            sent.assert_not_called()
        # the name leads inside only when the connection is made
        with mock.patch.object(na, "url_problem", return_value=""), \
                mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.1.2.3", 443))]):
            self.assertEqual(self.check(url="https://notify.example.org", source_key=ns.KEY), (502, "private"))

    def test_the_refusal_names_the_setting(self):
        with open(os.path.join(os.path.dirname(na.__file__), "static", "i18n.js"), encoding="utf-8") as f:
            texts = [line for line in f if "phone_err_private:" in line]
        self.assertEqual(len(texts), 2)
        for line in texts:
            self.assertIn('notify_internal_hosts: [\\"{host}\\"]', line)
            self.assertIn("config.yaml", line)

    def test_a_phone_from_the_page(self):
        d = self.client.post("/api/me/phones/pair").get_json()
        self.assertTrue(d["uri"].startswith("sentinel-notify:1?u=http%3A%2F%2F127.0.0.1"))
        phone = ns.Phone(self.service, d["uri"], "<b>x</b>")
        found = self.client.get("/api/me/phones/pair").get_json()["device"]
        self.assertEqual(set(found), {"id", "name", "fingerprint"})
        self.assertEqual(self.client.post("/api/me/phones/pair/finish", json={"id": phone.id, "same": "yes"}).status_code, 400)
        self.assertEqual(self.client.post("/api/me/phones/pair/finish", json={"id": phone.id, "same": True}).status_code, 200)
        self.assertEqual([p["name"] for p in self.client.get("/api/me/phones").get_json()["phones"]], ["<b>x</b>"])
        self.assertEqual(self.client.post(f"/api/me/phones/{phone.id}/test").status_code, 200)
        self.assertEqual(phone.read()[0][1]["kind"], "test")
        self.who = ("jan", "superadmin")
        for method, path in (("delete", ""), ("post", "/test")):
            self.assertEqual(getattr(self.client, method)(f"/api/me/phones/{phone.id}{path}").status_code, 404)
        self.who = ("eva", "admin")
        self.assertTrue(self.client.delete(f"/api/me/phones/{phone.id}").get_json()["service_told"])

    def test_an_api_key_or_an_unknown_person_has_no_phones(self):
        for who in (("apikey:console", "admin"), ("nobody", "viewer")):
            self.who = who
            for method, path in (("get", ""), ("post", "/pair"), ("post", "/pair/finish")):
                self.assertEqual(getattr(self.client, method)("/api/me/phones" + path).status_code, 403)

    def test_the_way_is_offered_only_when_it_is_set_up(self):
        self.assertIn("app", self.client.get("/api/me/notify").get_json()["options"]["ways"])
        na.save({"on": False, "url": self.service.url})
        self.assertNotIn("app", self.client.get("/api/me/notify").get_json()["options"]["ways"])


def test_starts_without_the_library():
    """The import itself must not fail on a machine where PyNaCl is missing."""
    import subprocess
    code = ("import sys; sys.modules['nacl'] = None\nfrom sentinel import notify_app, notifier, user_notify\n"
            "from sentinel.routes import integrations\nassert notify_app.nacl is None and not notify_app.ready()")
    r = subprocess.run([sys.executable, "-c", code], cwd=_ROOT, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-1500:]


class TestStatistics(Base):
    def answer(self, dev):
        w = {"delivered": 3, "expired": 1, "dropped": 0, "refused": 0, "median": 2, "worst": 40}
        return {"now": int(time.time()), "phones": [{"id": dev, "connected": True, "seen": int(time.time()), "waiting": 2,
                                                     "day": w, "week": w},
                                                    {"id": "somebodyelse", "connected": True, "waiting": 9}],
                "total": {"connected": 1, "waiting": 2, "day": w, "week": w}, "hours": [[int(time.time()), 3, 1], ["x", 1, 1]]}

    def test_names_come_from_here_and_only_numbers_from_the_service(self):
        phone = self.phone()
        plain = self.service.answer
        self.service.answer = lambda m, p, b, a: (200, self.answer(phone.id)) if p == "/v1/stats" else plain(m, p, b, a)
        out = na.statistics()
        self.assertEqual((out["problem"], out["reachable"]), ("", True))
        [p] = out["stats"]["phones"]
        self.assertEqual((p["name"], p["user"], p["connected"], p["waiting"], p["day"]["delivered"]),
                         ("My phone", "eva", True, 2, 3))
        self.assertNotIn(phone.id, json.dumps(out))
        self.assertEqual(len(out["stats"]["hours"]), 1)
        self.store()
        self.finding()
        self.assertTrue(na.statistics()["last_sent"])
        na._health["sent"] = None

    def test_an_older_service(self):
        out = na.statistics()                  # the stand-in answers 404, as the service before 2026.12.004 does
        self.assertEqual((out["problem"], out["reachable"], out["stats"], out["needs"]), ("old", True, None, "2026.12.004"))
        self.assertIsNone(na.down())

    def test_a_service_that_does_not_work(self):
        self.service.status = 503
        out = na.statistics()
        self.assertEqual((out["problem"], out["reachable"]), ("no_answer", False))

    def test_only_a_superadmin(self):
        from flask import Blueprint
        from sentinel.routes import notify_app as routes
        app, bp = Flask(__name__), Blueprint("x", __name__)
        with mock.patch.object(routes, "requires_auth", lambda f: f):
            routes.register(bp, mock.Mock())
        app.register_blueprint(bp)
        role = []
        app.before_request(lambda: setattr(g, "user_role", role[-1]) or setattr(g, "username", "eva"))
        for name, status in (("viewer", 403), ("operator", 403), ("admin", 403), ("superadmin", 200)):
            role.append(name)
            self.assertEqual(app.test_client().get("/api/integrations/app/stats").status_code, status, name)
