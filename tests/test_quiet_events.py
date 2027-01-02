"""Fewer messages: an expected change of system files, one kernel seen by several containers and an attack that was
blocked by itself go to the daily digest; whatever is not certain is still announced."""
import copy
import unittest
from unittest import mock

from sentinel import aegis_block, config, notifier, quiet_events, state, user_notify
from tests.test_user_notify import _DB, _s

KEY, OTHER = "SHA256:" + "a" * 43, "SHA256:" + "b" * 43
DEPLOY = {"at": "12:00 UTC", "user": "root", "from": "192.0.2.10", "method": "publickey", "key": KEY}
CHANGE = {"path": "/etc/systemd/system/web.service", "mtime": "2026-12-27 12:01 UTC", "added": ["User=web"],
          "logged_in": ["root (192.0.2.10, sshd)"], "logins": [DEPLOY], "checked_before": 60}
PLUGIN = "agent_security_file_change"


def _change(**kw):
    return dict(copy.deepcopy(CHANGE), **kw)


class Rule(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(config, "DEPLOYMENT_LOGINS", [{"from": "192.0.2.10", "key": KEY}])
        p.start()
        self.addCleanup(p.stop)
        quiet_events._kernels.clear()
        self.addCleanup(quiet_events._kernels.clear)

    def test_change_by_the_known_deployment(self):
        self.assertTrue(quiet_events.from_deployment([_change(), _change(logged_in=[])]))
        self.assertTrue(quiet_events.from_deployment([_change(logins=[dict(DEPLOY, **{"from": "::ffff:192.0.2.10"})])]))

    def test_a_file_the_deployment_removed(self):
        self.assertTrue(quiet_events.from_deployment([_change(mtime=None, added=[], removed=["(file removed)"])]))

    def test_everything_else_is_announced(self):
        for name, change in {
                "no login": _change(logins=[]),
                "nothing about logins": {k: v for k, v in CHANGE.items() if k != "logins"},
                "another key": _change(logins=[dict(DEPLOY, key=OTHER)]),
                "another address": _change(logins=[dict(DEPLOY, **{"from": "192.0.2.11"})]),
                "a password": _change(logins=[dict(DEPLOY, method="password", key="")]),
                "somebody else too": _change(logins=[DEPLOY, dict(DEPLOY, **{"from": "198.51.100.7"})]),
                "a full list": _change(logins=[DEPLOY] * 6),
                "an older session": _change(logged_in=["root (192.0.2.10, sshd)", "alice (198.51.100.7, pts/0)"]),
                "a console": _change(logged_in=["root (tty1)"]),
                "a session without a source": _change(logged_in=["root"]),
                "an older agent": {k: v for k, v in CHANGE.items() if k != "checked_before"},
                "unknown content": _change(details=None),
                "a key of root": _change(path="/root/.ssh/authorized_keys"),
                "a user's crontab": _change(path="/var/spool/cron/crontabs/alice"),
                "a user's key": _change(path="/home/alice/.ssh/authorized_keys"),
                "UID 0": _change(path="/etc/passwd", added=[], changed=["alice (uid 1000 -> 0: x)"]),
                "a new account": _change(path="/etc/passwd", added=["toor"]),
                "the check before was long ago": _change(checked_before=4000),
                "a list that is none": _change(logged_in=5), "changes that are none": _change(changed=7),
                "sessions unknown": _change(logged_in=None),
                "too many sessions": _change(logged_in=["root (192.0.2.10, sshd)"] * 10),
                "nonsense": "x"}.items():
            with self.subTest(name):
                self.assertFalse(quiet_events.from_deployment([_change(), change]))
        self.assertFalse(quiet_events.from_deployment([]))
        self.assertFalse(quiet_events.is_quiet(PLUGIN, {"code": "file_changed", "params": {"files": [CHANGE], "dropped": 3}}))

    def test_nothing_is_quiet_without_a_complete_setting(self):
        for bad in (None, [], "x", ["192.0.2.10"], [{"from": "192.0.2.10"}], [{"key": KEY}], [{"from": "any", "key": KEY}],
                    [{"from": "192.0.2.10", "key": "SHA256:abc"}]):
            with mock.patch.object(config, "DEPLOYMENT_LOGINS", bad):
                self.assertFalse(quiet_events.from_deployment([CHANGE]), bad)

    def test_a_module_is_announced_once_for_containers_and_always_for_the_machine(self):
        def quiet(container, kernel="k1"):
            event = {"target": "kernel_modules", "params": {"container": container, "kernel": kernel}}
            out = quiet_events.is_quiet("AGENT_SECURITY_SUSPICIOUS_ACTIVITY", event)
            if not out:
                quiet_events.announced("AGENT_SECURITY_SUSPICIOUS_ACTIVITY", event)
            return out
        self.assertEqual([quiet(True), quiet(True), quiet(False), quiet(True, "k2")], [False, True, False, False])
        self.assertFalse(quiet_events.is_quiet("agent_security_suspicious_activity", {"target": "kernel_modules"}))
        quiet_events._kernels["k1"] -= 1801
        self.assertFalse(quiet(True))


class Messages(_DB):
    def setUp(self):
        super().setUp()
        self.sent = []
        user = [("boss", "admin", dict(_s(ha_on=True, ha_url="http://ha", categories=["security"]), stored_role="admin"), "enc")]
        for p in (mock.patch.object(user_notify, "_all_users", return_value=user),
                  mock.patch.object(user_notify, "_current_role", side_effect=lambda u, r: r),
                  mock.patch.object(user_notify, "_decrypt", return_value="w"),
                  mock.patch.object(user_notify, "_scope_allows", return_value=True),
                  mock.patch.object(user_notify, "send_ha", side_effect=lambda *a, **k: self.sent.append(a[2:])),
                  mock.patch.object(notifier, "_teams_url", lambda channel: "https://hooks.example.org/x"),
                  mock.patch.object(notifier, "_send_teams", side_effect=lambda *a, **k: self.sent.append(a)),
                  mock.patch.object(config, "NOTIFY_CHANNELS", ("security",)),
                  mock.patch.object(config, "DEPLOYMENT_LOGINS", [{"from": "192.0.2.10", "key": KEY}])):
            p.start()
            self.addCleanup(p.stop)
        notifier._file_change_sent.clear()

    def _queued(self):
        c = state._get_conn()
        try:
            return c.execute("SELECT username, plugin, host FROM notify_digest").fetchall()
        finally:
            c.close()

    def test_a_quiet_event_waits_for_the_digest_and_a_critical_one_does_not(self):
        notifier.notify("k1", "security", "web-1", "x", plugin=PLUGIN, quiet=True)
        self.assertEqual((self.sent, [tuple(r) for r in self._queued()]), ([], [("boss", PLUGIN, "web-1")]))
        notifier.notify("k2", "security", "web-1", "x", severity="critical", plugin=PLUGIN, quiet=True)
        self.assertTrue(self.sent)
        self.assertEqual(len(self._queued()), 1)

    def test_a_quiet_event_does_not_silence_the_next_one(self):
        notifier.notify("k1", "security", "web-1", "x", plugin=PLUGIN, quiet=True)
        notifier.notify("k1", "security", "web-1", "x", plugin=PLUGIN)
        self.assertTrue(self.sent)

    def test_a_further_change_by_the_deployment(self):
        notifier.notify_file_change("AGENT|web-1|" + PLUGIN, "security", "web-1", [CHANGE])
        self.assertEqual((self.sent, len(self._queued())), ([], 1))
        notifier.notify_file_change("AGENT|web-1|" + PLUGIN, "security", "web-1", [_change(logins=[])])
        self.assertTrue(self.sent)

    def test_a_new_finding_passes_the_verdict(self):
        event = {"code": "file_changed", "params": {"files": [CHANGE]}}
        with mock.patch("sentinel.background.submit") as submit:
            for host, files in (("web-1", [CHANGE]), ("web-2", [_change(logins=[])])):
                state.save_problem("AGENT|%s|%s" % (host, PLUGIN), {
                    "details": dict(event, params={"files": files}), "status": "WARNING", "channel_type": "security",
                    "host": host, "last_line": "changed", "plugin_name": PLUGIN})
        self.assertEqual([c.kwargs["quiet"] for c in submit.call_args_list if c.args[0] == "notify"], [True, False])

    def test_a_finding_opened_quietly_announces_the_first_other_thing(self):
        plugin = "agent_security_suspicious_activity"

        def report(host, target, params=None, ids=None):
            with mock.patch("sentinel.background.submit") as submit:
                state.save_problem("AGENT|%s|%s" % (host, plugin), {
                    "details": {"target": target, "params": params, "event_ids": ids, "status": "WARNING", "message": target},
                    "status": "WARNING", "channel_type": "security", "host": host, "last_line": target, "plugin_name": plugin})
            return [c.kwargs["quiet"] for c in submit.call_args_list if c.args[0] == "notify"]
        module = {"container": True, "kernel": "k1"}
        quiet_events._kernels.clear()
        self.assertEqual(report("ct1", "kernel_modules", module), [False])
        self.assertEqual(report("ct2", "kernel_modules", module), [True])
        self.assertEqual(report("ct3", "kernel_modules", module, ["m@1"]), [True])
        quiet_events._kernels.clear()                                       # half an hour later, or after a restart
        self.assertEqual(report("ct3", "kernel_modules", module, ["m@1"]), [])
        self.assertEqual(report("ct3", "kernel_modules", module, ["m@1", "n@2"]), [False])
        self.assertEqual(report("ct2", "process_in_tmp"), [False])
        self.assertEqual(report("ct2", "process_in_tmp"), [])

    def test_containers_keep_a_finding_each_only_the_message_is_one(self):
        """By design (#60): "once per machine's containers" is about messages. Every machine that reports the module has
        its own finding, which a person closes there; the others are marked quiet and go to the daily digest."""
        quiet_events._kernels.clear()
        self.addCleanup(quiet_events._kernels.clear)
        hosts = ["ct%d" % i for i in range(5)]
        with mock.patch("sentinel.background.submit") as submit, mock.patch("sentinel.background.submit_urgent"):
            for host in hosts:
                state.save_problem("AGENT|%s|kernel_modules" % host, {
                    "details": {"target": "kernel_modules", "params": {"container": True, "kernel": "same"}},
                    "status": "WARNING", "channel_type": "security", "host": host, "last_line": "module",
                    "plugin_name": "agent_security_suspicious_activity"})
        self.assertEqual([c.kwargs["quiet"] for c in submit.call_args_list if c.args[0] == "notify"],
                         [False, True, True, True, True])
        self.assertEqual(sorted(i["host"] for i in state.get_active_issues()), hosts)

    def test_a_quiet_event_is_told_even_when_its_finding_is_closed(self):
        key = "AGENT|web-1|" + PLUGIN
        with mock.patch("sentinel.background.submit"), mock.patch("sentinel.background.submit_urgent"):
            state.save_problem(key, {"status": "WARNING", "channel_type": "security", "host": "web-1", "last_line": "x",
                                     "plugin_name": PLUGIN})
        notifier.notify(key, "security", "web-1", "x", plugin=PLUGIN, quiet=True)
        state.resolve_problem(key)
        self.assertEqual(user_notify.send_digests(), 1)

    def test_the_digest_names_the_machines(self):
        user_notify.queue_digest([("boss", "agent_process_zombie_monitor", "t", "Zombie procesů: 7.", h)
                                  for h in ("web-1", "web-2", "web-2", "a", "b", "c", "d")])
        self.assertEqual(user_notify.send_digests(), 1)
        self.assertIn("Zombie procesy ×7 — web-2 (2×), a, b, c, d a další (1)", self.sent[0][1])

    def test_an_attack_blocked_by_itself(self):
        out, own = "203.0.113.9", "192.0.2.20"
        aegis_block._recent.clear()

        def offer(src, dest, blocked, known=False, **kw):
            self.sent.clear()
            with mock.patch.object(aegis_block, "_blocked", return_value=known), \
                 mock.patch.object(aegis_block, "external_ip", return_value=out), \
                 mock.patch.object(aegis_block, "_rate_ok", return_value=True), \
                 mock.patch.object(aegis_block, "settings", return_value=dict(aegis_block.settings(), offer_ha=True)):
                aegis_block.offer(dict({"id": 1, "sid": 5, "signature": "ET X", "src_ip": src, "dest_ip": dest}, **kw), "probe", blocked)
            return len(self.sent)
        self.assertEqual(offer(out, own, (True, "")), 0)
        self.assertEqual(offer(out, own, None, known=True), 0)
        self.assertEqual([tuple(r) for r in self._queued()], [("boss", "aegis_ids", "probe")])      # one line a day
        self.assertEqual(offer(own, out, None, known=True), 1)          # our own device talks to the blocked address
        self.assertEqual(offer(own, out, (True, "")), 1)
        self.assertEqual(offer(out, own, (False, "router")), 1)         # the block failed
        self.assertEqual(offer(out, own, (True, ""), direction="to_client"), 1)
        self.assertEqual(offer(out, own, (True, ""), category="Successful Administrator Privilege Gain"), 1)
