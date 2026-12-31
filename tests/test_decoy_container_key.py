"""A Proxmox host reports reads of its containers' decoys next to its own: two findings, not one overwriting the other."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import finding_text, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

HOST, TOKEN = "pve-host-01", "d" * 64
OWN = f"AGENT|{HOST}|agent_decoy_read"
CT = OWN + "|containers"
FILE_MSG = ("The decoy file /root/.recovery-api.conf was read on 2026-12-24 10:00. It serves no purpose and only root "
            "can open it: check who was there (x).")
CT_MSG = ("A decoy file was read in container 101 (web) on 2026-12-24 10:00:00: /usr/bin/cat, command `cat on "
          "container, command x`, uid=0 (login 1000) pid 55; and other readers. In container 102 on 2026-12-24 "
          "10:01:00: unknown program, command `unknown`, uid=0 pid 7. Also in containers 106, 107. From the audit log "
          "of this Proxmox host; check who was there, the container reports the same read itself.")


def ev(target, status="CRITICAL", message=None):
    return {"plugin": "agent_decoy_read", "target": target, "status": status, "severity": "high",
            "message": message or (FILE_MSG if target == "file" else CT_MSG)}


class TestTwoFindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        state.register_new_agent(HOST, TOKEN, approved=True)
        for key in (OWN, CT):
            state.delete_problem(key)

    def _post(self, path, body):
        with patch("sentinel.notifier.notify"):
            r = self.client.post(path, json=body, headers={"Authorization": "Bearer " + TOKEN})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def _send(self, *events):
        self._post("/api/v1/agent/ingest", {"hostname": HOST, "events": list(events)})

    def _both(self):
        self.assertIn("/root/.recovery-api.conf", state.get_problem(OWN)["last_line"])
        self.assertTrue(state.get_problem(CT)["last_line"].startswith("A decoy file was read in container"))

    def test_they_do_not_overwrite_each_other(self):
        self._send(ev("file"), ev("containers"))
        self._both()
        self._send(ev("containers"), ev("file"))
        self._both()

    def test_bulk_ingest(self):
        self._post("/api/v1/ingest/bulk",
                   {"alerts": [{"hostname": HOST, "token": TOKEN, "events": [ev("file"), ev("containers")]}]})
        self._both()

    def test_other_plugins_and_targets_keep_the_old_key(self):
        self.assertEqual(utils.agent_issue_key("h", "agent_decoy_read", "file"), "AGENT|h|agent_decoy_read")
        self.assertEqual(utils.agent_issue_key("h", "agent_decoy_read", None), "AGENT|h|agent_decoy_read")
        self.assertEqual(utils.agent_issue_key("h", "agent_x", "containers"), "AGENT|h|agent_x")
        self.assertEqual(utils.key_plugin(CT), "agent_decoy_read")
        self.assertEqual(utils.key_plugin(OWN), "agent_decoy_read")
        self.assertEqual(utils.key_plugin("TELEMETRY_ANOMALY|cat|metric"), "metric")

    def test_only_a_person_closes_either(self):
        self._send(ev("file"), ev("containers"))
        for _ in range(5):                                  # ok, then silence: neither closes anything
            self._send(ev("file", "OK", "The read was reported."), ev("containers", "OK", "The read was reported."))
            self._send()
        self._both()
        self.assertTrue(state.is_human_only(CT))
        state.mark_resolved(CT, reason="manual", resolved_by="someone")
        self.assertIsNone(state.get_problem(CT))
        self.assertIsNotNone(state.get_problem(OWN))
        self._send(ev("containers"))
        state.mark_resolved(OWN, reason="manual", resolved_by="someone")
        self.assertIsNone(state.get_problem(OWN))
        self.assertIsNotNone(state.get_problem(CT))


class TestTexts(unittest.TestCase):
    def test_host_reported_readers(self):
        cs = finding_text.text(CT_MSG, "cs", plugin="agent_decoy_read")
        for part in ("Návnadový soubor byl přečten v kontejneru 101 (web) dne 2026-12-24 10:00:00: /usr/bin/cat",
                     "příkaz `cat on container, command x`", "(přihlášen jako 1000)", "; a další čtenáři",
                     ". V kontejneru 102 dne", "neznámý program", "příkaz `neznámý`",
                     ". Také v kontejnerech 106, 107.", "Z audit logu tohoto Proxmox hostitele"):
            self.assertIn(part, cs)
        self.assertEqual(finding_text.text(CT_MSG, "en", plugin="agent_decoy_read"), CT_MSG)

    def test_inside_a_container_and_no_record(self):
        head = ("The decoy file /root/x was read on 2026-12-24 10:00. It serves no purpose and only root can open it: "
                "check who was there (a backup or an antivirus scan reading it needs an exception or "
                "checks.decoy.enabled: false).")
        for tail, czech, english in (
            (" Who read it is not visible inside a container: the audit log belongs to its host. On a Proxmox host with "
             "an audit rule for this decoy, the agent of the host reports the reader.",
             "uvnitř kontejneru není vidět", "not visible inside a container"),
            (" Who read it is unknown: the audit log has no record of the access. Check that auditd is really writing "
             "(the time of the newest entry in its log).",
             "Ověřte, že auditd opravdu zapisuje", "Check that auditd is really writing"),
        ):
            self.assertIn(czech, finding_text.text(head + tail, "cs"))
            self.assertIn(english, finding_text.text(head + tail, "en"))


if __name__ == "__main__":
    unittest.main()
