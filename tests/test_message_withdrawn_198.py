"""A deleted message between people: its text goes also from the phones that got it."""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pytest.importorskip("nacl")
from sentinel import notifier, notify_app as na, people_messages as pm, people_notify as pn, state  # noqa: E402
from tests.test_people_notify import SECRET, Notify  # noqa: E402


class TestWithdrawn(Notify):
    def setUp(self):
        super().setUp()
        self.store({"app_on": True, "lang": "cs"})
        self.eva = self.phone()

    def delete(self, d, who="jan"):
        pm.delete(d["message"]["id"], who, "admin")
        pn.withdraw("m", d["message"]["id"])

    def flush(self):
        notifier._flush_group(next(k for k in notifier._groups if k[2:] == ("messages",)))

    def test_the_same_event_without_a_text_and_only_once(self):
        d = self.write()
        (head, _), = self.eva.read()
        self.delete(d)
        self.assertEqual(na.send_withdrawn(time.time()), 1)
        (gone, content), = self.eva.read()
        self.assertEqual(gone["event"], head["event"])
        self.assertGreater(gone["iat"], head["iat"])
        self.assertFalse(gone["urgent"])
        self.assertEqual({k: content[k] for k in ("what", "title", "text", "left", "gone")},
                         {"what": "withdrawn", "title": "", "text": "", "left": "", "gone": ["m%d" % d["message"]["id"]]})
        self.assertNotIn(SECRET, str(content))
        self.assertEqual(na.send_withdrawn(time.time()), 0)

    def test_the_regular_work_sends_it(self):
        d = self.write()
        self.eva.read()
        na._regular(time.time())
        self.delete(d)
        na._regular(time.time())
        self.assertIn("withdrawn", [c.get("what") for _h, c in self.eva.read()])

    def test_another_message_and_somebody_elses_deletion_change_nothing(self):
        d, other = self.write(), self.write("jina")
        self.eva.read()
        with self.assertRaises(pm.Refused):
            pm.delete(d["message"]["id"], "eva", "admin")
        self.assertEqual(na.send_withdrawn(time.time()), 0)
        self.delete(other)
        self.assertEqual(na.send_withdrawn(time.time()), 1)
        self.assertEqual(self.eva.read()[0][1]["gone"], ["m%d" % other["message"]["id"]])

    def test_the_numbers_are_not_mixed_up(self):
        d = self.write()
        self.eva.read()
        na._db(lambda c: c.execute("UPDATE app_events SET ref='#m12 #c1 '"))
        for ref in ("m1", "m2", "c12", "m%d" % (d["message"]["id"] + 100)):
            na.message_deleted(ref)
        self.assertEqual(na.send_withdrawn(time.time()), 0)

    def test_deleted_before_it_was_sent(self):
        self.write("prvni")
        b, c = self.write("druha", flush=False), self.write("treti", flush=False)
        self.eva.read()
        self.delete(b)
        self.flush()
        (_, content), = self.eva.read()
        self.assertEqual(content["text"], "treti")
        self.assertEqual(na.send_withdrawn(time.time()), 0)
        self.delete(c)
        self.assertEqual(na.send_withdrawn(time.time()), 1)

    def test_deleted_while_it_was_being_sent(self):
        real, told = na._post, []

        def post(messages):
            if not told:
                told.append(1)
                self.delete({"message": {"id": 1}})
                na.send_withdrawn(time.time())           # the phones are not known yet
            return real(messages)
        na._post = post
        self.addCleanup(setattr, na, "_post", real)
        self.write()
        self.assertEqual(na.send_withdrawn(time.time()), 1)
        # the phone was not connected: the service keeps only the newest message of an event
        self.assertEqual([c["what"] for _h, c in self.eva.read()], ["withdrawn"])

    def test_the_rest_of_one_notification(self):
        self.write("prvni")
        b, c = self.write("druha", flush=False), self.write("treti", flush=False)
        self.flush()
        self.eva.read()
        self.delete(b)
        na.send_withdrawn(time.time())
        (_, content), = self.eva.read()
        self.assertEqual((content["left"], content["title"], content["text"], content["talk"]), ("jan", "", "", str(c["talk"])))
        self.assertNotIn("treti", str(content))
        pm.mark_read(c["talk"], c["message"]["id"], "eva", "admin")
        self.delete(c)
        na.send_withdrawn(time.time())
        self.assertEqual(self.eva.read()[0][1]["left"], "")

    def test_the_service_was_down(self):
        d = self.write()
        self.eva.read()
        self.delete(d)
        real = na._post
        na._post = lambda m: (_ for _ in ()).throw(na.ServiceError("no_answer"))
        try:
            with self.assertRaises(na.ServiceError):
                na.send_withdrawn(time.time())
        finally:
            na._post = real
        self.assertEqual(na.send_withdrawn(time.time()), 1)

    def test_a_comment(self):
        key = self.finding()
        cid = state.add_issue_comment(key, "jan", "@eva " + SECRET)
        self.calm()
        pn.tell(["eva"], pm.finding_talk(key), "c", cid)
        self.eva.read()
        state.delete_issue_comment(cid)
        pn.withdraw("c", cid)
        na.send_withdrawn(time.time())
        self.assertEqual(self.eva.read()[0][1]["gone"], ["c%d" % cid])

    def test_the_clean_up_sends_nothing_and_the_end_of_findings_leaves_messages_alone(self):
        self.write()
        self.eva.read()
        pm._write(lambda c: c.execute("UPDATE people_messages SET created_at=datetime('now', '-40 days')"))
        pm.prune()
        na.send_resolved(time.time())
        self.assertEqual((na.send_withdrawn(time.time()), self.eva.read()), (0, []))
        self.assertEqual(na._db(lambda c: c.execute("SELECT count(*) FROM app_events").fetchone()[0]), 1)
        na.send_resolved(time.time() + 32 * 86400)
        self.assertEqual(na._db(lambda c: c.execute("SELECT count(*) FROM app_events").fetchone()[0]), 0)
