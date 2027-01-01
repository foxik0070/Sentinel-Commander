"""The chat answer is finished and kept even when the model is slow and the client has gone."""
import json
import threading
import time
from unittest import mock

from sentinel import chat_answers
from tests.test_audit_198 import _Boss


class _Slow:
    """A gateway that does not stream: silent until released, then everything at once."""
    status_code = 200

    def __init__(self):
        self.go = threading.Event()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_lines(self):
        self.go.wait(10)
        yield b'data: ' + json.dumps({"choices": [{"delta": {"content": "late answer"}}]}).encode()


class SlowAnswer(_Boss):
    def setUp(self):
        super().setUp()
        svc = self.svc
        svc.llm_semaphore, svc._ai_req_lock = threading.Semaphore(1), threading.Lock()
        svc.active_ai_requests, svc._ai_req_seq = {}, 0
        self.slow = _Slow()
        self.addCleanup(self.slow.go.set)
        for p in (mock.patch("sentinel.routes.chat.requests.post", return_value=self.slow),
                  mock.patch("sentinel.rag.rag_system.search", return_value=""),
                  mock.patch.object(chat_answers, "KEEPALIVE_S", 0.05),
                  mock.patch("sentinel.utils.security.check_rate_limit", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def ask(self):
        return self.client.post("/api/chat/stream", headers=self.boss, json={"message": "why?"}, buffered=False)

    def pending(self):
        return self.client.get("/api/chat/pending", headers=self.boss).get_json()["answers"]

    def done(self):
        for _ in range(200):
            found = self.pending()
            if found and all(a["status"] == "done" for a in found):
                return found
            time.sleep(0.02)
        self.fail("not finished")

    def test_keepalive_then_answer_then_confirmed(self):
        stream = iter(self.ask().response)
        first = json.loads(next(stream).decode()[5:])
        self.assertEqual(next(stream), b": keep-alive\n\n")
        self.slow.go.set()
        rest = b"".join(stream).decode()
        self.assertIn("late answer", rest)
        self.assertIn('"done": true', rest)
        self.assertEqual(self.pending()[-1]["id"], first["id"])
        self.client.post("/api/chat/pending/ack", headers=self.boss, json={"id": first["id"]})
        self.assertNotIn(first["id"], [a["id"] for a in self.pending()])

    def test_client_gone_answer_is_finished_and_kept(self):
        response = self.ask()
        next(iter(response.response))
        response.close()
        self.assertEqual(self.pending()[-1]["status"], "running")
        self.slow.go.set()
        self.assertEqual(self.done()[-1]["answer"], "late answer")
        for _ in range(100):
            if "late answer" in self.svc.conv_history("boss", -5, 0):
                break
            time.sleep(0.02)
        self.assertIn("Sentinel: late answer", self.svc.conv_history("boss", -5, 0))
        self.assertEqual(self.svc.chat_queue_depth, 0)

    def test_waiting_answers_are_limited(self):
        for _ in range(chat_answers.MAX_RUNNING_PER_USER):
            self.ask().close()
        refused = self.ask()
        self.assertEqual(refused.status_code, 429)
        self.assertTrue(refused.get_json()["reply"])
        self.slow.go.set()
        self.done()
