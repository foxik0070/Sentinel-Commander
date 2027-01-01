"""Chat answers that outlive the connection which asked for them.

A slow model may send nothing for minutes and a phone or proxy then drops the stream. The answer is therefore produced
in its own thread; the response only relays it, with keep-alive comments, and the result waits here until the browser
confirms it has shown it. In memory only, like the conversation history.
"""
import itertools
import queue
import threading
import time

KEEPALIVE_S = 10
MAX_RUNNING_PER_USER = 2
MAX_RUNNING = 8                 # one thread each; the model itself is limited by llm_semaphore
MAX_ANSWER_CHARS = 200_000
MAX_ANSWER_S = 1800             # a model that trickles forever is cut off
KEEP_DONE = 2                   # finished, unconfirmed answers kept per user


class Answers:
    def __init__(self):
        self._lock = threading.Lock()
        self._ids = itertools.count(int(time.time()))       # no reuse of an id after a restart
        self._jobs = {}                                     # user -> [job]

    def begin(self, user, question):
        """A new job, or None when too many answers are being produced already."""
        with self._lock:
            mine = self._jobs.get(user, [])
            running = sum(j["status"] == "running" for jobs in self._jobs.values() for j in jobs)
            if running >= MAX_RUNNING or sum(j["status"] == "running" for j in mine) >= MAX_RUNNING_PER_USER:
                return None
            done = [j for j in mine if j["status"] == "done"][-KEEP_DONE:]
            job = {"id": next(self._ids), "question": question[:300], "status": "running", "started": time.time(),
                   "answer": "", "warning_html": "", "duration": None}
            self._jobs[user] = done + [j for j in mine if j["status"] == "running"] + [job]
            return job

    def finish(self, job, answer, warning_html, duration):
        with self._lock:
            job.update(status="done", answer=answer, warning_html=warning_html, duration=duration)

    def pending(self, user):
        with self._lock:
            return [{**{k: v for k, v in j.items() if k != "started"}, "seconds": int(time.time() - j["started"])}
                    for j in self._jobs.get(user, [])]

    def confirm(self, user, job_id):
        with self._lock:
            self._jobs[user] = [j for j in self._jobs.get(user, []) if j["id"] != job_id or j["status"] != "done"]


def relay(events):
    """Runs the generator `events` to its end in a thread and returns a generator of the same SSE events."""
    out, gone = queue.Queue(), threading.Event()            # bounded by MAX_ANSWER_CHARS of the producer

    def produce():
        try:
            for event in events:
                if not gone.is_set():
                    out.put(event)
        finally:
            out.put(None)

    threading.Thread(target=produce, name="chat-answer", daemon=True).start()

    def stream():
        try:
            while True:
                try:
                    event = out.get(timeout=KEEPALIVE_S)
                except queue.Empty:
                    yield ": keep-alive\n\n"
                    continue
                if event is None:
                    return
                yield event
        finally:
            gone.set()

    return stream()
