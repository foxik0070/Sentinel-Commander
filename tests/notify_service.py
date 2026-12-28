"""A small stand-in for the service sentinel-notify and for phones, following its PROTOCOL.md. Listens on loopback."""
import base64
import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nacl.bindings
import nacl.public
import nacl.signing

KEY = "src_0011223344556677_" + "k" * 43


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def raw(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Phone:
    def __init__(self, service, qr_uri, name="Phone"):
        import urllib.parse
        q = dict(urllib.parse.parse_qsl(qr_uri.split("?", 1)[1]))
        self.service, self.sign_public, self.instance, self.url = service, raw(q["k"]), q["n"], q["u"]
        self.private = nacl.public.PrivateKey.generate()
        self.seen = set()
        self.id = service.pair(q["c"], b64(bytes(self.private.public_key)), name)

    @property
    def fingerprint(self):
        h = hashlib.sha256(b"sentinel-notify-fp-v1" + self.sign_public + bytes(self.private.public_key)).hexdigest()[:20]
        return " ".join(h[i:i + 4] for i in range(0, 20, 4))

    def open(self, message):
        """(head, content) of a message for this phone, with every check of the protocol."""
        plain = nacl.public.SealedBox(self.private).decrypt(raw(message["box"]))
        sig, text = plain[:64], plain[64:]
        nacl.signing.VerifyKey(self.sign_public).verify(
            b"sentinel-notify-msg-v1" + bytes(self.private.public_key) + hashlib.sha256(message["head"].encode()).digest() + text, sig)
        head = json.loads(message["head"])
        assert head["v"] == 1 and head["dev"] == self.id and head["exp"] > time.time() and len(text) % 1024 == 0
        return head, json.loads(nacl.bindings.sodium_unpad(text, 1024))

    def read(self):
        """Everything new that waits; the service deletes it then."""
        out = []
        for m in self.service.waiting(self.id):
            head, content = self.open(m)
            if head["id"] not in self.seen:
                out.append((head, content))
            self.seen.add(head["id"])
            self.service.delete(head["id"])
        return out


class Service:
    def __init__(self):
        self.codes, self.devices, self.queue, self.calls = set(), {}, [], []
        self.status = None                     # an HTTP status every request gets
        self.refuse = None                     # an error every message gets inside a good answer
        self.lose = False                      # does what it is asked and closes the connection without an answer
        self.lock = threading.Lock()
        service = self

        class Handler(BaseHTTPRequestHandler):
            def _do(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                with service.lock:
                    status, answer = service.answer(self.command, self.path, json.loads(body or "{}"),
                                                    self.headers.get("Authorization"))
                if service.lose:
                    self.close_connection = True
                    return
                blob = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(blob)))
                self.end_headers()
                self.wfile.write(blob)
            do_GET = do_POST = do_DELETE = _do

            def log_message(self, *a):
                pass
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.http.server_port
        threading.Thread(target=self.http.serve_forever, args=(0.02,), daemon=True).start()

    def close(self):
        self.http.shutdown()
        self.http.server_close()

    def answer(self, method, path, body, authorization):
        self.calls.append((method, path.split("?")[0]))
        if self.status:
            return self.status, {"error": "unauthorized"}
        if authorization != "Bearer " + KEY:
            return 401, {"error": "unauthorized"}
        if (method, path) == ("POST", "/v1/pairings"):
            code = b64(secrets.token_bytes(16))
            self.codes.add(code)
            return 200, {"pairing": secrets.token_hex(8), "code": code, "expires": int(time.time()) + 600}
        if (method, path) == ("GET", "/v1/devices"):
            return 200, {"devices": list(self.devices.values())}
        if path.startswith("/v1/devices/"):
            dev = path.split("/")[3]
            if dev not in self.devices:
                return 404, {"error": "not_found"}
            if method == "DELETE":
                del self.devices[dev]
                self.queue = [m for m in self.queue if m["device"] != dev]
            else:
                self.devices[dev]["state"] = "active"
            return 200, {"ok": True}
        if path == "/v1/messages":
            results = []
            for m in body["messages"]:
                head, d = json.loads(m["head"]), self.devices.get(m["device"])
                error = self.refuse or "not_found" if self.refuse or not d else "conflict" if d["state"] != "active" else None
                waiting = [json.loads(q["head"]) for q in self.queue if q["device"] == m["device"]]
                if not error and not any(w["id"] == head["id"] or (w["event"] == head["event"] and w["iat"] > head["iat"])
                                         for w in waiting):
                    self.queue = [q for q in self.queue if (q["device"], json.loads(q["head"])["event"]) != (m["device"], head["event"])]
                    self.queue.append(m)
                results.append({"id": head["id"], "ok": not error, "error": error})
            return 200, {"results": results}
        if path == "/v1/alive":
            return 200, {"ok": True}
        return 404, {"error": "not_found"}

    def pair(self, code, public_key, name):
        with self.lock:
            self.codes.remove(code)
            dev = secrets.token_hex(8)
            self.devices[dev] = {"id": dev, "name": name, "public_key": public_key, "state": "pending"}
            return dev

    def waiting(self, dev):
        with self.lock:
            return [m for m in self.queue if m["device"] == dev]

    def delete(self, mid):
        with self.lock:
            self.queue = [m for m in self.queue if json.loads(m["head"])["id"] != mid]
