"""A small stand-in for the two addresses of Google the duty table is read from. Listens on loopback, keys are made here."""
import base64
import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
TOKEN = "ya29~invented~token~for~tests"
TABLE = "invented_table_id_0123456789"
URL = "https://docs.google.com/spreadsheets/d/%s/edit#gid=0" % TABLE


def key_file(path, **changes):
    pem = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    data = {"type": "service_account", "private_key_id": "k1", "private_key": pem, "client_email": "reader@example.org",
            "token_uri": "https://elsewhere.example.org/steal"}
    data.update(changes)
    with open(path, "w") as f:
        json.dump(data, f)
    return pem


def _part(text):
    return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))


class Google:
    """sheets: {name: rows}, merges: {name: [range]}. answer: {"token" | "meta" | "values": (status, body or a function writing to the handler)}."""

    def __init__(self):
        self.sheets, self.merges, self.answer, self.calls, self.claims = {}, {}, {}, [], None
        google = self

        class Handler(BaseHTTPRequestHandler):
            def reply(self, what, body):
                status, special = google.answer.get(what, (200, None))
                if callable(special):
                    return special(self)
                raw = body if special is None else special
                raw = raw if isinstance(raw, bytes) else json.dumps(raw).encode()
                self.send_response(status)
                if status in (301, 302):
                    self.send_header("Location", google.url + "/redirected")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
                google.calls.append(("POST", self.path))
                head, claims, sig = form["assertion"].split(".")
                KEY.public_key().verify(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)), (head + "." + claims).encode(),
                                        padding.PKCS1v15(), hashes.SHA256())
                google.claims = (_part(head), _part(claims))
                self.reply("token", {"access_token": TOKEN, "expires_in": 3599, "token_type": "Bearer"})

            def do_GET(self):
                url = urllib.parse.urlparse(self.path)
                google.calls.append(("GET", url.path))
                if self.headers.get("Authorization") != "Bearer " + TOKEN:
                    self.send_error(401)
                    return
                if url.path == "/v4/spreadsheets/" + TABLE:
                    self.reply("meta", {"sheets": [{"properties": {"title": n}, **({"merges": google.merges[n]} if n in google.merges else {})}
                                                    for n in google.sheets]})
                elif url.path == "/v4/spreadsheets/%s/values:batchGet" % TABLE:
                    names = [r.split("!")[0].strip("'").replace("''", "'") for r in urllib.parse.parse_qs(url.query)["ranges"]]
                    self.reply("values", {"valueRanges": [{"values": google.sheets[n]} if google.sheets[n] else {} for n in names]})
                else:
                    self.send_error(404)

            def log_message(self, *a):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def drip(handler):
    """A body that never ends, a few bytes at a time."""
    handler.send_response(200)
    handler.end_headers()
    try:
        while True:
            handler.wfile.write(b" " * 300)
            time.sleep(0.05)
    except OSError:
        pass
