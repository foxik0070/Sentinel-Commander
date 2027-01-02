"""CI: a Sentinel with nothing configured starts, passes --check-config and serves /login. Exit 0 = yes.

Everything it writes goes into a temporary directory. Run from the repository root: python tests/smoke_start.py
"""
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

LIMIT = 120     # seconds


def prepare(root):
    """A configuration with nothing in it under `root` -> (the loaded server module, its port)."""
    os.environ["SENTINEL_DB_DIR"] = str(root / "db")
    for name in ("logs", "data", "plugins"):
        (root / name).mkdir()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # nothing but the places a fresh package would create, a port of its own and a changed default password
    (root / "config.yaml").write_text(
        f"log_dir: {root}/logs\ndata_dir: {root}/data\nplugin_dir: {root}/plugins\n"
        f"knowledge_base_file: {root}/data/kb.txt\nsecurity_log_file: {root}/logs/security.log\n"
        f"web:\n  host: 127.0.0.1\n  port: {port}\n  user: smoke\n  password: smoke~start~only\n")
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from sentinel import config
    config.CONFIG_PATH = root / "config.yaml"
    config.load_config()
    config.MAIN_LOG_FILE, config.OLLAMA_LOG_FILE = f"{root}/logs/sentinel.log", f"{root}/logs/ollama.log"
    from sentinel import __main__ as app
    return app, port


def main():
    app, port = prepare(Path(tempfile.mkdtemp(prefix="sentinel-smoke-")))
    if app._check_config():
        print("smoke: --check-config refused the configuration")
        return 1

    def ask():
        end = time.monotonic() + LIMIT
        last = None
        while time.monotonic() < end:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=5) as r:
                    if r.status == 200 and b"<form" in r.read():
                        print("smoke: /login answers")
                        sys.stdout.flush()
                        os._exit(0)
            except Exception as e:
                last = e
            time.sleep(1)
        print(f"smoke: /login did not answer within {LIMIT} s: {last}")
        sys.stdout.flush()
        os._exit(1)

    threading.Thread(target=ask, daemon=True).start()
    sys.argv = ["sentinel"]
    app.main()
    print("smoke: the server stopped by itself")
    return 1


if __name__ == "__main__":
    sys.exit(main())
