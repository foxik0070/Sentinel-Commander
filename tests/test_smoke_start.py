"""A fresh installation starts: empty configuration, --check-config and /login (tests/smoke_start.py, also a CI step)."""
import os
import subprocess
import sys


def test_a_server_with_an_empty_configuration_serves_the_login_page():
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smoke_start.py")
    r = subprocess.run([sys.executable, script], capture_output=True, text=True, timeout=240)
    assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]
