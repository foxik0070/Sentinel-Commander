"""The page gets its live connection back: after a refusal too, and with one attempt for two events."""
import os
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_reconnect_logic():
    script = os.path.join(HERE, "..", "sentinel", "static", "script-core.js")
    r = subprocess.run(["node", os.path.join(HERE, "socket_reconnect.js"), script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
