"""The load test of the intake stays runnable (tests/load_agents.py; the full 200 agents are run by hand)."""
import json
import os
import subprocess
import sys


def test_a_small_run_stores_every_report_and_measures_it():
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "load_agents.py")
    r = subprocess.run([sys.executable, script, "--agents", "5", "--rounds", "2", "--parallel", "5"],
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["stored"] == out["reports"] == 10 and out["server_peak_rss_mb"] > 0
