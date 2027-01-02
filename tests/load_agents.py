"""Load test of the intake (S-040): a real server, many agents reporting at once. Prints one JSON line.

    python tests/load_agents.py                 # 200 agents, 5 reports each, 20 at a time
    python tests/load_agents.py --agents 20 --rounds 2

CPU and RAM are those of the server process (Linux); the times are of one report from sending to the answer, which
comes only after it is stored. Everything is written into a temporary directory.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKS = ("cpu memory disk inode load uptime services ntp zombie ports updates certificates backups raid smart").split()


def token(i):
    return f"load~token~{i:04d}" + "0" * 40


def serve(root, agents):
    sys.path.insert(0, HERE)
    import smoke_start
    app, port = smoke_start.prepare(Path(root))
    from sentinel import state
    state.init_db()
    for i in range(agents):
        state.register_new_agent(f"load-{i:04d}", token(i), approved=True)
    Path(root, "port").write_text(str(port))
    sys.argv = ["sentinel"]
    app.main()


def report(i, round_no):
    events = [{"plugin": f"agent_{c}_monitor", "status": "ok", "message": f"{c} is fine"} for c in CHECKS]
    if (i + round_no) % 10 == 0:        # some machines have something to say
        events[2] = {"plugin": "agent_disk_monitor", "status": "active", "target": "/data",
                     "message": "Storage target '/data' has exceeded warning capacity threshold. Space Used: 91.0%, Inodes Used: 5.0%."}
    return {"hostname": f"load-{i:04d}", "agent_version": "load", "events": events,
            "metrics": {"cpu": 10 + i % 50, "mem": 40, "load": 0.5}}


def send(port, i, round_no):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/agent/ingest", data=json.dumps(report(i, round_no)).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token(i)}"})
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            ok = json.load(r).get("status") == "success"
    except Exception:
        ok = False
    return ok, (time.monotonic() - start) * 1000


def usage(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    with open(f"/proc/{pid}/status") as f:
        peak = next(int(line.split()[1]) for line in f if line.startswith("VmHWM:"))
    return cpu, peak / 1024


def run(agents, rounds, parallel):
    root = tempfile.mkdtemp(prefix="sentinel-load-")
    log = open(os.path.join(root, "server.out"), "w+")
    server = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--serve", root, "--agents", str(agents)],
                              stdout=log, stderr=subprocess.STDOUT)
    try:
        end = time.monotonic() + 300
        while True:
            try:
                port = int(Path(root, "port").read_text())
                urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=5).close()
                break
            except Exception:
                if server.poll() is not None or time.monotonic() > end:
                    log.seek(0)
                    raise SystemExit("the server did not start:\n" + log.read()[-3000:])
                time.sleep(1)
        cpu0, _ = usage(server.pid)
        start = time.monotonic()
        with ThreadPoolExecutor(parallel) as pool:
            results = list(pool.map(lambda a: send(port, a[1], a[0]), [(r, i) for r in range(rounds) for i in range(agents)]))
        wall = time.monotonic() - start
        cpu1, peak = usage(server.pid)
        times = sorted(ms for _, ms in results)
        return {"agents": agents, "reports": len(results), "stored": sum(ok for ok, _ in results), "seconds": round(wall, 1),
                "ms_median": round(times[len(times) // 2]), "ms_p95": round(times[int(len(times) * 0.95)]),
                "ms_max": round(times[-1]), "server_cpu_seconds": round(cpu1 - cpu0, 1),
                "cpu_ms_per_report": round((cpu1 - cpu0) * 1000 / len(results), 1), "server_peak_rss_mb": round(peak)}
    finally:
        server.terminate()
        try:
            server.wait(30)
        except subprocess.TimeoutExpired:
            server.kill()
        log.close()
        shutil.rmtree(root, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--agents", type=int, default=200)
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--parallel", type=int, default=20)
    p.add_argument("--serve", help=argparse.SUPPRESS)
    a = p.parse_args()
    if a.serve:
        return serve(a.serve, a.agents)
    out = run(a.agents, a.rounds, a.parallel)
    print(json.dumps(out))
    return 0 if out["stored"] == out["reports"] else 1


if __name__ == "__main__":
    sys.exit(main())
