"""deploy/sentinel-update finishes a run that was cut short before it starts a new one."""
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "sentinel-update"


def run(tmp_path, audit, configure_rc=0):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls"
    stubs = {
        "dpkg": 'echo "dpkg $*" >> %s\n[ "$1" = --audit ] && { printf "%%s" "%s"; exit 0; }\nexit %d\n' % (log, audit, configure_rc),
        "apt-get": 'echo "apt-get $*" >> %s\necho "2 upgraded, 0 newly installed."\n' % log,
        "fuser": "exit 1\n",
    }
    for name, body in stubs.items():
        (bin_dir / name).write_text("#!/bin/sh\n" + body)
        (bin_dir / name).chmod(0o755)
    script = tmp_path / "sentinel-update"
    text = SCRIPT.read_text().replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PATH=%s:/usr/bin:/bin" % bin_dir)
    script.write_text(text)
    proc = subprocess.run(["sh", str(script)], capture_output=True, text=True, timeout=30)
    return proc, log.read_text().splitlines()


def test_nothing_is_configured_when_dpkg_is_clean(tmp_path):
    proc, calls = run(tmp_path, "")
    assert proc.returncode == 0 and "status=ok upgraded=2" in proc.stdout
    assert not any("--configure" in c for c in calls)


def test_an_interrupted_run_is_finished_first(tmp_path):
    proc, calls = run(tmp_path, "half configured: systemd")
    assert proc.returncode == 0
    configure = next(i for i, c in enumerate(calls) if "--configure -a" in c)
    assert "--force-confold" in calls[configure]
    assert configure < next(i for i, c in enumerate(calls) if c.startswith("apt-get"))


def test_a_repair_that_fails_is_reported_and_nothing_is_upgraded(tmp_path):
    proc, calls = run(tmp_path, "half configured: systemd", configure_rc=1)
    assert proc.returncode == 11 and "status=failed upgraded=0" in proc.stdout
    assert not any(c.startswith("apt-get") for c in calls)
