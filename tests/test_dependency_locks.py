"""The package installs only what the locks hold (packaging/lock.py): they must agree with requirements.txt."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("py", ["311", "312", "313"])
def test_every_pinned_dependency_is_in_the_lock_with_hashes(py):
    lock = (ROOT / f"requirements-py{py}.lock").read_text(encoding="utf-8")
    held = {re.sub(r"[-_.]+", "-", n).lower(): v for n, v in re.findall(r"^(\S+)==(\S+) \\\n    --hash=sha256:[0-9a-f]{64}", lock, re.M)}
    assert len(held) == len(re.findall(r"^\S+==", lock, re.M)), "a package without a hash"
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        m = re.match(r"([A-Za-z0-9._-]+)(?:\[\w+\])?(==|>=)([0-9.]+)(?:; python_version (>=|<) \"3\.11\")?\s*$", line.split("#")[0].strip())
        if not m or m[4] == "<":      # a marker for interpreters older than any that has a lock
            assert m or not line.split("#")[0].strip(), line
            continue
        version = held.get(re.sub(r"[-_.]+", "-", m[1]).lower())
        assert version and (version == m[3] or m[2] == ">="), f"{line}: the lock has {version}, run packaging/lock.py"
