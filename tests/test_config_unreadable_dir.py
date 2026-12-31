"""A configuration directory closed for the account: the import (a sandboxed test runner) passes, the service refuses to
start, because default values would hide the mistake behind an empty server."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from sentinel import config


def test_a_closed_directory_is_not_a_missing_configuration(monkeypatch, tmp_path):
    real = Path.stat

    def stat(path, *a, **k):
        if str(path).startswith("/closed/"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *a, **k)
    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setattr(config, "CONFIG_PATH", Path("/closed/config.yaml"))
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    assert "not accessible" in config._load_config_file()
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "none" / "config.yaml")
    assert config.not_accessible() == "" and "does not exist" in config._load_config_file()


CLOSED = """if 1:
    import builtins, os, pathlib, sys
    def closed(real):
        def call(path, *a, **k):
            if str(path).startswith("/etc/sentinel"):
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, *a, **k)
        return call
    pathlib.Path.stat = closed(pathlib.Path.stat)
    builtins.open = closed(open)
"""


def _run(code):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {k: v for k, v in os.environ.items() if not k.startswith("SENTINEL_")}
    return subprocess.run([sys.executable, "-c", CLOSED + code], capture_output=True, text=True, timeout=60, cwd=root, env=env)


def test_the_import_passes_and_says_what_is_wrong():
    out = _run("    from sentinel import config; print('started', config.WEB_HOST, config.LOAD_ERROR)")
    assert "started 127.0.0.1 /etc/sentinel/config.yaml is not accessible" in out.stdout, out.stdout + out.stderr


@pytest.mark.parametrize("arg", [[], ["--check-config"]])
def test_the_service_refuses_to_start(arg):
    out = _run("    sys.argv = ['sentinel'] + %r\n    from sentinel import __main__ as m; m.main()" % arg)
    assert out.returncode == 1 and "not accessible" in out.stdout + out.stderr, out.stdout + out.stderr
