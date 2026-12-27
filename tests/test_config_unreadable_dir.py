"""A configuration directory closed for the account (a sandboxed runner, a wrong mode) must not stop the start."""
from pathlib import Path

from sentinel import config


def test_a_closed_directory_is_a_missing_configuration(monkeypatch, tmp_path):
    import os
    real = os.stat

    def stat(path, *a, **k):
        if str(path).startswith("/closed/"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *a, **k)
    monkeypatch.setattr(os, "stat", stat)
    monkeypatch.setattr(config, "CONFIG_PATH", Path("/closed/config.yaml"))
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    assert "does not exist" in config._load_config_file()
