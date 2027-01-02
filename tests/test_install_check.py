"""Self-check of the installation: what is flagged, what is not, and that the texts exist in both languages."""
import os
from pathlib import Path

import pytest

from sentinel import config, finding_text, install_check


@pytest.fixture
def clean(monkeypatch, tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("web: {}\n"); cfg.chmod(0o640)
    data = tmp_path / "data"; data.mkdir(); data.chmod(0o750)
    monkeypatch.setattr(config, "CONFIG_PATH", cfg)
    monkeypatch.setattr(config, "DATA_DIR", str(data))
    monkeypatch.setattr(config, "WEB_HOST", "127.0.0.1")
    monkeypatch.setattr(config, "HTTPS_ENABLED", False)
    monkeypatch.setattr(config, "INITIAL_PASSWORD_ACTIVE", False)
    monkeypatch.setattr(config, "WEB_PASS", "$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234")
    monkeypatch.setattr(config, "LDAP_ENABLED", False)
    monkeypatch.setattr(config, "TRUSTED_PROXIES", ["127.0.0.1", "::1"])
    return tmp_path


def test_a_sound_installation_has_no_findings(clean):
    assert install_check.check() == {}


def test_initial_password_is_reported(clean, monkeypatch):
    monkeypatch.setattr(config, "INITIAL_PASSWORD_ACTIVE", True)
    assert "initial_password" in install_check.check()


def test_plain_http_on_a_network_address(clean, monkeypatch):
    monkeypatch.setattr(config, "WEB_HOST", "0.0.0.0")
    assert "plain_http" in install_check.check()
    monkeypatch.setattr(config, "HTTPS_ENABLED", True)                       # TLS fixes it
    assert "plain_http" not in install_check.check()
    monkeypatch.setattr(config, "HTTPS_ENABLED", False)
    monkeypatch.setattr(config, "TRUSTED_PROXIES", ["127.0.0.1", "10.0.0.5"])   # a proxy in front of it
    assert "plain_http" not in install_check.check()


def test_loopback_is_never_plain_http_exposure(clean, monkeypatch):
    for h in ("127.0.0.1", "::1", "localhost"):
        monkeypatch.setattr(config, "WEB_HOST", h)
        assert "plain_http" not in install_check.check()


def test_config_and_secret_file_permissions(clean, monkeypatch):
    config.CONFIG_PATH.chmod(0o644)
    assert "config_readable" in install_check.check()
    config.CONFIG_PATH.chmod(0o640)
    key = Path(config.DATA_DIR) / "client_api_key"; key.write_text("x"); key.chmod(0o640)
    assert "secret_files" in install_check.check()
    key.chmod(0o600)
    assert "secret_files" not in install_check.check()


def test_data_dir_open_to_others(clean):
    Path(config.DATA_DIR).chmod(0o755)
    assert "data_dir_open" in install_check.check()


def test_plaintext_web_password_is_a_low_finding(clean, monkeypatch):
    monkeypatch.setattr(config, "WEB_PASS", "a-real-but-readable-password")
    assert install_check.check().get("plaintext_password") == config.WEB_USER
    monkeypatch.setattr(config, "WEB_PASS", "$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234")
    assert "plaintext_password" not in install_check.check()
    assert install_check.SEVERITY["plaintext_password"] == "low"


def test_plain_ldap(clean, monkeypatch):
    monkeypatch.setattr(config, "LDAP_ENABLED", True); monkeypatch.setattr(config, "LDAP_USE_SSL", False)
    monkeypatch.setattr(config, "LDAP_HOST", "ldap.example.org")
    assert "ldap_plain" in install_check.check()
    monkeypatch.setattr(config, "LDAP_HOST", "ldaps://ldap.example.org")
    assert "ldap_plain" not in install_check.check()


def test_every_check_has_a_severity_and_a_text_in_both_languages():
    # the messages report() writes must be recognised by the catalog, otherwise the UI shows raw English
    for cid in install_check.SEVERITY:
        msg = f"Insecure installation [{cid}]: /some/where (0644)"
        cs = finding_text.text(msg, "cs", plugin="sentinel_self_check")
        en = finding_text.text(msg, "en", plugin="sentinel_self_check")
        assert cs != msg and en != msg and cs != en, cid
        assert "/some/where" in cs and "/some/where" in en
    assert set(install_check.SEVERITY) >= {"initial_password", "plain_http", "config_readable", "secret_files", "data_dir_open", "ldap_plain"}


def test_readable_database_backup_and_ssh_key(clean, monkeypatch, tmp_path):
    from sentinel import state_base
    d = tmp_path / "open"; d.mkdir(); d.chmod(0o755)
    db = d / "sentinel_state.db"; db.write_text(""); db.chmod(0o644)
    key = d / "id_ed25519"; key.write_text(""); key.chmod(0o640)
    (d / "backups").mkdir(); (d / "backups").chmod(0o755)
    backup = d / "backups" / "sentinel_backup_20270101_000000.tar.gz"; backup.write_text(""); backup.chmod(0o604)
    monkeypatch.setattr(state_base, "_db_file", lambda: str(db))
    monkeypatch.setattr(config, "SSH_KEY_PATH", str(key))
    monkeypatch.setattr(config, "BACKUP", {}, raising=False)
    found = install_check.check()
    assert str(db) in found["db_readable"] and str(backup) in found["db_readable"] and "id_ed25519" in found["ssh_key_open"]
    for cid in ("db_readable", "ssh_key_open"):
        line = f"Insecure installation [{cid}]: {found[cid]}"
        assert finding_text.text(line, "cs") != finding_text.text(line, "en") != line
    for p, mode in ((db, 0o640), (key, 0o600), (backup, 0o600)):
        p.chmod(mode)
    assert "db_readable" not in install_check.check() and "ssh_key_open" not in install_check.check()
    db.chmod(0o644); d.chmod(0o750)                      # nobody else can get to it
    assert "db_readable" not in install_check.check()
