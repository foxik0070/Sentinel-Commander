"""What the clients rely on: a finding key usable in a path, and the severity of a finding."""
import base64

import pytest

from sentinel import user_notify
from sentinel.scope_policy import decode_key

KEY = "DISK|h\u017e\u00ff\u00bf|/data?x"


def test_a_key_in_the_url_safe_alphabet_is_the_same_finding():
    std = base64.b64encode(KEY.encode()).decode()
    safe = base64.urlsafe_b64encode(KEY.encode()).decode()
    assert std != safe and "/" not in safe
    assert decode_key(std) == decode_key(safe) == decode_key(safe.rstrip("=")) == KEY


@pytest.mark.parametrize("bad", ["", "a b", "ab%2F", "ab=c", None])
def test_nothing_else_is_accepted(bad):
    with pytest.raises(ValueError):
        decode_key(bad)


@pytest.mark.parametrize("channel,severity,status,want", [
    ("Security", "critical", "active", "critical"), ("security", None, "CRITICAL", "critical"),
    ("security", None, "active", "high"), ("infra", "critical", "active", "critical"), ("infra", None, "active", "medium")])
def test_the_severity_sent_to_clients(channel, severity, status, want):
    assert user_notify.derive_severity(channel, severity, status) == want


@pytest.mark.parametrize("message,cs", [
    ("The SUID/SGID scan does not get through all of: /srv. There are too many files for its time limit.", "nestihne"),
    ("Security settings in the wrong place of the configuration have no effect: scan_cves (in checks.backup). They belong to "
     "checks.security (look at the indentation).", "špatném místě"),
    ("Web directories cannot be examined, the user of the agent may not read: /var/www/a. New scripts and web shells there are "
     "not seen.", "nesmí číst: /var/www/a"),
    ("Storage target '/mnt/a' does not answer (a hung network mount?), its capacity is not known.", "/mnt/a neodpovídá"),
    ("Package updates cannot be checked: apt-get ended with an error (exit code 100). E: broken", "kód 100"),
])
def test_new_agent_findings_have_a_czech_text(message, cs):
    from sentinel import finding_text
    assert cs in finding_text._text(message, "cs")
    assert cs not in finding_text._text(message, "en")


def test_a_closed_named_event_stays_closed_but_a_state_comes_back(tmp_path, monkeypatch):
    import json
    import sqlite3
    from sentinel import state_issues_lifecycle as lc
    path = str(tmp_path / "x.db")
    key = "AGENT|h|agent_security_suspicious_activity"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE problems (key TEXT, last_line TEXT, details TEXT)")
    conn.execute("CREATE TABLE closed_events (key TEXT, ident TEXT, closed_at TEXT, PRIMARY KEY (key, ident))")
    conn.execute("INSERT INTO problems VALUES (?,?,?)", (key, "New SUID", json.dumps({"details": {"event_ids": ["suid@1"]}})))
    lc.remember_closed_event(conn, key)
    conn.commit()
    monkeypatch.setattr(lc, "_get_conn", lambda: sqlite3.connect(path))
    assert lc.event_closed(key, "New SUID", ["suid@1"])
    assert not lc.event_closed(key, "New SUID", ["suid@1", "suid@2"])        # a further event
    assert not lc.event_closed(key, "New SUID")                              # a state without names: reported again
