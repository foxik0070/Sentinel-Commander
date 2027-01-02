"""What agent 2027.01.004 sends: Czech texts of its findings, names of its checks, time of buffered events."""
from datetime import datetime, timedelta, timezone

import pytest

from sentinel import finding_text as ft, state, state_issues_lifecycle as lifecycle

MESSAGES = [
    'checks.mounts: entry number 2 has no "path" and is not checked.',
    "checks.mounts: every entry is checked.",
    "Kernel setting that gives root to whoever set it: the module loader (kernel.modprobe) is '/tmp/x'.",
    "Kernel settings are as expected.",
    "Another program listens on a standard port: port 443: example.",
    "Ports 22, 80 and 443 are served by the programs known there.",
    "Where the agent reports or whose approvals it obeys changed (fingerprints, old -> new): server address a -> b. Check that the change was made by you or your automation.",
    "The server address and the approval key are unchanged.",
    "Service 'example' listed in checks.services does not exist on this machine. Correct the name or remove it from the list.",
    "Service 'example' is back to normal configuration matrix.",
    "ext4 has recorded file system errors (sda1 3). Check the disk and run fsck.",
    "ext4 records no file system errors.",
    "ZFS pool not healthy: tank (DEGRADED). See zpool status.",
    "All ZFS pools are online.",
    "btrfs counts device errors: data device sda (write_io_errs 2). See btrfs device stats.",
    "btrfs counts no device errors.",
    "Drive '/dev/sda': the last self-test failed (read failure). Back up and replace the drive.",
    "Drive '/dev/sda': the last self-test did not fail.",
    "UPS 'ups1' on mains power (status: OL).",
    "Network interface errors are growing on eth0 (100 or more in ten minutes, checks.network.interface_errors_warn). Check the cable, the switch port and the card.",
    "Network interface errors are no longer growing.",
    "Warning: Tasks wait for memory: pressure is above 20 % of the time (checks.system.pressure_warn_percent.memory).",
    "Pressure on memory is back below the limit.",
    "Timer 'backup.timer' does not exist on this machine. Check: systemctl list-timers backup.timer.",
    "Timer 'backup.timer' is not active. Check: systemctl list-timers backup.timer.",
    "Timer 'backup.timer' has not run for more than 26 hours (max_age_hours). Check: systemctl list-timers backup.timer.",
    "Timer 'backup.timer' runs again.",
    "SSL Certificate target 'port:443' cannot be checked: no TLS connection to 127.0.0.1:443 (OSError).",
    "Network Firewall Pressure. High connection tracking table utilization detected. Threshold 80 % (checks.network.conntrack_warn_percent).",
]


@pytest.mark.parametrize("message", MESSAGES)
def test_the_message_is_said_in_czech(message):
    cs = ft.text(message, "cs")
    assert cs != message and cs != ft.text(message, "en"), cs


def test_the_crossed_limit_stays_in_the_translated_sentence():
    ram = "RAM utilization has exceeded critical threshold (95%). Threshold 95 % (checks.memory.crit_percent)."
    assert "Mez 95 % (checks.memory.crit_percent)." in ft.text(ram, "cs")
    temp = "Warning: High temperature: 81.0C. Sensor chosen automatically, threshold 80 C (checks.temperature.warn)."
    assert "Mez 80 C" in ft.text(temp, "cs") and "Vysoká teplota" in ft.text(temp, "cs")


def test_the_new_checks_have_names():
    for plugin in ("pool_monitor", "filesystem_errors", "network_interface_monitor", "network_port_owner",
                   "pressure_monitor", "timer_monitor", "security_kernel_settings", "config_entries"):
        assert "agent_" + plugin in ft.DETECTOR_NAMES


def test_a_closed_change_of_a_standard_port_does_not_come_back(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "s.db"))
    state.init_db()
    key = "AGENT|web-1|agent_network_port_owner"
    state.save_problem(key, {"status": "active", "channel_type": "security", "host": "web-1",
                             "plugin_name": "agent_network_port_owner", "last_line": "Another program",
                             "details": {"event_ids": ["port@1"]}})
    c = state._get_conn()
    try:
        lifecycle.remember_closed_event(c, key)
        c.commit()
    finally:
        c.close()
    assert lifecycle.event_closed(key, "Another program", ["port@1"])
    assert not lifecycle.event_closed(key, "Another program", ["port@2"])


def test_a_buffered_event_starts_when_it_was_seen(tmp_path, monkeypatch):
    from sentinel.state_issues_problems import backdate_first_seen
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "s.db"))
    state.init_db()
    key = "AGENT|web-1|agent_disk_monitor"
    state.save_problem(key, {"status": "active", "channel_type": "agent", "host": "web-1", "plugin_name": "agent_disk_monitor",
                             "last_line": "disk full"})

    def first():
        c = state._get_conn()
        try:
            return c.execute("SELECT first_seen FROM problems WHERE key=?", (key,)).fetchone()[0]
        finally:
            c.close()
    before = first()
    now = datetime.now(timezone.utc)
    for ignored in ("nonsense", now.isoformat(), (now - timedelta(days=30)).isoformat(), "2027-01-01T10:00:00"):
        backdate_first_seen(key, ignored)
        assert first() == before
    seen = (now - timedelta(hours=3)).isoformat()
    backdate_first_seen(key, seen)
    assert first() == seen
