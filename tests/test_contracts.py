"""Contract between the reporting components and the server (S-041).

tests/contracts/<component>.json is one report as that component sends it. Every field of a sample has to name here
what the server does with it: a field the server stops storing, or a new one it silently drops, fails the test. The
samples change together with the sender (its repository), never to make this test pass.
"""
import json
import os

import pytest

from sentinel import config, state, state_aegis, state_overwatch, utils
from tests.test_scope_policy import _full_app

TOKEN = "contract~token" + "0" * 40


def sample(name):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "contracts", name + ".json"), encoding="utf-8") as f:
        out = json.load(f)
    out.pop("_sender")
    return out


@pytest.fixture
def server(monkeypatch):
    before = state.DB_FILE
    app, db = _full_app()
    monkeypatch.setattr(utils.security, "check_rate_limit", lambda *a, **k: True)
    monkeypatch.setattr(config, "ALERT_INTEGRATION_ENABLED", True, raising=False)
    yield app.test_client()
    state.DB_FILE = before
    os.unlink(db)


def _row(sql, *args):
    c = state._get_conn()
    try:
        return c.execute(sql, args).fetchone()
    finally:
        c.close()


def _agent(host, column):
    return _row(f"SELECT {column} FROM agents WHERE hostname=?", host)[0]


def _check(report, checks):
    """`checks`: field -> function that says it arrived, or a text saying why the server does not keep it."""
    assert set(report) == set(checks), "a field of the sample has nobody saying what happens to it"
    lost = [k for k, v in checks.items() if callable(v) and not v()]
    assert not lost, f"sent and not stored: {lost}"


def test_agent(server):
    r = sample("agent")
    state.register_new_agent(r["hostname"], TOKEN)
    answer = server.post("/api/v1/agent/ingest", json=r, headers={"Authorization": "Bearer " + TOKEN})
    assert answer.get_json()["status"] == "success", answer.get_data()
    found = [p for p in state.get_active_issues() if p.get("host") == "web-1"]
    _check(r, {
        "hostname": lambda: _agent("web-1", "status") == "ONLINE",
        "events": lambda: len(found) == 1 and "/data" in found[0]["last_line"] and found[0]["plugin_name"] == "agent_disk_monitor",
        "agent_version": lambda: _agent("web-1", "agent_version") == r["agent_version"],
        "privilege": lambda: _agent("web-1", "privilege"),
        "os_name": lambda: _agent("web-1", "os_name") == r["os_name"],
        "os_id": lambda: _agent("web-1", "os_id") == r["os_id"],
        "coverage": lambda: _agent("web-1", "coverage"),
        "metrics": lambda: _row("SELECT 1 FROM telemetry WHERE metric='contract_metric'") or state._telemetry_buffer,
        "capabilities": "kept in memory for the choice of what to send back (agent_protocol)",
        "timestamp": "used only for the delay of the data",
    })


def test_alert(server):
    r = sample("alert")
    state.register_new_agent(r["hostname"], TOKEN)
    answer = server.post("/api/v1/agent/ingest", json=r, headers={"Authorization": "Bearer " + TOKEN})
    assert answer.get_json()["status"] == "success", answer.get_data()
    found = [p for p in state.get_active_issues() if p.get("host") == r["hostname"]]
    _check(r, {"hostname": lambda: _agent(r["hostname"], "status") == "ONLINE",
               "events": lambda: len(found) == 1 and "192.0.2.7" in found[0]["last_line"] and found[0]["severity"]})


def test_aegis(server):
    r = sample("aegis")
    state.register_new_agent(r["host"], TOKEN)
    state_aegis.introduce(r["host"], r["version"])
    state_aegis.set_trusted(r["host"])
    answer = server.post("/api/aegis/ingest", json=r, headers={"X-Aegis-Token": TOKEN})
    assert answer.get_json()["status"] == "ok", answer.get_data()
    sensor = state_aegis.sensors()[0]

    def names(kind):
        return _row("SELECT 1 FROM aegis_names WHERE host=? AND kind=?", r["host"], kind)
    _check(r, {
        "host": lambda: sensor["host"] == r["host"],
        "version": lambda: sensor["version"] == r["version"],
        "status": lambda: sensor["status"]["suricata_rss"] == 1000,
        "ports": lambda: sensor["ports"]["br0"]["rx_bytes"] == 1000,
        "suricata": lambda: sensor["suricata"]["packets"] == 100,
        "hw": lambda: sensor["hw"]["temps"] == {"soc": 45.0},
        "alerts": lambda: _row("SELECT 1 FROM aegis_alerts WHERE sid=2000001 AND dest_port=443"),
        "flows": lambda: _row("SELECT 1 FROM aegis_traffic WHERE ip='192.0.2.10' AND bytes_in=900"),
        "macs": lambda: _row("SELECT 1 FROM aegis_devices WHERE mac='02:00:00:00:00:01'"),
        "dns": lambda: names("dns"), "tls": lambda: names("tls"), "http": lambda: names("http"),
        "command_results": "empty in the sample; updates aegis_commands",
        "blocklist": lambda: sensor["status"].get("blocklist") is not None,
        "settings": "kept only when the sensor states its network (aegis_sensor_config)",
        "protocol": "version of the format, not stored",
        "interval": "not stored",
        "ts": "clock of the sensor, used for the age of the alerts",
    })


def test_overwatch(server):
    r = sample("overwatch")
    state.register_new_agent(r["host"], TOKEN, category="overwatch")
    answer = server.post("/api/overwatch/ingest", json=r, headers={"X-Overwatch-Token": TOKEN})
    body = answer.get_json()
    assert body["status"] == "ok", answer.get_data()
    found = [p for p in state.get_active_issues() if p.get("key", "").startswith("OVERWATCH|")]
    _check(r, {
        "host": lambda: found and found[0]["host"] == r["host"],
        "cluster": lambda: found and found[0]["key"].split("|")[1] == r["cluster"],
        "uzly": lambda: body["uzlu"] == 1 and len(state_overwatch.nodes()) == 1,
        "nalezy": lambda: len(found) == 1 and "contract reason" in found[0]["last_line"],
        "oblasti": "which areas this pass evaluated: only those may close findings",
        "pas": lambda: body["pas"] == r["pas"],
        "verze_overwatch": "not stored by this route (the report through the agent carries agent_version)",
    })
