"""The `coverage` object of an agent's report is kept, kept short, and shown with the machine."""
import base64
import json
from unittest.mock import patch

import pytest

from sentinel import agent_coverage, config, state
from tests.test_routes import _create_test_app


def test_hostile_values_are_cut_and_wrong_shapes_ignored():
    assert agent_coverage.clean(None) == "" and agent_coverage.clean({"enabled": "all"}) == ""
    got = agent_coverage.shown(agent_coverage.clean(
        {"enabled": ["a\x00b", 7, "x" * 500] + ["c"] * 500, "failing": "no", "missing": {"k" * 500: "<img>" * 500}}))
    assert got["enabled"][0] == "ab" and len(got["enabled"][1]) == 80 and len(got["enabled"]) < 100
    assert got["failing"] == []
    assert [(len(k), len(v)) for k, v in got["missing"].items()] == [(80, 200)]
    assert agent_coverage.shown("") is None and agent_coverage.shown("{broken") is None


@pytest.fixture
def client():
    original = state.DB_FILE
    app, _ = _create_test_app()
    yield app.test_client()
    state.DB_FILE = original


def test_a_report_stores_it_and_the_detail_shows_it(client):
    state.register_new_agent("box-1", "tok~box~1")
    report = {"enabled": ["posture", "security.monitor_ports"], "missing": {"security.monitor_ports": "ss is not installed"},
              "failing": [], "hash": "abc"}
    admin = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
    for extra in ({"coverage": report}, {}):                  # the next report without it keeps what was said
        with patch("threading.Thread"):
            r = client.post("/api/v1/agent/ingest", data=json.dumps({"hostname": "box-1", "events": [], **extra}),
                            headers={"Authorization": "Bearer tok~box~1", "Content-Type": "application/json"})
        assert r.status_code == 200, r.get_data(as_text=True)
        got = client.get("/api/agents/box-1/detail", headers=admin).get_json()["agent"]["coverage"]
        assert got == {k: report[k] for k in ("enabled", "missing", "failing")}
    listed = client.get("/api/agents/list", headers=admin).get_json()["agents"]
    assert listed and all("coverage" not in a for a in listed)
