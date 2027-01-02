"""S-003 to S-011: calendar of duties, handover, notes of machines, watched addresses, inventory, monthly report,
findings entered by hand, labels as a filter of notifications."""
import base64
from datetime import datetime
from unittest import mock

import pytest

from sentinel import auth, config, duty, local_users, state, utils
from tests.test_scope_policy import _full_app

PASSWORD = "Example~secret~1"


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, path = _full_app()
    local_users.create("p2-admin", PASSWORD, "superadmin", "test")
    local_users.create("p2-viewer", PASSWORD, "viewer", "test")
    local_users.create("p2-operator", PASSWORD, "operator", "test")
    yield application
    state.DB_FILE = before


@pytest.fixture
def client(app, monkeypatch):
    monkeypatch.setattr(utils.security, "is_ip_banned", lambda *a: False)
    return app.test_client()


def as_(user):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{PASSWORD}".encode()).decode()}


def test_duty_calendar_key(client, monkeypatch):
    monkeypatch.setattr(config, "DUTY", {"url": "x", "people": {}})
    doc = {"months": {}, "people": {}}
    monkeypatch.setattr(duty, "_doc", lambda conf: doc)
    at = datetime(2026, 12, 16, 8, 0).astimezone()
    monkeypatch.setattr(duty, "_duties", lambda d, conf: [(at.date(), at, at.replace(hour=16), ["EVA", "JAN"])])
    monkeypatch.setattr(duty.duty_people, "note_of", lambda *a: "")
    monkeypatch.setattr(duty.duty_people, "logins_of", lambda conf, people, cell: [(cell, "p2-viewer" if cell == "JAN" else "p2-admin")])

    made = client.post("/api/duty/calendar", headers=as_("p2-viewer"))
    path = made.get_json()["path"]
    r = client.get(path)
    assert r.status_code == 200 and r.mimetype == "text/calendar"
    text = r.get_data(as_text=True)
    assert text.count("BEGIN:VEVENT") == 1 and "L2" in text and "L1" not in text and "\r\n" in text
    assert client.get("/duty/calendar.ics?key=wrong").status_code == 403
    assert client.delete("/api/duty/calendar", headers=as_("p2-viewer")).status_code == 200
    assert client.get(path).status_code == 403


def test_note_of_a_machine(client):
    from datetime import date, timedelta
    url, day = "/api/hosts/Web01/note", (date.today() + timedelta(days=3)).isoformat()
    assert client.post(url, headers=as_("p2-viewer"), json={"text": "x", "until": day}).status_code == 403
    assert client.post(url, headers=as_("p2-operator"), json={"text": "x", "until": "2000-01-01"}).status_code == 400
    assert client.post(url, headers=as_("p2-operator"), json={"text": "<b>moving</b>", "until": day}).status_code == 200
    assert client.get("/api/hosts/web01/note", headers=as_("p2-viewer")).get_json()["note"]["text"] == "<b>moving</b>"
    state.save_problem("P2|web01|note", {"status": "active", "channel_type": "infra", "host": "web01",
                                         "plugin_name": "manual", "last_line": "disk"})
    html = client.get("/api/modal_issues/all", headers=as_("p2-admin")).get_json()["html"]
    assert "&lt;b&gt;moving&lt;/b&gt;" in html and "host-note" in html
    key = base64.urlsafe_b64encode(b"P2|web01|note").decode()
    assert client.get(f"/api/issues/{key}/detail", headers=as_("p2-admin")).get_json()["host_note"]["until"] == day
    assert client.post(url, headers=as_("p2-operator"), json={"text": ""}).status_code == 200
    assert client.get(url, headers=as_("p2-admin")).get_json()["note"] is None


def test_manual_finding_is_kept_until_a_person_closes_it(client):
    from sentinel.state_issues_lifecycle import clock_may_close
    body = {"host": "printer-01", "text": "Smoke smell\nin the rack", "severity": "high"}
    assert client.post("/api/issues/manual", headers=as_("p2-viewer"), json=body).status_code == 403
    assert client.post("/api/issues/manual", headers=as_("p2-operator"), json={**body, "severity": "x"}).status_code == 400
    with mock.patch("sentinel.notifier.notify") as told, mock.patch("sentinel.background.submit",
                                                                    side_effect=lambda kind, f, *a, **k: f(*a, **k)):
        r = client.post("/api/issues/manual", headers=as_("p2-operator"), json=body)
    key = base64.urlsafe_b64decode(r.get_json()["key"]).decode()
    assert told.called and not clock_may_close(key)
    stored = state.get_problem(key)
    assert stored and "Smoke smell in the rack" in str(stored)


def test_handover(client):
    state.save_problem("P2|h1|new", {"status": "active", "channel_type": "infra", "host": "h1", "plugin_name": "manual", "last_line": "fresh"})
    state.save_problem("P2|h2|later", {"status": "active", "channel_type": "infra", "host": "h2", "plugin_name": "manual", "last_line": "later"})
    state.save_problem("P2|h3|root", {"status": "active", "channel_type": "root", "host": "h3", "plugin_name": "manual", "last_line": "secret"})
    conn = state._get_conn()
    conn.execute("UPDATE problems SET snoozed_until=datetime('now','+1 day') WHERE key='P2|h2|later'")
    conn.commit()
    conn.close()
    d = client.get("/api/handover", headers=as_("p2-viewer")).get_json()
    assert "fresh" in [x["text"] for x in d["new"]] and [x["host"] for x in d["snoozed"]] == ["h2"]
    assert "secret" not in str(d)


def test_inventory_csv(client):
    state.register_new_agent("inv-01", "t0ken~inv")
    state.set_agent_labels("inv-01", {"env": "=prod"})
    r = client.get("/api/export/agents.csv", headers=as_("p2-viewer"))
    text = r.get_data(as_text=True)
    assert r.status_code == 200 and "inv-01" in text and "env==prod" in text and "t0ken" not in text


def test_monthly_report(client):
    from sentinel import monthly_report
    conn = state._get_conn()
    conn.execute("INSERT INTO issue_history (key, channel_type, host, first_seen, resolved_at) VALUES "
                 "('P2|m|1','INFRA','<m1>','2026-03-01T10:00:00+00:00','2026-03-01T12:00:00+00:00'),"
                 "('P2|m|2','ROOT','hidden','2026-03-02T10:00:00+00:00','2026-03-02T11:00:00+00:00')")
    conn.commit()
    conn.close()
    r = client.get("/api/export/monthly.html?month=2026-03&lang=en", headers=as_("p2-viewer"))
    page = r.get_data(as_text=True)
    assert r.status_code == 200 and "2.0 h" in page and "&lt;m1&gt;" in page and "hidden" not in page and "<script" not in page
    assert client.get("/api/export/monthly.html?month=x", headers=as_("p2-viewer")).status_code == 400
    assert monthly_report.month_of("", datetime(2027, 1, 5).date()).isoformat() == "2026-12-01"


def test_watched_addresses(client, monkeypatch, tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("instance_name: x\n")
    monkeypatch.setattr(config, "CONFIG_PATH", str(cfg))
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(config, "HEARTBEAT_URLS", [{"name": "web", "url": "https://example.org/", "expect_status": 204}])
    monkeypatch.setattr(config, "DNS_CHECKS", ["example.org"])
    url, h = "/api/config/watched", as_("p2-admin")
    assert client.get(url, headers=as_("p2-operator")).status_code == 403
    assert client.get(url, headers=h).get_json()["dns_checks"] == [{"domain": "example.org", "types": ["A"]}]
    bad = {"heartbeat_urls": [{"name": "f", "url": "file:///etc/passwd"}]}
    assert client.post(url, headers=h, json=bad).status_code == 400
    body = {"heartbeat_urls": [{"name": "web", "url": "https://example.org/h", "timeout_s": "5", "failures": ""}],
            "dns_checks": [{"domain": "example.org", "types": ["a", "mx"]}]}
    assert client.post(url, headers=h, json=body).status_code == 200
    assert config.HEARTBEAT_URLS == [{"name": "web", "url": "https://example.org/h", "timeout_s": 5, "expect_status": 204}]
    assert "MX" in cfg.read_text()


def test_watched_addresses_without_a_name_and_too_many(client, monkeypatch, tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("instance_name: x\n")
    monkeypatch.setattr(config, "CONFIG_PATH", str(cfg))
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(config, "HEARTBEAT_URLS", [{"url": "https://example.org/"}])
    monkeypatch.setattr(config, "DNS_CHECKS", [])
    url, h = "/api/config/watched", as_("p2-admin")
    # the page writes one line per entry and drops a line without a name: an unnamed entry must come with one
    assert client.get(url, headers=h).get_json()["heartbeat_urls"][0]["name"] == "heartbeat"
    many = {"dns_checks": [{"domain": "h%d.example.org" % n} for n in range(101)]}
    assert client.post(url, headers=h, json=many).status_code == 400
    assert config.HEARTBEAT_URLS == [{"url": "https://example.org/"}]


def test_monthly_report_names_the_areas():
    from sentinel import monthly_report
    assert monthly_report._area("agent", "cs") == "Agenti" and monthly_report._area("maintenance", "en") == "Maintenance"


def test_networks_of_a_key_are_refused_in_the_language_of_the_page(client):
    r = client.post("/api/apikeys", headers=as_("p2-admin"), json={"name": "n", "networks": ["x"], "lang": "cs"})
    assert r.status_code == 400 and "Sítě" in r.get_json()["error"]


def test_the_chat_says_that_ai_is_switched_off(client, monkeypatch):
    monkeypatch.setattr(config, "OLLAMA_URL", "")
    r = client.post("/api/chat/stream", headers=as_("p2-admin"), json={"message": "what is wrong", "lang": "en"})
    assert r.status_code == 503 and "AI is switched off" in r.get_json()["reply"]


def test_labels_filter_notifications():
    from sentinel import user_notify as un
    state.register_new_agent("lab-01", "t0ken~lab")
    state.set_agent_labels("lab-01", {"env": "prod"})
    assert un._host_matches({"hosts": ["label:env=prod"]}, "lab-01", "")
    assert un._host_matches({"hosts": ["label:PROD"]}, "lab-01", "")
    assert not un._host_matches({"hosts": ["label:env=test"]}, "lab-01", "")
    assert un._server_rule({"servers": [{"pattern": "label:env=*", "min_severity": "high"}]}, "lab-01")["min_severity"] == "high"
