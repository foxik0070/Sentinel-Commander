"""Grafana and AlertManager webhooks: states that are no alarm, warning and info severities (S-053, S-054)."""
import os
from unittest import mock

from sentinel import state
from tests.test_routes import _create_test_app


def test_inbound():
    original = state.DB_FILE
    app, tmp = _create_test_app()
    try:
        from sentinel.routes import integrations
        assert [integrations._severity(s) for s in ("warning", "INFO", "critical")] == ["medium", "low", "critical"]
        saved = []
        with mock.patch.object(state, "save_problem", lambda k, d, *a, **kw: saved.append((k, d))), \
             mock.patch.object(integrations, "_verify_webhook_auth", lambda *a: True):
            app.register_blueprint(integrations.create_blueprint(app.sentinel_service))
            client = app.test_client()
            for st in ("paused", "pending", "no_data"):
                assert client.post("/api/inbound/grafana", json={"state": st, "ruleName": "r"}).status_code == 200
            assert not saved
            client.post("/api/inbound/grafana", json={"state": "alerting", "ruleName": "r"})
            client.post("/api/inbound/alertmanager", json={"alerts": [{"labels": {"severity": "warning"}}]})
            client.post("/api/inbound/grafana", json={"alerts": [{"labels": {"severity": "info"}}]})
        assert [d.get("severity") for _, d in saved] == [None, "medium", "low"]
    finally:
        state.DB_FILE = original
        os.unlink(tmp)
