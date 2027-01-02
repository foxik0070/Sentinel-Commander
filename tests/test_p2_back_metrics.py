"""/metrics: Bearer token, unchanged machine names, counts by severity, health of Sentinel itself (S-021, 022, 048, 049)."""
import os
from unittest import mock

from sentinel import config, state
from tests.test_routes import _create_test_app


def test_metrics():
    original = state.DB_FILE
    app, tmp = _create_test_app()
    try:
        for host, token in (("web-01", "a" * 64), ("web.01", "b" * 64)):
            state.register_new_agent(host, token)
        state.save_problem("T|web-01|x", {"status": "active", "channel_type": "infra", "host": "web-01",
                                          "plugin_name": "t", "severity": "critical", "last_line": "x"})
        with mock.patch.object(config, "PROMETHEUS_SCRAPE_TOKEN", "scrape~1", create=True):
            client = app.test_client()
            assert client.get("/metrics", headers={"Authorization": "Bearer wrong~1"}).status_code == 401
            r = client.get("/metrics", headers={"Authorization": "Bearer scrape~1"})
        text = r.get_data(as_text=True)
        assert r.status_code == 200
        assert 'host="web-01"' in text and 'host="web.01"' in text
        assert 'sentinel_active_issues_by_severity{severity="critical"} 1' in text
        assert f'sentinel_build_info{{version="{config.VERSION}"}} 1' in text
        assert "sentinel_notify_undelivered " in text and "sentinel_notify_given_up " in text
    finally:
        state.DB_FILE = original
        os.unlink(tmp)
