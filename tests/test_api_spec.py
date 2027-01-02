"""The public API (/api/v1): every path is described, and none of them disappears without being deprecated first."""
from sentinel import api_spec


def _public_routes():
    import os
    import re
    from tests.test_scope_policy import _full_app
    from sentinel import state
    before = state.DB_FILE
    app, db = _full_app()
    try:
        return {(m.lower(), re.sub(r'<(?:[^:<>]+:)?([^<>]+)>', r'{\1}', rule.rule))
                for rule in app.url_map.iter_rules() if rule.rule.startswith(api_spec.PUBLIC_PREFIX)
                for m in rule.methods - {'HEAD', 'OPTIONS'}}
    finally:
        state.DB_FILE = before
        os.unlink(db)


def test_every_public_route_is_described_and_every_description_has_its_route():
    assert _public_routes() == set(api_spec.OPERATIONS)


def test_the_description_has_bodies_answers_and_errors():
    op = api_spec.describe("post", "/api/v1/actions/{aid}/execute", {"responses": {}})
    assert op["x-sentinel-public"] and "requestBody" in op
    assert set(op["responses"]) >= {"200", "401", "403", "404", "409"}


def test_other_paths_stay_as_they_are():
    assert api_spec.describe("get", "/api/config", {"responses": {}}) == {"responses": {}}


def test_a_deprecated_path_is_marked(monkeypatch):
    monkeypatch.setitem(api_spec.DEPRECATED, "GET /api/v1/status", "v2027.01.004")
    assert api_spec.describe("get", "/api/v1/status", {})["deprecated"] is True


def test_documented_fields_are_the_ones_answered():
    from sentinel import status_summary
    out = status_summary.summary(ignored=set(), see_root=True, allow=None)
    props = api_spec.OPERATIONS[("get", "/api/v1/status")]["ok"]["properties"]
    for part in ("findings", "machines"):
        assert set(out[part]) == set(props[part]["properties"])
