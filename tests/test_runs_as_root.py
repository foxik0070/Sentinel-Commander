"""A component that ended up on root (the fallback of its package) is a finding, not a line in the output of apt."""
from sentinel import finding_text, privilege, selfcheck, state, state_aegis


def _setup(monkeypatch, server, agents, sensors):
    monkeypatch.setattr(privilege, "server", lambda: server)
    monkeypatch.setattr(state, "get_all_agents", lambda: agents)
    monkeypatch.setattr(state_aegis, "sensors", lambda: sensors)


def test_every_component_on_root_is_named(monkeypatch):
    _setup(monkeypatch, "root", [
        {"hostname": "web-1", "privilege": "root", "status": "ONLINE"}, {"hostname": "web-2", "privilege": "none", "status": "ONLINE"},
        {"hostname": "gone", "privilege": "root", "status": "OFFLINE"}, {"hostname": "old", "privilege": None, "status": "ONLINE"}],
        [{"host": "probe", "status": {"running_as_root": True}}, {"host": "probe-2", "status": {}}])
    sev, text = selfcheck._runs_as_root()
    assert sev == "high" and text.endswith("Sentinel Commander, web-1, Aegis probe")
    assert "web-1" in finding_text._text("Sentinel health [runs_as_root]: " + text, "cs")
    assert "běží jako root" in finding_text._text("Sentinel health [runs_as_root]: " + text, "cs")


def test_nothing_when_no_component_is_root(monkeypatch):
    _setup(monkeypatch, "limited", [{"hostname": "web-1", "privilege": "limited", "status": "ONLINE"}], [])
    assert selfcheck._runs_as_root() is None
