"""Approvals are signed, so that the root helper of an agent can check them with the server's public key."""
import base64
import json
import os
import stat
import subprocess
import time

import pytest

from sentinel import agent_proposals as ap
from sentinel import approval_signing, config, state

HOST = "h1"
PID = "0123456789abcdef"


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    state.init_db()
    ap._run("DELETE FROM agent_proposals")
    return tmp_path


def _proposal(steps=None, kind="persistence"):
    return {"id": PID, "kind": kind, "trigger": "persistence:authorized_keys",
            "steps": steps or [{"step": "lock_shell", "user": "bob"}, {"step": "kill_user_processes", "user": "bob"}]}


def _approve(server, **kw):
    ap.ingest(HOST, [_proposal(**kw)], [])
    assert ap.decide(HOST, PID, "approve", "admin")
    return ap.ingest(HOST, [_proposal(**kw)], [])


def test_the_key_exists_before_the_first_decision_and_the_private_half_is_closed(server):
    ap.ingest(HOST, [], [])
    assert stat.S_IMODE(os.stat(server / approval_signing.PRIVATE).st_mode) == 0o600
    public = (server / approval_signing.PUBLIC).read_text()
    assert "BEGIN PUBLIC KEY" in public and "PRIVATE" not in public
    ap.ingest(HOST, [], [])
    assert (server / approval_signing.PUBLIC).read_text() == public          # one key, not a new one each time


def test_an_approval_is_signed_and_openssl_accepts_it(server):
    ans = _approve(server)
    signed = ans["approval_signatures"][PID]
    (server / "sig").write_bytes(base64.b64decode(signed["sig"]))
    subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(server / approval_signing.PUBLIC), "-signature",
                    str(server / "sig")], input=signed["data"].encode(), check=True, stdout=subprocess.DEVNULL)
    c = json.loads(signed["data"])
    assert (c["v"], c["purpose"], c["host"], c["id"], c["account"]) == (1, "sentinel-approval", HOST, PID, "bob")
    assert c["trigger"] == "persistence:authorized_keys" and c["steps"] == ["kill_user_processes", "lock_shell"]
    assert c["expires"] - c["issued"] == approval_signing.VALID_SECONDS and abs(time.time() - c["issued"]) < 30
    assert c["proposed"] <= c["issued"]


@pytest.mark.parametrize("steps", [
    [{"step": "lock_shell", "user": "bob"}, {"step": "kill_user_processes", "user": "alice"}],     # two accounts
    [{"step": "lock_shell"}],                                                                       # an older agent
])
def test_without_exactly_one_account_nothing_is_signed(server, steps):
    ans = _approve(server, steps=steps)
    assert ans["approved_proposals"] == [PID] and "approval_signatures" not in ans


def test_reactions_on_ai_processes_are_signed_as_the_agent_verifies_them(server):
    steps = [{"step": "kill_ai_process", "pid": 100, "user": "bob", "tool": "claude", "category": "cli", "start_ticks": 5},
             {"step": "kill_ai_process", "pid": 101, "user": "bob", "tool": "ollama", "category": "runtime", "start_ticks": 6}]
    proposal = {"id": PID, "kind": "ai", "trigger": "ai_processes", "steps": steps}
    ap.ingest(HOST, [proposal], [])
    assert ap.decide(HOST, PID, "approve", "admin")
    c = json.loads(ap.ingest(HOST, [proposal], [])["approval_signatures"][PID]["data"])
    assert (c["host"], c["trigger"], c["account"], c["kind"]) == (HOST, "ai_processes", "bob", "ai")
    assert c["steps"] == ["kill_ai_process"]


def test_a_broken_key_is_not_replaced_and_the_approval_still_arrives(server):
    (server / approval_signing.PRIVATE).write_text("garbage")
    ans = _approve(server)
    assert ans["approved_proposals"] == [PID] and "approval_signatures" not in ans
    assert (server / approval_signing.PRIVATE).read_text() == "garbage"


def test_threads_creating_the_key_at_once_end_with_one_pair(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from cryptography.hazmat.primitives import serialization
    from sentinel import approval_signing, config
    for round_ in range(40):
        data = tmp_path / str(round_)
        data.mkdir()
        monkeypatch.setattr(config, "DATA_DIR", str(data))
        with ThreadPoolExecutor(8) as pool:
            keys = list(pool.map(lambda _: approval_signing.ensure_key(), range(8)))
        assert all(k is not None for k in keys)
        public = [k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
                  for k in keys]
        assert set(public) == {(data / "approval_signing.pub").read_bytes()}
        assert sorted(p.name for p in data.iterdir()) == ["approval_signing.key", "approval_signing.pub"]
