"""The suite must never write into the state of a Sentinel installed on the same machine (a run as root
would): the database directory is read at import, so it is set before any test module is loaded."""
import os
import tempfile

import pytest

os.environ.setdefault("SENTINEL_DB_DIR", tempfile.mkdtemp(prefix="sentinel-test-db-"))


@pytest.fixture(autouse=True)
def _key_creators(monkeypatch):
    """The suite creates API keys for made-up creators; a key is only valid while its creator has an account."""
    from sentinel import auth
    real = auth.account_role
    monkeypatch.setattr(auth, "account_role", lambda u, *a, **k: "superadmin" if u in ("tester", "test", "t") else real(u, *a, **k))
