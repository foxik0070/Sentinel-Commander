"""CI (S-038): the modules that guard access must stay tested. Line coverage of each is compared with its floor.

    coverage run --source=sentinel -m pytest tests/ -q && coverage json -o coverage.json
    python tests/coverage_gate.py coverage.json

Only these modules have a floor; the rest of the code is not measured against a number. Raise a floor when tests are
added, do not lower it to let a change through.
"""
import json
import sys

# module -> lowest accepted percent of lines run by the suite
FLOORS = {
    "auth.py": 85,
    "scope_policy.py": 90,
    "permissions.py": 92,
    "safety.py": 90,
    "api_guard.py": 84,
    "phone_keys.py": 93,
    "passkeys.py": 84,
    "sso.py": 92,
    "agent_protocol.py": 90,
    "agent_signing.py": 95,
    "approval_signing.py": 92,
    "ldap_tls.py": 86,
    "outbound.py": 89,
    "receiver_guard.py": 87,
    "local_users.py": 90,
    "socket_scope.py": 85,
    "new_sign_in.py": 75,
}


def check(report, floors=None):
    """`report` as `coverage json` writes it -> list of messages, empty = every floor is kept."""
    floors = FLOORS if floors is None else floors
    files = {k.replace("\\", "/"): v for k, v in report.get("files", {}).items()}
    out = []
    for name, floor in sorted(floors.items()):
        found = next((v for k, v in files.items() if k == f"sentinel/{name}" or k.endswith(f"/sentinel/{name}")), None)
        if found is None:
            out.append(f"{name}: not measured")
        elif found["summary"]["percent_covered"] < floor:
            out.append(f"{name}: {found['summary']['percent_covered']:.0f} % of lines tested, at least {floor} % wanted")
    return out


def main(path="coverage.json"):
    with open(path, encoding="utf-8") as f:
        bad = check(json.load(f))
    print("\n".join(bad) or f"coverage of {len(FLOORS)} security modules is at or above its floor")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
