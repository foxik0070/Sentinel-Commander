"""What an agent says it watches (agent checks/coverage.py): checks switched on, those whose program is not installed
and those that cannot read their data. Text from the machine: kept short, escaped where it is shown."""
import json


def _text(value, limit=80) -> str:
    return "".join(ch for ch in str(value)[:limit] if ch.isprintable())


def _names(value) -> list:
    return [_text(x) for x in value[:80] if isinstance(x, str)] if isinstance(value, list) else []


def clean(report) -> str:
    """The stored form of the `coverage` object of a report, "" when it is not one."""
    if not isinstance(report, dict) or not isinstance(report.get("enabled"), list):
        return ""
    missing = report.get("missing") if isinstance(report.get("missing"), dict) else {}
    return json.dumps({"enabled": _names(report["enabled"]), "failing": _names(report.get("failing")),
                       "missing": {_text(k): _text(v, 200) for k, v in list(missing.items())[:40]}})


def shown(stored):
    """The stored form as an object, None when a machine has not said."""
    try:
        return json.loads(stored) if stored else None
    except (TypeError, ValueError):
        return None
