"""The floor of test coverage of the security modules (tests/coverage_gate.py)."""
import os

from tests import coverage_gate

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_a_module_below_its_floor_or_missing_is_named():
    report = {"files": {"sentinel/auth.py": {"summary": {"percent_covered": 40.0}},
                        "sentinel/sso.py": {"summary": {"percent_covered": 90.0}}}}
    out = coverage_gate.check(report, {"auth.py": 60, "sso.py": 80, "safety.py": 50})
    assert len(out) == 2 and out[0].startswith("auth.py: 40 %") and out[1] == "safety.py: not measured"


def test_every_module_with_a_floor_exists():
    assert coverage_gate.FLOORS
    assert all(os.path.isfile(os.path.join(ROOT, "sentinel", n)) for n in coverage_gate.FLOORS)
