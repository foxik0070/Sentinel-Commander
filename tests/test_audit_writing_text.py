"""Czech text of the agent finding "audit runs but writes nothing"."""
import re

from sentinel import finding_text


def test_audit_log_finding_is_translated():
    msg = "The audit daemon is running but its log /var/log/audit/audit.log has not been written since 2026-03-03: x"
    hits = [e for e in finding_text._CATALOG if re.search(e[0], msg)]
    assert hits and "nezapsal" in hits[0][1]
    assert "agent_audit_writing" in finding_text.DETECTOR_NAMES
