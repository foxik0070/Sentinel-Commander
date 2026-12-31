"""What an installation could not give to the service of a package (agent check agent_package_rights)."""
from sentinel import finding_text as nt

FOUND = ("The package could not give its service all it needs: sentinel-alert: the user sentinel-alert cannot write /srv/backups; "
         "the service stays without root and what needs this does not work. Correct the cause and install the package again.")
OK = "The Sentinel packages on this machine have all their services need."


def test_messages():
    cs = nt.text(FOUND, "cs")
    assert cs.startswith("Balíček nemohl dát své službě") and "cannot write /srv/backups" in cs and "nainstalujte znovu" in cs
    assert nt.text(FOUND, "en") == FOUND and nt.text(OK, "en") == OK
    assert "mají vše" in nt.text(OK, "cs")
    assert nt.DETECTOR_NAMES["agent_package_rights"][0] == "Práva služeb Sentinelu"
