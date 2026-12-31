"""Copies of the agent configuration readable by every user (agent check agent_self_config_copies)."""
import unittest

from sentinel import finding_text as nt

FOUND = ("Copies of the agent configuration or token that every user can read (9): "
         "/etc/sentinel/agent_config.yaml.bak (mode 0644), /etc/sentinel/agent_token.old (mode 0604) .... "
         "Delete them; if one holds a token that is still valid, replace the token.")
OK = "No copy of the agent configuration or token is readable by every user."


class ConfigCopies(unittest.TestCase):
    def test_messages(self):
        cs = nt.text(FOUND, "cs")
        self.assertIn("přečte kterýkoli uživatel (9): /etc/sentinel/agent_config.yaml.bak (mode 0644)", cs)
        self.assertIn("token vyměňte", cs)
        self.assertEqual(nt.text(FOUND, "en"), FOUND)
        self.assertIn("Žádnou kopii", nt.text(OK, "cs"))
        self.assertEqual(nt.text(OK, "en"), OK)

    def test_detector_name(self):
        self.assertEqual(nt.DETECTOR_NAMES["agent_self_config_copies"],
                         ("Kopie konfigurace agenta", "Agent configuration copies"))


if __name__ == "__main__":
    unittest.main()
