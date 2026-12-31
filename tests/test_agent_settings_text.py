"""The findings of the agent about its own settings read as sentences in both languages."""
import unittest

from sentinel import finding_text

# as checks/selfprotect.py of the agent words them
CERT = "the certificate of the server is not verified (verify_tls: false)"
SENT = "the token is sent unencrypted (allow_insecure_http)"
MESSAGES = ["The connection to Sentinel is not protected: %s." % x for x in (CERT, SENT, CERT + "; " + SENT)] + [
    "The connection to Sentinel is protected.",
    "The state file of the agent could not be read (Expecting value: line 1 column 1 (char 0)): it started with new "
    "baselines, so changes made before are not seen. Look at why the file was damaged.",
    "The state file of the agent is read again.",
]


class TestAgentSettings(unittest.TestCase):
    def test_both_languages(self):
        for m in MESSAGES:
            cs = finding_text.text(m, "cs")
            self.assertNotEqual(cs, m)
            self.assertNotIn("The ", cs)
            self.assertNotIn("the ", cs)
            self.assertEqual(finding_text.text(m, "en"), m)

    def test_titles(self):
        for plugin, cs in (("agent_transport_security", "Nechráněné spojení agenta"),
                           ("agent_state_file", "Stavový soubor agenta")):
            self.assertEqual(finding_text.detector_name(plugin, "cs"), cs)


if __name__ == "__main__":
    unittest.main()
