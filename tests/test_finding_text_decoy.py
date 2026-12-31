"""The findings of the decoy game and the decoy file are shown in Czech and unchanged in English."""
import unittest
from unittest import mock

from sentinel import finding_text as nt


class Decoys(unittest.TestCase):
    @mock.patch("sentinel.address_info.enrich", lambda text, lang: text)      # it is looked up in the background, sometimes in time
    def test_decoy_messages(self):
        for message, czech in (
            ("The decoy key from host web1 was used from 192.0.2.7: somebody read that file.", "Návnadový klíč ze stroje web1"),
            ("An attacker took the bait and is playing the decoy game (first seen from 198.51.100.9).", "Útočník se chytil na návnadu"),
            ("The decoy file /root/.recovery-api.conf was read on 2026-12-21. It serves no purpose and only root can open it: "
             "check who was there (a backup or an antivirus scan reading it needs an exception or checks.decoy.enabled: false).",
             "Návnadový soubor /root/.recovery-api.conf byl 2026-12-21 přečten"),
        ):
            self.assertIn(czech, nt.text(message, "cs"))
            self.assertTrue(nt.text(message, "en").startswith(message[:60]))


if __name__ == "__main__":
    unittest.main()
