"""A read decoy is a security finding that only a person closes."""
import unittest

from sentinel import state, utils


class Decoys(unittest.TestCase):
    def test_security_channel_and_human_only(self):
        self.assertEqual(utils.channel_for_plugin("agent_decoy_read"), "security")
        for key in ("AGENT|web1|agent_decoy_read", "AGENT|alert|sentinel_alert_decoy"):
            self.assertTrue(state.is_human_only(key), key)


if __name__ == "__main__":
    unittest.main()
