"""The server is sentinel-commander: its default paths, its unit name, and what happens to a config.yaml that still
names the paths of the old package (a template that was not updated)."""
import os
import unittest

from sentinel import config

NEW = {"/opt/Sentinel": "/opt/sentinel-commander", "/var/lib/sentinel": "/var/lib/sentinel-commander",
       "/var/log/sentinel": "/var/log/sentinel-commander"}


class TestDefaults(unittest.TestCase):
    def test_no_default_points_at_an_old_path(self):
        import inspect
        import re

        from sentinel import install_paths, ssh_utils, state_base
        text = "".join(inspect.getsource(m) for m in (config, ssh_utils, state_base))
        self.assertEqual(re.findall(r"""["'](/opt/Sentinel|/var/(?:lib|log)/sentinel)(?=[/"'])""", text), [])
        self.assertEqual(install_paths.OLD_TO_NEW, NEW)


class TestOldPathsInConfig(unittest.TestCase):
    def modernize(self, data, existing):
        from sentinel import install_paths
        return install_paths.modernize(data, exists=lambda p: p in existing)

    def test_moved_paths_are_followed(self):
        existing = {"/opt/sentinel-commander/data", "/var/log/sentinel-commander/logs", "/opt/sentinel-commander",
                    "/var/lib/sentinel-commander", "/var/lib/sentinel-commander/ssh/id_ed25519"}
        data = {"log_dir": "/var/log/sentinel/logs", "data_dir": "/opt/Sentinel/data",
                "plugin_dir": ["/opt/Sentinel/sentinel/plugins", "/opt/sentinel-plugins-site"],
                "knowledge_base_file": "/opt/Sentinel/knowledge_base.txt",
                "ssh": {"key_path": "/var/lib/sentinel/ssh/id_ed25519", "user": "sentinel"}}
        got, changed = self.modernize(data, existing)
        self.assertEqual(got["log_dir"], "/var/log/sentinel-commander/logs")
        self.assertEqual(got["data_dir"], "/opt/sentinel-commander/data")
        self.assertEqual(got["plugin_dir"], ["/opt/sentinel-commander/sentinel/plugins", "/opt/sentinel-plugins-site"])
        # not there yet (built later), but the old tree is gone: the new one
        self.assertEqual(got["knowledge_base_file"], "/opt/sentinel-commander/knowledge_base.txt")
        self.assertEqual(got["ssh"], {"key_path": "/var/lib/sentinel-commander/ssh/id_ed25519", "user": "sentinel"})
        self.assertEqual(len(changed), 5)

    def test_existing_old_paths_and_look_alikes_stay(self):
        existing = {"/var/log/sentinel/logs", "/var/log/sentinel", "/var/log/sentinel-commander/logs",
                    "/var/log/sentinel-commander"}
        data = {"log_dir": "/var/log/sentinel/logs", "a": "/var/lib/sentinel-agent/x", "b": "/opt/Sentinel-OLD/y",
                "c": "see /opt/Sentinel for details", "d": 5, "e": None}
        self.assertEqual(self.modernize(data, existing), (data, []))

    def test_an_installation_that_was_not_moved_is_left_alone(self):
        data = {"data_dir": "/opt/Sentinel/data"}
        self.assertEqual(self.modernize(data, {"/opt/Sentinel", "/opt/Sentinel/data"}), (data, []))


if __name__ == "__main__":
    unittest.main()
