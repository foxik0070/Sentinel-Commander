"""The sample configuration must be usable as it is on a fresh installation."""

import os
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


class SampleConfigDetectorsTests(unittest.TestCase):
    """Enabling a detector that does not ship ends in a critical detectors_missing finding."""

    def test_every_enabled_detector_ships_with_sentinel(self):
        sample = yaml.safe_load((ROOT / 'config.yaml.example').read_text(encoding='utf-8'))
        enabled = [d['plugin'] for d in sample['detectors'] if d.get('enabled', True)]
        self.assertTrue(enabled)
        missing = [p for p in enabled
                   if not os.path.isfile(ROOT / 'sentinel' / 'plugins' / f'{p}.py')]
        self.assertEqual(missing, [])


if __name__ == '__main__':
    unittest.main()


def test_every_accepted_key_is_in_the_sample():
    import re
    from pathlib import Path
    from sentinel import config
    sample = (Path(__file__).resolve().parents[1] / 'config.yaml.example').read_text(encoding='utf-8')
    named = set(re.findall(r'^(?:# )?([a-z_0-9]+):', sample, re.M))
    # Accepted so that an old config raises no warning, but read by nothing
    unread = {'version', 'chromadb', 'poll_interval', 'correlation_map', 'analytics_noise_gate_abs',
              'analytics_noise_gate_pct', 'hailo_ollama', 'ai_hat', 'ntfy', 'gotify', 'matrix', 'discord',
              'telegram', 'opsgenie', 'pagerduty', 'grafana_annotations', 'homeassistant'}
    assert not config._KNOWN_KEYS - named - unread
