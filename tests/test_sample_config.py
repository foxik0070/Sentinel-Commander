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
