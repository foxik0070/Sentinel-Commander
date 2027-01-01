"""A result of the documentation search leads to its chapter."""
import os
import tempfile
import unittest
from unittest import mock

from sentinel import docs_view

PAGE = """# Guide

## Install with `apt` and [links](https://example.org)

```bash
# not a heading
echo needle-one
```

~~~
# neither is this
~~~

## Twice

needle-two

## Twice

needle-three
"""


class TestAnchors(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        with open(os.path.join(self.dir.name, "index.md"), "w", encoding="utf-8") as f:
            f.write(PAGE)
        p = mock.patch.object(docs_view.config, "DOCS_DIR", [self.dir.name], create=True)
        p.start()
        self.addCleanup(p.stop)

    def _hit(self, q):
        return docs_view.search(q, "en")[0]

    def test_a_comment_in_code_is_no_heading(self):
        hit = self._hit("needle-one")
        self.assertEqual(hit["heading"], "Install with apt and links")
        self.assertIn('id="%s"' % hit["anchor"], docs_view.page("index", "en")["html"])

    def test_the_anchor_of_a_repeated_heading(self):
        self.assertEqual((self._hit("needle-two")["anchor"], self._hit("needle-three")["anchor"]), ("twice", "twice_1"))


if __name__ == "__main__":
    unittest.main()
