"""Built-in documentation: menu from mkdocs.yml, language, links, path safety."""
import os
import tempfile
import unittest
from unittest import mock

from sentinel import docs_view

MKDOCS = """site_name: Test
markdown_extensions:
  - pymdownx.superfences:
      custom_fences:
        - name: mermaid
          format: !!python/name:pymdownx.superfences.fence_code_format
plugins:
  - i18n:
      languages:
        - locale: en
          default: true
        - locale: cs
          nav_translations:
            Introduction: Uvod
            Components: Komponenty
nav:
  - Introduction: index.md
  - Components:
      - Agent: sub/agent.md
      - Missing: sub/missing.md
"""


class DocsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.docs = os.path.join(self.tmp, "docs")
        os.makedirs(os.path.join(self.docs, "sub"))
        w = lambda p, s: open(os.path.join(self.tmp, p), "w", encoding="utf-8").write(s)
        w("mkdocs.yml", MKDOCS)
        w("docs/index.md", "# Intro\n\nSee [agent](sub/agent.md#setup).\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
        w("docs/index.cs.md", "# Uvod\n\nViz [agent](sub/agent.md).\n")
        w("docs/sub/agent.md", "# Agent\n\n## Setup\n\nThe LDAP bind works.\n\n![x](../img.png)\n")
        open(os.path.join(self.docs, "img.png"), "wb").write(b"\x89PNG")
        open(os.path.join(self.tmp, "secret.png"), "wb").write(b"x")
        self.p = mock.patch.object(docs_view.config, "DOCS_DIR", ["/nonexistent", self.docs], create=True)
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_root_first_existing(self):
        self.assertEqual(docs_view.docs_root(), os.path.realpath(self.docs))

    def test_without_documentation(self):
        with mock.patch.object(docs_view.config, "DOCS_DIR", "/nonexistent"):
            self.assertEqual(docs_view.nav(), [])
            self.assertEqual(docs_view.page("index"), {})

    def test_menu_from_mkdocs_with_czech_titles(self):
        n = docs_view.nav("cs")
        self.assertEqual(n[0], {"title": "Uvod", "slug": "index"})
        self.assertEqual(n[1]["title"], "Komponenty")
        # a nonexistent file will not be in the menu
        self.assertEqual([c["slug"] for c in n[1]["children"]], ["sub/agent"])
        self.assertEqual(docs_view.nav("en")[0]["title"], "Introduction")

    def test_czech_file_and_english_fallback(self):
        self.assertIn("Uvod", docs_view.page("index", "cs")["html"])
        self.assertIn("Intro", docs_view.page("index", "en")["html"])
        self.assertIn("Setup", docs_view.page("sub/agent", "cs")["html"])

    def test_table_and_links(self):
        h = docs_view.page("index", "en")["html"]
        self.assertIn("<table", h)
        self.assertIn('data-doc="sub/agent" data-anchor="setup"', h)
        h = docs_view.page("sub/agent", "en")["html"]
        self.assertIn('src="/api/docs/asset?p=img.png"', h)

    def test_chapters_and_language_fallback(self):
        d = docs_view.page("sub/agent", "cs")
        self.assertEqual([(k["text"], k["level"]) for k in d["chapters"]], [("Setup", 2)])
        self.assertTrue(d["fallback"], "no Czech file, English was used")
        self.assertEqual(d["lang"], "en")
        self.assertFalse(docs_view.page("index", "cs")["fallback"])

    def test_slug_outside_root_rejected(self):
        for s in ("../mkdocs", "/etc/passwd", "sub/../../mkdocs", "a\\b", ""):
            self.assertEqual(docs_view._page_file(docs_view.docs_root(), s, "en"), "", s)

    def test_asset_only_images_inside(self):
        self.assertTrue(docs_view.asset("img.png"))
        self.assertEqual(docs_view.asset("../secret.png"), "")
        self.assertEqual(docs_view.asset("index.md"), "")

    def test_search(self):
        r = docs_view.search("ldap", "en")
        self.assertEqual(r[0]["slug"], "sub/agent")
        self.assertEqual(r[0]["heading"], "Setup")
        self.assertEqual(docs_view.search("x"), [])

    def test_search_without_diacritics(self):
        with open(os.path.join(self.docs, "index.cs.md"), "w", encoding="utf-8") as f:
            f.write("# Úvod\n\nPříliš žluťoučký kůň: nastavení záloh.\n")
        for q in ("nastaveni zaloh", "ZLUTOUCKY", "nastavení záloh"):
            r = docs_view.search(q, "cs")
            self.assertEqual([x["slug"] for x in r], ["index"], q)
            self.assertIn("Příliš žluťoučký kůň: nastavení záloh.", r[0]["snippet"])
        self.assertEqual(docs_view.search("\u0301\u0301", "cs"), [])


class NestedCodeTest(unittest.TestCase):
    def html(self, text):
        import markdown
        return markdown.markdown(docs_view._nested_code(text), extensions=docs_view._MD_EXT)

    def test_code_in_a_numbered_list_keeps_its_lines(self):
        h = self.html("1. First:\n\n    ```bash\n    one\n      two\n    ```\n\n2. Second\n")
        self.assertIn("<pre><code>one\n  two\n</code></pre>", h)
        self.assertEqual((h.count("<ol>"), h.count("<li>")), (1, 2))

    def test_code_right_after_the_text_of_an_item(self):
        h = self.html("- Run:\n  ```\n  one\n\n  <two>\n  ```\n- Next\n")
        self.assertIn("<pre><code>one\n\n&lt;two&gt;\n</code></pre>", h)
        self.assertEqual(h.count("<ul>"), 1)

    def test_a_fence_at_the_start_of_a_line_stays(self):
        self.assertEqual(docs_view._nested_code("text ```x``` more\n"), "text ```x``` more\n")
        self.assertEqual(docs_view._nested_code("```yaml\na:\n  - b\n```\ntext\n"), "```yaml\na:\n  - b\n```\ntext\n")


class RealDocumentationTest(unittest.TestCase):
    def test_all_menu_pages_render(self):
        if not docs_view.docs_root():
            self.skipTest("sentinel-docs is not available")
        def walk(nodes):
            for u in nodes:
                if "slug" in u:
                    for lang in ("cs", "en"):
                        self.assertTrue(docs_view.page(u["slug"], lang).get("html"), u["slug"])
                walk(u.get("children", []))
        n = docs_view.nav("cs")
        self.assertGreater(len(n), 5)
        walk(n)


if __name__ == "__main__":
    unittest.main()
