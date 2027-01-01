"""Search of the built-in documentation (all words, titles first), task lists, and where windows lead."""
import os
import re
from pathlib import Path

import pytest

from sentinel import docs_view

ROOT = Path(__file__).resolve().parents[1] / "sentinel"


@pytest.fixture
def docs(tmp_path, monkeypatch):
    pages = {"index": "# Start\n\nNothing here.\n",
             "a_text": "# Alpha\n\nThe backup key is stored apart.\n",
             "b_heading": "# Beta\n\n## Backup key\n\nHow to set it.\n",
             "c_title": "# Backup key\n\nAbout it.\n",
             "d_spread": "# Delta\n\nA backup.\n\nA key.\n",
             "e_half": "# Echo\n\nOnly a backup.\n",
             "f_tasks": "# Tasks\n\n- [ ] open\n- [x] done\n\n```\n- [ ] code\n```\n"}
    for name, text in pages.items():
        (tmp_path / f"{name}.md").write_text(text, encoding="utf-8")
    monkeypatch.setattr(docs_view.config, "DOCS_DIR", [str(tmp_path)], raising=False)


def test_every_word_must_be_there_titles_and_headings_first(docs):
    assert [h["slug"] for h in docs_view.search("key backup", "en")] == ["c_title", "b_heading", "a_text", "d_spread"]
    assert [h["slug"] for h in docs_view.search("key backup", "en", limit=2)] == ["c_title", "b_heading"]
    hit = docs_view.search("key backup", "en")[1]
    assert (hit["heading"], hit["anchor"]) == ("Backup key", "backup-key")


def test_task_lists_are_checkboxes_and_code_is_left_alone(docs):
    html = docs_view.page("f_tasks", "en")["html"]
    assert html.count('<input type="checkbox" disabled') == 2 and html.count("disabled checked") == 1
    assert "- [ ] code" in html


def test_windows_lead_to_pages_that_exist():
    repo = os.environ.get("SENTINEL_DOCS")          # the pages of sentinel-docs, when they are at hand
    source = "".join((ROOT / p).read_text(encoding="utf-8") for p in ("templates/index.html", "routes/issues_render.py"))
    pages = set(re.findall(r"openDocs\('([a-z][\w/-]+)'", source))
    assert pages == {"admin/backups", "admin/channels", "admin/agents", "components/proxy"}
    if repo:
        for page in pages:
            assert (Path(repo) / f"{page}.md").is_file(), page
