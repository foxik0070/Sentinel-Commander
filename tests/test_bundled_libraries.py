"""static/vendor/manifest.json says which third-party files the web page carries, in which version."""
import hashlib
import json
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "sentinel" / "static"
LIBS = json.loads((STATIC / "vendor" / "manifest.json").read_text(encoding="utf-8"))


def test_listed_files_are_the_ones_shipped():
    for lib in LIBS:
        assert lib["name"] and lib["version"]
        assert hashlib.sha256((STATIC / lib["file"]).read_bytes()).hexdigest() == lib["sha256"], lib["file"]


def test_every_third_party_script_and_style_is_listed():
    listed = {lib["file"] for lib in LIBS}
    found = {p.relative_to(STATIC).as_posix() for p in (STATIC / "vendor").iterdir() if p.suffix in (".js", ".css")}
    found |= {p.name for p in STATIC.glob("*.min.js") if not p.name.startswith(("script-", "i18n"))}
    found |= {"socket.io.js", "fa.min.css"}
    assert found == listed
