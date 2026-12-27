"""assets.py runs as root from the package's install script: a link in static/ must not steer what it writes or reads."""
import os

from sentinel import assets


def test_a_link_in_place_of_a_target_is_replaced_not_followed(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    static = tmp_path / "static"
    static.mkdir()
    (static / "i18n.js").write_text("var a = 1;\n")
    (static / "style.css").write_text("a { color: red }\n")
    (static / "i18n.min.js").symlink_to(victim)
    assets.build(str(static), force=True)
    assert victim.read_text() == "keep"
    target = static / "i18n.min.js"
    assert not target.is_symlink() and "var a" in target.read_text() and target.stat().st_mode & 0o777 == 0o644
    assert sorted(os.listdir(static)) == ["i18n.js", "i18n.min.js", "style.css", "style.min2.css"]


def test_a_source_that_is_a_link_is_not_published(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("hash")
    static = tmp_path / "static"
    static.mkdir()
    (static / "i18n.js").symlink_to(secret)
    assets.build(str(static), force=True)
    assert not (static / "i18n.min.js").exists()
