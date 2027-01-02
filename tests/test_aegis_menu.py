"""The Aegis entry in the menu is shown only where a probe exists (like the tile in the window "Provoz")."""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent / "sentinel"


def test_menu_button_is_hidden_by_default_and_follows_the_probe_count():
    html = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
    btn = html.split('id="aegis-menu-btn"')[1].split(">")[0]
    assert "display:none" in btn                                   # nothing to open until a probe has reported
    js = (ROOT / "static" / "script-core.js").read_text(encoding="utf-8")         # not in a script loaded on demand
    body = js.split("function _aegBadge")[1].split("\n}\n")[0]
    assert "aegis-menu-btn" in body and "d.aegis_sensors" in body


def test_there_is_no_other_unconditional_entry_to_the_window():
    html = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
    entries = [l for l in html.splitlines() if "openAegis()" in l]
    assert len(entries) == 2
    menu = [l for l in entries if 'id="aegis-menu-btn"' in l]
    tile = html.split('id="aegis-indicator"')[0].rsplit('<div class="part-tile"', 1)[1]
    assert "display:none" in menu[0] and " hidden" in tile.split(">")[0]
