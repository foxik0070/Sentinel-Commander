"""The menu of the left panel, the menu of the person and the tabs of the "Displays" window."""
import os
import re
import sys
from unittest import mock

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, tmp = _create_test_app()
    yield application
    state.DB_FILE = before
    os.unlink(tmp)


def page(app, role):
    client = app.test_client()
    with client.session_transaction() as s:
        s.update(user="menu-" + role, role=role, src="local", _suuid="menu-" + role, csrf_token="t")
    state.session_register("menu-" + role, "menu-" + role, role, "192.0.2.1", "test")
    with mock.patch.object(config, "DASHBOARD_PAIRING", True):
        r = client.get("/")
    assert r.status_code == 200
    return r.get_data(as_text=True)


def part(html, start, end):
    return html.split(start, 1)[1].split(end, 1)[0]


def panel(html):
    return part(html, '<div id="tools-panel">', '<div class="modal-overlay"')


def user_menu(html):
    return part(html, 'id="hdr-menu"', "</header>")


def calls(html):
    return set(re.findall(r'onclick="(open\w+\([^)"]*\)|_open2faModal\(\))"', html))


PERSONAL = {"openNotificationsModal('me')", "_open2faModal()", "openThemeModal()"}


@pytest.mark.parametrize("role", ["viewer", "admin", "superadmin"])
def test_the_menu_of_the_person_holds_only_personal_things(app, role):
    menu = user_menu(page(app, role))
    assert calls(menu) == PERSONAL
    assert "/dashboard/" not in menu and "/api/sso/alert" not in menu
    assert {m for m in re.findall(r'data-um="(\w+)"', menu)} == {"theme", "lang", "push", "sound"}


def test_the_administration_is_a_group_of_the_panel(app):
    html = panel(page(app, "superadmin"))
    admin = part(html, 'data-qa="admin"', "</details>")
    assert calls(admin) == {"openRoleModal()", "openLocalUsers()", "openSettingsModal()", "openNotificationsModal('mqtt')",
                            "openDisplays()", "openBackups()", "openAudit()", "openSysInfoModal()"}
    assert "openDocs()" in part(html, 'class="menu-foot"', "</div>")
    assert "<details class=\"qa-group\" data-qa=\"incidents\" open" not in html           # the script opens one at most


def test_an_admin_does_not_see_the_entries_of_a_superadmin(app):
    admin = part(panel(page(app, "admin")), 'data-qa="admin"', "</details>")
    assert "openSettingsModal()" in admin and "openDisplays()" in admin
    for call in ("openLocalUsers()", "openBackups()", "openAudit()"):
        assert call not in admin


def test_a_viewer_has_the_roles_and_the_documentation_only(app):
    html = panel(page(app, "viewer"))
    assert calls(html) == {"openRoleModal()", "openDocs()"}
    assert "viewer_readonly_note" in html


def test_one_entry_to_the_displays_with_tabs_in_the_window(app):
    html = page(app, "superadmin")
    assert html.count('onclick="openDisplays()"') == 1
    window = part(html, 'id="displays-modal"', "<!-- ")
    assert re.findall(r"onclick=\"_dispTab\('(\w+)'\)\"", window)[:2] == ["list", "add"]
    assert 'href="/dashboard/link"' in window and 'href="/dashboard/link"' not in panel(html)


def test_labels_of_the_menu_are_translated():
    with open(os.path.join(_ROOT, "sentinel", "static", "i18n.js"), encoding="utf-8") as f:
        texts = f.read()
    with open(os.path.join(_ROOT, "sentinel", "templates", "index.html"), encoding="utf-8") as f:
        html = f.read()
    keys = set(re.findall(r'data-i18n="(menu_\w+|um_\w+|disp_\w+)"', html))
    assert keys
    for key in keys:
        assert len(re.findall(r"^\s*%s:" % key, texts, flags=re.M)) == 2, key
