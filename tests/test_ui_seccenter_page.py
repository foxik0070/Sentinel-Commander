"""Security Center as a page: its address, the columns, the export and everything the window had."""
import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel")


def _read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


# A page without a browser: only what the functions below touch.
_STUB = """
const store = {}, el = () => ({style: {}, textContent: '', innerHTML: '', open: false, querySelector: () => null});
const els = {}, document = {getElementById: id => els[id] || (els[id] = el()), addEventListener() {}, querySelectorAll: () => [], hidden: false};
const window = {addEventListener() {}}, sessionStorage = {getItem: () => null, setItem() {}};
const localStorage = {getItem: k => k in store ? store[k] : null, setItem: (k, v) => { store[k] = v; }, removeItem: k => { delete store[k]; }};
const location = {hash: '', origin: 'https://sentinel.example.org', pathname: '/', search: ''};
const history = {state: null, n: 1, pushState(s, x, u) { this.n++; this.replaceState(s, x, u); }, replaceState(s, x, u) { this.state = s; location.hash = u.includes('#') ? u.slice(u.indexOf('#')) : ''; }};
const t = k => k, _vxNew = () => ({}), setInterval = () => 1, clearInterval = () => {}, fetch = async () => ({ok: false, status: 403});
function _mainTab(x) { _scPage(x === 'security'); }
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class Behaviour(unittest.TestCase):
    def run_js(self, code):
        base = _read("static", "script-base.js")
        safe = base[base.index("function _csvSafe"):]
        r = subprocess.run(["node", "-e", _STUB + safe + _read("static", "script-seccenter.js") + "\n_scRender = () => _scSync();\n" + code],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        return json.loads(r.stdout)

    def test_the_view_survives_the_address(self):
        out = self.run_js("""
            _scOn = true; _scQ = 'db & "x" #1'; _scLevel = 'high'; _scOs = 'debian'; _scCluster = 'a b'; _scFilter = 'kev'; _scGroup = true;
            _scSort = {key: 'host', dir: -1}; _scCols = ['score', 'f2b']; const h = _scHash();
            _scQ = _scLevel = _scOs = _scCluster = _scFilter = ''; _scGroup = false; _scSort = {key: 'os', dir: 1}; _scCols = [];
            const ok = _scFromHash(h);
            console.log(JSON.stringify({ok, same: _scHash() === h, v: [_scQ, _scLevel, _scOs, _scCluster, _scFilter, _scGroup, _scSort, _scCols], saved: Object.keys(store)}));""")
        self.assertTrue(out["ok"] and out["same"])
        self.assertEqual(out["v"], ['db & "x" #1', "high", "debian", "a b", "kev", True, {"key": "host", "dir": -1}, ["score", "f2b"]])
        self.assertEqual(out["saved"], [])                                  # the columns of a link are not saved

    def test_unknown_values_of_a_link_are_dropped(self):
        out = self.run_js("""
            _scFromHash('#security?level=x&flag=<img>&sort=-constructor&cols=<b>.score&q=' + 'a'.repeat(500));
            console.log(JSON.stringify([_scLevel, _scFilter, _scSort, _scCols, _scQ.length, _scFromHash('#securityx'), _scFromHash('#find/security')]));""")
        self.assertEqual(out, ["", "", {"key": "score", "dir": -1}, ["score"], 120, False, False])

    def test_history_one_entry_for_the_page_none_for_a_filter(self):
        out = self.run_js("""
            const n = [history.n]; openSecCenter(); n.push(history.n); _scField('Level', 'high'); _scSetFilter('kev'); n.push(history.n); const h = location.hash;
            _mainTab('chat'); n.push(history.n);
            console.log(JSON.stringify([n, h, location.hash, _scTimer]));""")
        self.assertEqual(out, [[1, 2, 2, 3], "#security?level=high&flag=kev", "", None])

    def test_the_address_of_another_window_is_left_alone(self):
        self.assertEqual(self.run_js("_scOn = true; location.hash = '#docs/x'; _scSync(); console.log(JSON.stringify(location.hash));"), "#docs/x")

    def test_columns_are_remembered(self):
        out = self.run_js("""_scColSet('f2b', false); _scColSet('ssh', false); _scColSet('f2b', true); const a = _scColsStored(); _scColsReset();
            console.log(JSON.stringify([a, _scColsStored(), Object.keys(store)]));""")
        self.assertEqual(out[0], ["cluster", "score", "os", "firewall", "f2b", "vulns", "critical", "flags"])
        self.assertEqual(out[1:], [["cluster", "score", "os", "firewall", "f2b", "ssh", "vulns", "critical", "flags"], []])

    def test_export_shown_rows_and_columns_without_formulas(self):
        out = self.run_js("""
            const files = {}; _scDownload = (n, x) => { files[n] = x; };
            const bad = {host: '=cmd()', cluster: '@c', score: 7, level: 'high', os: {id: 'x', name: '+1+1', eol: 'eol'}, firewall: '-2+3', ssh: {permit_root_login: '=y', password_auth: ''}, flags: ['kev'], vulns: {kev: 2}};
            _scData = {hosts: [bad, {host: 'ok-01', score: 0, level: 'ok', flags: []}], levels: {}, tiles: {}};
            _scLevel = 'high'; _scCols = ['cluster', 'score', 'firewall', 'os']; _scExport('shown'); _scExport('all');
            console.log(JSON.stringify([files['security-center-view.csv'], files['security-center.csv']]));""")
        shown, everything = out
        self.assertEqual(shown, '\ufeff"vuln_host","sc_cluster","sc_risk","vuln_os","sc_firewall"\r\n'
                                '"\'=cmd()","\'@c","7","\'+1+1 (sc_eol_eol)","\'-2+3"')
        self.assertEqual(len(everything.split("\r\n")), 2)                  # the filter holds here too
        for text in out:
            self.assertIsNone(re.search(r'"[=+@-]', text))

    def test_export_without_data_does_nothing(self):
        self.assertEqual(self.run_js("_scDownload = () => { throw 1; }; _scExport('shown'); _scExport('all'); _scExport('report'); console.log('1');"), 1)

    def test_values_of_a_machine_never_become_markup(self):
        out = self.run_js("""
            const x = '<img src=x onerror=1>"', h = {host: x, cluster: x, score: x, level: x, os: {id: x, name: x, eol: x, eol_date: x}, firewall: x, fail2ban: {running: true, banned: x},
                ssh: {permit_root_login: x, password_auth: x}, vulns: {kev: x, critical: x}, flags: [x], accepted: [x]};
            console.log(JSON.stringify(_SC_COLS.map(c => c.html ? c.html(h) : _scE(c.text(h))).join('')));""")
        self.assertNotIn("<img", out)


class NothingLost(unittest.TestCase):
    def test_page_instead_of_a_window(self):
        page = _read("templates", "index.html")
        self.assertNotIn("seccenter-modal", page)
        for i in ("sc-pane", "sc-body", "sc-sum", "sc-cols-box", "sc-export", "menu-security"):
            self.assertEqual(page.count('id="%s"' % i), 1, i)
        for fn in ("_scShare()", "_scExport('shown')", "_scExport('all')", "_scExport('report')"):
            self.assertIn('onclick="%s"' % fn, page)

    def test_functions_and_texts_of_the_window(self):
        js = _read("static", "script-seccenter.js")
        for used in ("_scSetFilter(", "_scField(", "_scSortBy(", "_scSelAll(", "_scToggleSel(", "_scCopyFixes()", "_scAct(\\'accept\\')", "_scAct(\\'ignore\\')", "_scAgentless(d)",
                     "_scRevoke(", "_scAcceptOne(", "_scAnalyze()", "_scPkgCsv()", "_scSummary()", "t('sc_intro')", "t('sc_shown')", "t('sc_none')", "'sc_forbidden'"):
            self.assertIn(used, js, used)
        for f in ("script-cve.js", "script-vulns.js"):
            self.assertIn("openSecCenterHost(", _read("static", f))


if __name__ == "__main__":
    unittest.main()
