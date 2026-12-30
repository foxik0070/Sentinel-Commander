"""The page reminds the person on duty: the bar and one small message (script-duty.js, run by node)."""
import json
import os
import shutil
import subprocess

import pytest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel", "static", "script-duty.js")
pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="node is not here")


def run(code):
    """What `code` puts into `out`, on a page that is only pretended. The browser is in another time zone than the server."""
    page = """
const store = {}, toasts = [], out = [];
const localStorage = {getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; }};
const document = {addEventListener() {}};
const t = (k, v) => k + ' ' + (v ? [v.level, v.to, v.from].join(' ') : '');
const showToast = o => { const x = {...o, open: true, close() { x.open = false; }}; toasts.push(x); return x; };
""" + open(SCRIPT, encoding="utf-8").read() + """
const me = {name: 'x', me: true}, other = {name: 'y', me: false};
const day = (n, l1, l2, note) => ({day: '2026-12-' + n, from: `2026-12-${n}T08:00:00+01:00`, to: `2026-12-${n}T16:00:00+01:00`, note: note || '', l1, l2});
const plan = (current, next) => ({levels: ['l1', 'l2'], current, next});
const at = s => Date.parse(s + ':00+01:00');
const said = (d, when) => { const m = _dutyMine(d, at(when)); return m && m.text; };
""" + code + "\nconsole.log(JSON.stringify(out));"
    r = subprocess.run(["node", "-"], input=page, capture_output=True, text=True, timeout=30, env={**os.environ, "TZ": "America/New_York"})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_when_it_is_said():
    assert run("""
const now = plan(day(16, other, me), day(17, other, me)), next = plan(null, day(17, other, me));
out.push(said(now, '2026-12-16T10:00'), said(next, '2026-12-16T17:59'), said(next, '2026-12-16T18:00'), said(next, '2026-12-16T23:59'),
    said(next, '2026-12-17T00:00'), said(next, '2026-12-17T08:00'), said(plan(day(16, me, me), null), '2026-12-16T10:00'));""") == [
        "duty_mine_now L2 16:00 8:00", None, "duty_mine_tomorrow L2 16:00 8:00", "duty_mine_tomorrow L2 16:00 8:00",
        "duty_mine_today L2 16:00 8:00", None, "duty_mine_now L1 + L2 16:00 8:00"]


def test_nobody_else_is_reminded():
    assert run("""
out.push(said(plan(day(16, other, other), day(17, other, null)), '2026-12-16T19:00'), said(plan(day(16, null, null, 'Holiday'), day(17, null, null, 'Holiday')), '2026-12-16T19:00'),
    said(plan(null, null), '2026-12-16T19:00'));""") == [None] * 3


def test_the_message_comes_once_and_closing_ends_it_for_the_duty():
    assert run("""
const now = _dutyMine(plan(day(17, null, me), null), at('2026-12-17T09:00')), soon = _dutyMine(plan(null, day(17, null, me)), at('2026-12-16T19:00'));
const later = _dutyMine(plan(day(18, null, me), null), at('2026-12-18T09:00')), open = () => toasts.map(x => x.open);
_dutyRemind(soon); _dutyRemind(soon); out.push(open());
_dutyToast = null; _dutyRemind(soon); out.push(open());          // the page was opened again
_dutyRemind(now); out.push(open());
toasts[1].onClose(); _dutyToast = null; _dutyRemind(now); out.push(open());
_dutyRemind(later); _dutyRemind(null); out.push(open());         // the duty is over
delete store.sentinel_duty_told;
_dutyRemind(soon); toasts[3].onClose(); _dutyRemind(now); out.push(toasts.length);""") == [
        [True], [True], [True, True], [True, True], [True, True, False], 4]
