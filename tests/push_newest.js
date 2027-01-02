// A browser notification comes for a new finding even when the count stays the same; a click opens that finding.
const fs = require('fs'), vm = require('vm'), path = require('path');
const src = fs.readFileSync(path.join(__dirname, '..', 'sentinel', 'static', 'script-modals.js'), 'utf8');
const code = src.slice(src.indexOf('let _pushSeen ='), src.indexOf("if (document.readyState !== 'loading') _initPushBtn();"));
const shown = [], opened = [];
class Notification { constructor(title, o) { this.o = o; shown.push(this); } close() {} static permission = 'granted'; }
const ctx = { Notification, _pushEnabled: true, t: (k, p) => k + ':' + (p ? p.n : ''), window: { focus() {} },
              _openIssueDrawer: k => opened.push(k) };
vm.createContext(ctx); vm.runInContext(code, ctx);
const check = d => ctx._checkPushNotification({ issues: 2, ...d });
check({ newest: [{ k: 'a', t: '2027-01-01T10:00:00' }, { k: 'b', t: '2027-01-01T09:00:00' }] });
if (shown.length) throw new Error('the first look announces nothing');
check({ newest: [{ k: 'c', t: '2027-01-01T11:00:00' }, { k: 'a', t: '2027-01-01T10:00:00' }] });
if (shown.length !== 1 || shown[0].o.body !== 'md_push_new_one:1') throw new Error('one went, one came: one notification');
shown[0].onclick();
if (opened[0] !== 'c') throw new Error('the click opens the finding');
check({ newest: [{ k: 'a', t: '2027-01-01T10:00:00' }] });
check({ newest: [{ k: 'a', t: '2027-01-01T10:00:00' }, { k: 'b', t: '2027-01-01T09:00:00' }] });
if (shown.length !== 1) throw new Error('an older finding coming back into the list is not new');
// a report the agent delivered late: older than the newest known one, but never seen
const full = Array.from({ length: 20 }, (_, i) => ({ k: 'f' + i, t: '2027-01-02T' + String(20 - i).padStart(2, '0') }));
check({ newest: full });
const before = shown.length;
check({ newest: [...full.slice(0, 5), { k: 'late', t: '2027-01-02T15.5' }, ...full.slice(5, 19)] });
if (shown.length !== before + 1) throw new Error('a late report is a new finding');
shown[shown.length - 1].onclick();
if (opened[opened.length - 1] !== 'late') throw new Error('the click opens the late finding');
check({ newest: [...full.slice(1), { k: 'old', t: '2026-12-01T00' }] });
if (shown.length !== before + 1) throw new Error('what was further down the list is not new');
console.log('ok');
