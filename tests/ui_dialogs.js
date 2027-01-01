// The logic of _uiConfirm/_uiPrompt (script-base.js) over a minimal stand-in for the DOM.
const base = require('fs').readFileSync(process.argv[2], 'utf8');
const code = base.slice(base.indexOf('let _uiDlgOpen'), base.indexOf('// Rights a component measured'));
let clock = 0, errors = 0;
class El {
    constructor(tag) { this.tag = tag; this.style = {}; this.children = []; this.attrs = {}; this.handlers = {}; this.parent = null; this.value = ''; }
    appendChild(c) { this.children.push(c); c.parent = this; }
    setAttribute(k, v) { this.attrs[k] = v; }
    addEventListener(n, f) { this.handlers[n] = f; }
    remove() { document.body.children = document.body.children.filter(x => x !== this); this.parent = null; }
    focus() { document.activeElement = this; }
    select() {}
    get isConnected() { let e = this; while (e.parent) e = e.parent; return e === document.body; }
    find(cls) { if ((this.className || '').split(' ').includes(cls)) return this; for (const c of this.children) { const r = c.find(cls); if (r) return r; } return null; }
}
const document = { createElement: t => new El(t), body: null, activeElement: null, clicks: new Set(),
    addEventListener(n, f) { this.clicks.add(f); }, removeEventListener(n, f) { this.clicks.delete(f); } };
document.body = new El('body');
const opener = new El('button'); document.body.appendChild(opener);
const performance = { now: () => clock };
const t = k => k;
const { _uiConfirm, _uiPrompt } = new Function('document', 'performance', 't', code + '\nreturn { _uiConfirm, _uiPrompt };')(document, performance, t);

const is = (name, a, b) => { if (JSON.stringify(a) !== JSON.stringify(b)) { errors++; console.log('FAIL', name, a, b); } };
const shown = () => { const o = document.body.children.filter(x => x.className === 'modal-overlay ui-dlg-overlay' && x.style.display === 'flex'); return o.length ? o[o.length - 1] : null; };
const no = () => shown().find('ui-dlg-act').children[0], yes = () => shown().find('ui-dlg-act').children[1];
const key = (o, k, target, extra) => { const e = Object.assign({ key: k, target, stopped: false, prevented: false, stopPropagation() { this.stopped = true; }, preventDefault() { this.prevented = true; } }, extra); o.handlers.keydown(e); return e; };
const pending = async p => await Promise.race([p.then(() => false), new Promise(r => setTimeout(() => r(true), 5))]);

(async () => {
    opener.focus();
    let p = _uiConfirm('<b>x</b>\ny', { danger: true, okText: 'Delete' });
    is('text is text', shown().find('ui-dlg-text').textContent, '<b>x</b>\ny');
    is('button text', yes().textContent, 'Delete');
    is('safe button focused', document.activeElement === no(), true);
    yes().onclick({ detail: 2 }); is('second click of a double click ignored', await pending(p), true);
    no().onclick({ detail: 2 }); is('the same for cancel', await pending(p), true);
    is('a second question is answered no', await _uiConfirm('z', {}), false);
    is('a second prompt is cancelled', await _uiPrompt('z', '', {}), null);
    clock += 1000;
    const y = yes(); y.onclick({ detail: 1 }); y.onclick({ detail: 2 });
    is('confirmed', await p, true); is('closed', shown(), null); is('focus returned', document.activeElement === opener, true);

    let through = true;
    document.clicks.forEach(f => f({ detail: 2, stopImmediatePropagation() { through = false; }, preventDefault() {} }));
    is('the second click does not reach the page below', through, false);
    await new Promise(r => setTimeout(r, 400)); is('later clicks work', document.clicks.size, 0);

    p = _uiConfirm('q', { okText: 'Save' });
    is('ok focused when nothing is lost', document.activeElement === yes(), true);
    is('held Enter does not press it', key(shown(), 'Enter', yes(), { repeat: true }).prevented, true);
    is('Esc goes to the common handler', key(shown(), 'Escape', yes()).stopped, false);
    is('shortcuts are off', key(shown(), 'r', yes()).stopped, true);
    no().onclick({ detail: 0 }); is('Esc and Back at once', await p, false);

    p = _uiPrompt('n', 'abc', {}); let i = shown().find('ui-dlg-input');
    is('default', [i.value, i.type, document.activeElement === i], ['abc', 'text', true]);
    clock += 1000; i.value = 'def';
    key(shown(), 'Enter', i, { isComposing: true }); is('composition is not an answer', await pending(p), true);
    key(shown(), 'Enter', i); is('typed', await p, 'def');
    p = _uiPrompt('n', undefined, { password: true }); i = shown().find('ui-dlg-input'); is('masked', [i.type, i.value], ['password', '']);
    clock += 1000; yes().onclick({ detail: 1 }); is('empty is not cancelled', await p, '');

    p = _uiConfirm('hidden', {}); shown().style.display = 'none';
    const q = _uiConfirm('next', {}); is('hidden without an answer = no', await p, false); is('next one is shown', !!shown(), true);
    no().onclick({ detail: 0 }); is('no', await q, false);
    console.log(errors ? errors + ' failed' : 'OK');
})();
