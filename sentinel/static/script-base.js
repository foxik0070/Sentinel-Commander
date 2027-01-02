// UI basics shared by all scripts (loaded right after i18n.js):
// toasts, times, severity and keyboard in modals.

// ── Toasty ──────────────────────────────────────────────────────────────────
// Before: showToast did not exist (calls silently vanished or threw ReferenceError)
// and _showToast had a single bubble that the next message overwrote.
// Supported call forms:
//   showToast(message)                    showToast(message, 'success'|'error'|'warning'|'info')
//   showToast(title, text, type)          showToast({title, body, type, action: {label, fn}, timeout})
const _TOAST_TYPES = { success: 'fa-circle-check', error: 'fa-circle-xmark', warning: 'fa-triangle-exclamation', info: 'fa-circle-info' };

function showToast(a, b, c) {
    let o;
    if (a && typeof a === 'object') o = a;
    else if (c !== undefined || (b && !_TOAST_TYPES[b])) o = { title: a, body: b, type: c };
    else o = { body: a, type: b };
    const itemType = _TOAST_TYPES[o.type] ? o.type : 'info';
    let box = document.getElementById('toast-stack');
    if (!box) {
        box = document.createElement('div');
        box.id = 'toast-stack';
        box.setAttribute('aria-live', 'polite');
        document.body.appendChild(box);
    }
    const el = document.createElement('div');
    el.className = 'toast toast-' + itemType;
    el.setAttribute('role', itemType === 'error' ? 'alert' : 'status');
    const esc = s => String(s ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
    el.innerHTML = `<i class="fa-solid ${_TOAST_TYPES[itemType]} toast-ic"></i>
        <div class="toast-txt">${o.title ? `<b>${esc(o.title)}</b>` : ''}${o.body ? `<span>${esc(o.body)}</span>` : ''}</div>
        ${o.action ? `<button type="button" class="toast-act">${esc(o.action.label)}</button>` : ''}
        <button type="button" class="toast-x" aria-label="${esc(typeof t === 'function' ? t('close') : 'Close')}">&times;</button>`;
    const close = () => { el.classList.add('out'); setTimeout(() => el.remove(), 200); };
    el.querySelector('.toast-x').onclick = () => { try { if (o.onClose) o.onClose(); } finally { close(); } };      // by the person, not by the time
    if (o.action) el.querySelector('.toast-act').onclick = () => { try { o.action.fn(); } finally { close(); } };
    box.appendChild(el);
    while (box.children.length > 4) box.firstElementChild.remove();
    const duration = o.timeout ?? (itemType === 'error' ? 7000 : (o.action ? 10000 : 4000));
    if (duration > 0) setTimeout(close, duration);
    return { close: close };
}
const _showToast = (msg, type) => showToast(msg, type === 'success' ? 'success' : (type || 'error'));

// ── Times ───────────────────────────────────────────────────────────────────
// Relative time ("5 min ago") and exact time in the title; <time data-rel>
// recalculates itself every minute.
function fmtRel(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    const s = (d.getTime() - Date.now()) / 1000;
    const loc = (typeof currentLang !== 'undefined' && currentLang === 'en') ? 'en' : 'cs';
    let rtf;
    try { rtf = new Intl.RelativeTimeFormat(loc, { numeric: 'auto', style: 'short' }); } catch (e) { return d.toLocaleString(); }
    const a = Math.abs(s);
    if (a < 45) return rtf.format(Math.round(s), 'second');
    if (a < 2700) return rtf.format(Math.round(s / 60), 'minute');
    if (a < 79200) return rtf.format(Math.round(s / 3600), 'hour');
    if (a < 86400 * 26) return rtf.format(Math.round(s / 86400), 'day');
    return typeof fmtTs === 'function' ? fmtTs(iso) : d.toLocaleString();
}

function timeHtml(iso) {
    if (!iso) return '—';
    const exact = typeof fmtTs === 'function' ? fmtTs(iso) : String(iso);
    return `<time data-rel datetime="${String(iso).replace(/"/g, '')}" title="${exact}">${fmtRel(iso)}</time>`;
}

setInterval(() => {
    document.querySelectorAll('time[data-rel]').forEach(el => { el.textContent = fmtRel(el.getAttribute('datetime')); });
}, 60000);
document.addEventListener('sentinel:lang', () => {
    document.querySelectorAll('time[data-rel]').forEach(el => { el.textContent = fmtRel(el.getAttribute('datetime')); });
});

// ── Severity ────────────────────────────────────────────────────────────────
// Color + icon + text: severity must not be carried by color alone (color blindness).
const _SEV_ICONS = { critical: 'fa-skull-crossbones', high: 'fa-triangle-exclamation', medium: 'fa-circle-exclamation', low: 'fa-circle-info', info: 'fa-circle-info' };

function sevBadge(sev) {
    const s = String(sev || 'low').toLowerCase();
    const k = _SEV_ICONS[s] ? s : 'low';
    const txt = typeof t === 'function' ? t('sev_' + k) : k;
    return `<span class="sev sev-${k}"><i class="fa-solid ${_SEV_ICONS[k]}" aria-hidden="true"></i>${txt}</span>`;
}

// ── Keyboard in modals ──────────────────────────────────────────────────────
// Esc closes the topmost window with its own button (that also stops its
// refresh intervals — a plain display:none would leave them running), Tab
// stays inside the window and after closing focus returns to where it came from.
function _openModals() {
    return [...document.querySelectorAll('.modal-overlay, .docs-modal')]
        .filter(m => m.offsetParent !== null || getComputedStyle(m).display !== 'none')
        .filter(m => getComputedStyle(m).display !== 'none' && getComputedStyle(m).visibility !== 'hidden');
}

function _topmost() {
    const o = _openModals();
    if (!o.length) return null;
    return o.sort((a, b) => (parseInt(getComputedStyle(a).zIndex) || 0) - (parseInt(getComputedStyle(b).zIndex) || 0)
        || (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1)).pop();
}

function _closeModalTop(m) {
    const btn = m.querySelector('[data-close], .modal-header .fa-times, .modal-header .fa-xmark, .modal-header [onclick*="close" i], .docs-close');
    if (btn) btn.click();
    else m.style.display = 'none';
}

const _FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

document.addEventListener('keydown', e => {
    const help = e.key === 'Escape' && document.getElementById('shortcuts-overlay');
    if (help) { e.preventDefault(); e.stopImmediatePropagation(); help.remove(); return; }   // it lies over any window
    const m = _topmost();
    if (!m) return;
    if (e.key === 'Escape') {
        // Dropdown menus and search handle Esc themselves.
        if (e.target.closest && e.target.closest('.hdr-menu, .docs-results')) return;
        e.preventDefault();
        // An older handler in script-ui.js also closes the topmost window — without
        // this a single Esc would close two windows at once.
        e.stopImmediatePropagation();
        _closeModalTop(m);
    } else if (e.key === 'Tab') {
        const elements = [...m.querySelectorAll(_FOCUSABLE)].filter(el => el.offsetParent !== null);
        if (!elements.length) return;
        const first = elements[0], last = elements[elements.length - 1];
        if (!m.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
        else if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
});

// Elements that act as buttons without being one: Enter and Space click them. Those with a handler of their
// own have called preventDefault or stopped the event before it gets here.
document.addEventListener('keydown', e => {
    if (e.defaultPrevented || e.repeat || (e.key !== 'Enter' && e.key !== ' ')) return;
    const el = e.target;
    if (!el.matches || !el.matches('[role="button"], [role="menuitem"]') || el.matches('button, a[href], input')) return;
    e.preventDefault();
    el.click();
});

// Focus return: the last element outside modals is remembered; when no modal
// is open and focus fell to body, it goes back there.
let _focusBefore = null;
document.addEventListener('focusin', e => {
    if (!e.target.closest || !e.target.closest('.modal-overlay, .docs-modal')) _focusBefore = e.target;
});
setInterval(() => {
    if (!_openModals().length && document.activeElement === document.body && _focusBefore && document.contains(_focusBefore)) {
        try { _focusBefore.focus({ preventScroll: true }); } catch (e) {}
        _focusBefore = null;
    }
}, 400);

// Replacement for window.alert(): does not block the window and on a phone does not look like
// a system message. An error is recognised by its text.
function _uiAlert(msg) {
    const s = String(msg ?? '');
    showToast(s, /chyb|error|selhal|fail|nelze|neplatn|nepoda|denied|zamítnut|odepřen|invalid/i.test(s) ? 'error' : 'info');
}

// ── Questions to the user ───────────────────────────────────────────────────
// Replacement for window.confirm() and window.prompt(). Unlike those it does not
// stop the page: the caller awaits the answer and must read what it needs from
// the page or from global state BEFORE asking. Esc, Back and "Cancel" mean no.
//   if (!(await _uiConfirm(text, {danger: true, okText: t('dlg_delete')}))) return;
//   const name = await _uiPrompt(text, default, {okText, danger, password});   // null = cancelled
let _uiDlgOpen = null;   // { ov, cancel } of the question on the screen

function _uiDialog(text, o) {
    if (_uiDlgOpen) {
        // One question at a time; another one (held key, double click) counts as "no".
        if (_uiDlgOpen.ov.isConnected && _uiDlgOpen.ov.style.display !== 'none') return Promise.resolve(o.no);
        _uiDlgOpen.cancel();   // hidden by someone else without an answer
    }
    return new Promise(resolve => {
        const before = document.activeElement, opened = performance.now();
        const make = (tag, cls, parent, txt) => {
            const el = document.createElement(tag);
            el.className = cls;
            if (txt !== undefined) el.textContent = txt;
            if (parent) parent.appendChild(el);
            return el;
        };
        const ov = make('div', 'modal-overlay ui-dlg-overlay'), box = make('div', 'ui-dlg' + (o.danger ? ' danger' : ''), ov);
        box.tabIndex = -1;   // a click into the text keeps the keyboard inside
        box.setAttribute('role', o.input ? 'dialog' : 'alertdialog');
        box.setAttribute('aria-modal', 'true');
        box.setAttribute('aria-labelledby', 'ui-dlg-text');
        make('div', 'ui-dlg-text', box, String(text ?? '')).id = 'ui-dlg-text';
        let inp = null;
        if (o.input) {
            inp = make('input', 'ui-dlg-input', box);
            inp.type = o.password ? 'password' : 'text';
            inp.autocomplete = o.password ? 'one-time-code' : 'off';
            inp.value = String(o.value ?? '');
            inp.setAttribute('aria-labelledby', 'ui-dlg-text');
        }
        if (inp && o.choices) {            // quick answers: one tap writes it into the field
            const quick = make('div', 'ui-dlg-choices', box);
            o.choices.forEach(c => { const b = make('button', 'btn', quick, c); b.type = 'button'; b.onclick = () => { inp.value = c; inp.focus(); }; });
        }
        const row = make('div', 'ui-dlg-act', box);
        const no = make('button', 'btn', row, t('cancel'));
        const alt = o.alt ? make('button', 'btn btn-danger', row, o.alt) : null;      // a third answer: 'alt'
        const yes = make('button', 'btn ' + (o.danger ? 'btn-danger' : 'btn-primary'), row, o.okText || 'OK');
        no.type = yes.type = 'button';
        if (alt) alt.type = 'button';
        no.setAttribute('data-close', '');   // Esc and Back press this one (_closeModalTop)

        const finish = value => {
            if (_uiDlgOpen !== me) return;
            _uiDlgOpen = null;
            ov.style.display = 'none';   // first hidden, so that "Back = close window" notices
            setTimeout(() => ov.remove(), 0);
            // The second click of a double click must not fall through to what lies under the dialog.
            const swallow = e => { if (e.detail > 0) { e.stopImmediatePropagation(); e.preventDefault(); } };
            document.addEventListener('click', swallow, true);
            setTimeout(() => document.removeEventListener('click', swallow, true), 350);
            if (before && before !== document.body && before.isConnected) { try { before.focus({ preventScroll: true }); } catch (e) {} }
            resolve(value);
        };
        // The second click of a double click must not answer a question nobody has read.
        const tooSoon = () => performance.now() - opened < 350;
        const accept = () => { if (!tooSoon()) finish(inp ? inp.value : true); };
        const me = _uiDlgOpen = { ov: ov, cancel: () => finish(o.no) };
        yes.onclick = accept;
        if (alt) alt.onclick = () => { if (!tooSoon()) finish('alt'); };
        no.onclick = e => { if (!(e.detail > 0 && tooSoon())) finish(o.no); };
        ov.addEventListener('click', e => e.stopPropagation());   // menus under the dialog close on an outside click
        ov.addEventListener('keydown', e => {
            if (e.key === 'Escape') return;   // handled for every window below
            if (e.key === 'Tab' && e.target !== box) return;
            e.stopPropagation();   // page shortcuts are off while the question is open
            if (e.key === 'Tab') { e.preventDefault(); (e.shiftKey ? yes : inp || no).focus(); }
            else if (e.key === 'Enter' && e.repeat) e.preventDefault();   // key still held from the button that asked
            else if (e.key === 'Enter' && e.target === inp && !e.isComposing) { e.preventDefault(); accept(); }
        });
        ov.style.display = 'flex';
        document.body.appendChild(ov);
        (inp || (o.danger ? no : yes)).focus();
        if (inp) inp.select();
    });
}

function _uiConfirm(text, o) { return _uiDialog(text, { ...o, input: false, no: false }); }
function _uiPrompt(text, value, o) { return _uiDialog(text, { ...o, input: true, value: value, no: null }); }

// Rights a component measured on its host, shown next to its version; a tap explains it.
function _privBadge(p) {
    if (p !== 'root' && p !== 'limited' && p !== 'none' && p !== 'unknown') return '';
    const why = `priv_${p}_title`;
    return ` <span role="button" tabindex="0" class="priv-badge ${p}" title="${_escape(t(why))}" onclick="event.stopPropagation(); showToast(t('${why}'), 'info')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();event.stopPropagation();this.click();}">${_escape(t('priv_' + p))}</span>`;
}

// ── Back = close window (14) ────────────────────────────────────────────────
// Opening a modal adds a history entry; the system Back (Android, gesture,
// browser button) closes the topmost window instead of leaving the application.
// Closing with the cross removes the entry so the history does not pile up.
(function () {
    let opened = 0, ignorePop = 0, closingFromPop = false, backTimer = 0;
    const state = new WeakMap();
    const isVisible = m => getComputedStyle(m).display !== 'none' && getComputedStyle(m).visibility !== 'hidden';

    function change(m) {
        const ted = isVisible(m), previous = state.get(m) || false;
        if (ted === previous) return;
        state.set(m, ted);
        if (ted) {
            opened++;
            // A window opened right after another one closed (two questions in a row, an item of
            // the palette) takes over its entry: a return still pending would remove the new
            // entry and Back would then leave the application.
            if (backTimer) { clearTimeout(backTimer); backTimer = 0; }
            else history.pushState({ sentinelModal: opened }, '', location.href);
        } else if (opened > 0) {
            opened--;
            // Go back only when the current entry is ours and no return is pending yet.
            // Otherwise another history.back() (e.g. two windows closed quickly one after
            // the other, or a window that did not create an entry) would leave the application
            // to the previous page — the login form, which looked like
            // a logout. An entry that is not removed does no harm: Back on it closes nothing.
            if (!closingFromPop && ignorePop === 0 && !backTimer && history.state && history.state.sentinelModal) {
                backTimer = setTimeout(() => { backTimer = 0; ignorePop++; history.back(); }, 0);
            }
        }
    }

    window.addEventListener('popstate', () => {
        if (ignorePop > 0) { ignorePop--; return; }
        const m = _topmost();
        if (!m) return;
        closingFromPop = true;
        try { _closeModalTop(m); change(m); } finally { closingFromPop = false; }
    });

    function watch(m) {
        if (m._sentinelSleduje) return;
        m._sentinelSleduje = true;
        // Default "closed" and evaluate right away: a modal created at runtime is
        // often shown before the observer starts watching it — otherwise
        // opening it would not create an entry and Back would leave the application.
        state.set(m, false);
        change(m);
        new MutationObserver(() => change(m)).observe(m, { attributes: true, attributeFilter: ['style', 'class'] });
    }
    document.addEventListener('DOMContentLoaded', () => {
        document.querySelectorAll('.modal-overlay, .docs-modal').forEach(watch);
        // Modals created at runtime (document.createElement) are added automatically.
        new MutationObserver(muts => muts.forEach(mu => mu.addedNodes.forEach(n => {
            if (n.nodeType === 1 && n.matches && n.matches('.modal-overlay, .docs-modal')) watch(n);
        }))).observe(document.body, { childList: true });
    });
})();

// ── Stage 6 (32): PWA — install to desktop/phone ────────────────────────────
// The service worker caches only versioned static files; never HTML or API.
if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', () => {
        navigator.serviceWorker.register('/sw.js').catch(() => {});
    });
}

// Locale for date and time by UI language (previously hard-coded cs-CZ even in English).
function _uiLoc() { return (typeof currentLang !== 'undefined' && currentLang === 'en') ? 'en-GB' : 'cs-CZ'; }

// A CSV cell that a spreadsheet would run as a formula gets a leading quote (same rule as utils.csv_row on the server).
function _csvSafe(v) {
    return typeof v === 'string' && /^[=+\-@\t\r]/.test(v) && !/^[+-]?\d+(\.\d+)?$/.test(v) ? "'" + v : v;
}

// ── Functions that are not set up ──────────────────────────────────────────
// <body class="off-ai off-ssh off-rt">: their buttons are dimmed (style.css) and say why instead of ending in an error.
const _OFF_BUTTONS = {
    ai: '#ai-badge, #batch-ai-btn, #correlate-ai-btn, [onclick*="openAutofixModal"]',
    ssh: '[onclick*="openSshModal"], [onclick*="openBatchSshModal"], [onclick*="_skmTestSsh"]',
    rt: '[onclick*="openIssuesModal(\'rt\')"]'
};
document.addEventListener('click', e => {
    const off = Object.keys(_OFF_BUTTONS).find(f => document.body.classList.contains('off-' + f) && e.target.closest?.(_OFF_BUTTONS[f]));
    if (!off) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    showToast(t('off_' + off), 'info');
}, true);

// Placeholder of a window that is loading: the shape of a list, so the page does not jump when it comes
const _SKELETON = '<div class="skeleton-row"></div>'.repeat(4);

// An empty window because the function is switched off: says so and leads to the settings
function _emptyOff(key) {
    const set = ['admin', 'superadmin'].includes(window.currentRole)
        ? ` <button type="button" class="btn btn-sm" onclick="openSettingsModal()"><i class="fa-solid fa-gear"></i> ${t('hdr_settings')}</button>` : '';
    return `<div class="prop-empty"><i class="fa-solid fa-power-off" aria-hidden="true"></i> ${t(key)}${set}</div>`;
}

// ── Windows loaded when first opened ───────────────────────────────────────
// The scripts of these windows are not part of the page. Each function something else calls is here as a stand-in that
// loads the script (which replaces the stand-in with the real one) and then calls it.
const _LAZY = [
    {files: ['aegis'], names: ['openAegis', 'closeAegis', 'openBlacklist', 'closeBlacklist', '_aegTab', '_aegReload', '_blLoad', '_blExport', '_blRender', 'closeAddressAudit', '_aaExport']},
    {files: ['cve', 'vulns'], names: ['openVulns', 'closeVulns', '_vulnRefresh']},
    {files: ['cve', 'seccenter'], names: ['openSecCenter', 'openSecCenterHost', '_scShare', '_scExport', '_scPage']},
    {files: ['backup'], names: ['openBackups', 'closeBackups']}
];
const _lazyLoaded = {};
const _lazyBase = document.currentScript?.src || '/static/script-base.min.js';     // carries the ?v= of this build

function _lazyScript(name) {
    return _lazyLoaded[name] = _lazyLoaded[name] || new Promise((ok, failed) => {
        const s = document.createElement('script');
        s.src = _lazyBase.replace('script-base', 'script-' + name);
        s.async = false;
        s.onload = ok;
        s.onerror = () => { delete _lazyLoaded[name]; s.remove(); showToast(t('load_error'), 'error'); failed(new Error(name)); };
        document.head.appendChild(s);
    });
}

const _lazyAll = files => Promise.all(files.map(_lazyScript));

_LAZY.forEach(group => group.names.forEach(name => {
    const standIn = window[name] = async function (...args) {
        if (name === '_scPage' && !args[0]) return;          // leaving a list that was never loaded
        await _lazyAll(group.files);
        if (window[name] !== standIn) return window[name].apply(this, args);
    };
}));

// A link to Security Center (#security…), at the start or later, before its script is there
function _lazyFromHash() {
    if (!/^#security(\?|$)/.test(location.hash) || _lazyLoaded.seccenter) return;
    const hash = location.hash;
    _lazyAll(['cve', 'seccenter']).then(() => _scFromHash(hash), () => {});
}
document.addEventListener('DOMContentLoaded', () => { if (document.getElementById('sc-pane')) _lazyFromHash(); });
window.addEventListener('hashchange', _lazyFromHash);
