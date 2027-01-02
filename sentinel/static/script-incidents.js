// UI stage 4: unified incident list with filters and saved views (9),
// detail in a side panel (11) with a timeline (12) and "Undo" instead of
// confirmations (23). Cards are built by the server; here they are only filtered and completed.

function _incEsc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function _incLs(k, v) {
    try { if (v === undefined) return JSON.parse(localStorage.getItem(k) || 'null'); localStorage.setItem(k, JSON.stringify(v)); } catch (e) { return null; }
}

// ── Filters (9) ─────────────────────────────────────────────────────────────
const _INC_SEV = ['critical', 'high', 'medium', 'low'];
const _INC_CH = ['security', 'agent', 'infra', 'root'];
let _incFilter = { sev: [], ch: [] };

function _incActiveFilter() { return _incFilter.sev.length || _incFilter.ch.length || _incFilter.host; }

function _incToggle(kind, value) {
    const a = _incFilter[kind];
    const i = a.indexOf(value);
    if (i >= 0) a.splice(i, 1); else a.push(value);
    _incBar();
    _incApply();
}

function _incClearFilter() { _incFilter = { sev: [], ch: [] }; _incBar(); _incApply(); }

function _incViews() { return _incLs('sentinel_inc_views') || {}; }

async function _incSaveView() {
    const name = await _uiPrompt(t('inc_view_name'), '', {okText: t('dlg_save')});
    if (!name) return;
    const p = _incViews();
    p[name.slice(0, 40)] = { kanal: currentOpenChannel, sev: [..._incFilter.sev], ch: [..._incFilter.ch] };
    _incLs('sentinel_inc_views', p);
    showToast(t('inc_view_saved', { name: name }), 'success');
    _incBar();
}

function _incOpenView(name) {
    const v = _incViews()[name];
    if (!v) return;
    _incFilter = { sev: [...(v.sev || [])], ch: [...(v.ch || [])] };
    if (v.kanal && v.kanal !== currentOpenChannel) openIssuesModal(v.kanal);
    else { _incBar(); _incApply(); }
}

function _incDeleteView(name) {
    const p = _incViews();
    delete p[name];
    _incLs('sentinel_inc_views', p);
    _incBar();
}

function _incBar() {
    const modal = document.getElementById('dedicated-issues-modal');
    const body = document.getElementById('dedicated-modal-body');
    if (!modal || !body) return;
    let bar = document.getElementById('inc-filter-bar');
    if (!bar) {
        bar = document.createElement('div');
        bar.id = 'inc-filter-bar';
        body.parentElement.insertBefore(bar, body);
    }
    // "Delete all in category" makes no sense in the list of all incidents.
    const deleteAll = modal.querySelector('[onclick="deleteAllInChannel()"]');
    if (deleteAll) deleteAll.style.display = currentOpenChannel === 'all' ? 'none' : '';
    if (currentOpenChannel === 'rt') { bar.style.display = 'none'; return; }
    bar.style.display = '';
    const chip = (kind, v, txt, extra) => `<button type="button" class="chip inc-chip ${_incFilter[kind].includes(v) ? 'on' : ''} ${extra || ''}"
        onclick="_incToggle('${kind}','${v}')" aria-pressed="${_incFilter[kind].includes(v)}">${txt}</button>`;
    const sev = _INC_SEV.map(s => chip('sev', s, `<i class="fa-solid ${(_SEV_ICONS || {})[s] || ''}"></i>${t('sev_' + s)}`, 'sev-' + s)).join('');
    const ch = currentOpenChannel === 'all'
        ? _INC_CH.filter(c => c !== 'root' || ['admin', 'superadmin'].includes(window.currentRole)).map(c => chip('ch', c, t('mynotify_cat_' + c))).join('') : '';
    const views = Object.keys(_incViews());
    const sel = views.length ? `<select class="field inc-views" onchange="if(this.value)_incOpenView(this.value);this.value=''" aria-label="${t('inc_views')}">
        <option value="">${t('inc_views')} (${views.length})</option>${views.map(n => `<option value="${_incEsc(n)}">${_incEsc(n)}</option>`).join('')}</select>` : '';
    const host = _incFilter.host ? `<button type="button" class="chip inc-chip on" onclick="_incFilter.host='';_incBar();_incApply()">${_incEsc(_incFilter.host)} <i class="fa-solid fa-xmark"></i></button>` : '';
    bar.innerHTML = `<div class="inc-row">${host}${sev}${ch ? '<span class="inc-sep"></span>' + ch : ''}</div>
        <div class="inc-row inc-row2">${sel}
        <button type="button" class="btn btn-sm" onclick="_incSaveView()"><i class="fa-solid fa-bookmark"></i> ${t('inc_save_view')}</button>
        <button type="button" class="btn btn-sm" onclick="openHandover()"><i class="fa-solid fa-right-left"></i> ${t('ho_title')}</button>
        ${window.currentRole !== 'viewer' ? `<button type="button" class="btn btn-sm" onclick="openManualFinding()"><i class="fa-solid fa-plus"></i> ${t('mf_title')}</button>` : ''}
        ${_incActiveFilter() ? `<button type="button" class="btn btn-sm btn-ghost" onclick="_incClearFilter()"><i class="fa-solid fa-xmark"></i> ${t('inc_clear_filter')}</button>` : ''}
        <span class="inc-count muted" id="inc-count"></span></div>`;
}

// The machine reports the finding no more, but only a person may close it. The date is left out for today.
function _incOver(iso) {
    if (!iso) return '';
    const today = new Date(iso).toDateString() === new Date().toDateString();
    return `<span class="kat-chip over-chip"><i class="fa-solid fa-hourglass-half" aria-hidden="true"></i> ${_incEsc(t('inc_over', { time: today ? fmtClock(iso) : fmtTs(iso) }))}</span>`;
}

// Filters cards after every re-render of the list; hides empty groups.
function _incApply() {
    const body = document.getElementById('dedicated-modal-body');
    if (!body) return;
    const cards = [...body.querySelectorAll('[data-issue-card]')];
    body.querySelectorAll('[data-over]').forEach(el => { el.innerHTML = _incOver(el.dataset.over); });
    let visible = 0;
    cards.forEach(k => {
        const hidden = _incHidden.has(k.getAttribute('data-issue-key'));
        const ok = !hidden
            && (!_incFilter.sev.length || _incFilter.sev.includes(k.dataset.sev))
            && (!_incFilter.ch.length || _incFilter.ch.includes(k.dataset.ch))
            && (!_incFilter.host || k.dataset.host === _incFilter.host.toLowerCase())
            && (!_incTextQ || issueCardMatches(k, _incTextQ));
        k.style.display = ok ? '' : 'none';
        if (ok) visible++;
    });
    body.querySelectorAll('details[data-group-key]').forEach(d => {
        if (!d.querySelector('[data-issue-card]')) return;
        const n = [...d.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none').length;
        d.style.display = n ? '' : 'none';
    });
    body.querySelectorAll('[data-group-row]').forEach(row => { row.style.display = _incTextQ ? 'none' : ''; });
    let empty = document.getElementById('inc-empty');
    if (cards.length && !visible && _incActiveFilter()) {
        if (!empty) {
            empty = document.createElement('div');
            empty.id = 'inc-empty';
            empty.className = 'inc-empty';
            body.appendChild(empty);
        }
        empty.innerHTML = `<i class="fa-solid fa-filter-circle-xmark"></i><p>${t('inc_no_match')}</p>
            <button type="button" class="btn" onclick="_incClearFilter()">${t('inc_clear_filter')}</button>`;
    } else if (empty) empty.remove();
    const c = document.getElementById('inc-count');
    if (c) c.textContent = cards.length ? t('inc_shown', { n: visible, total: cards.length }) : '';
    _incBatch(!!_incTextQ);
}

// ── Stage 6 (27): long list in batches ──────────────────────────────────────
// Hundreds of cards are rendered only up to _incLimit; the rest is hidden by a class (not
// style.display, which the filters control) and shown by a button. The limit survives
// the automatic refresh every 3 s, a new channel resets it to the start. During a text
// search there is no batching — a matching card must not stay beyond the limit.
const _INC_BATCH = 50;
let _incLimit = _INC_BATCH, _incTextQ = '';

function _incMore() { _incLimit += _INC_BATCH; _incBatch(false); }

function _incBatch(turnOff) {
    const body = document.getElementById('dedicated-modal-body');
    if (!body) return;
    body.querySelectorAll('.inc-pozdeji').forEach(el => el.classList.remove('inc-pozdeji'));
    let tl = document.getElementById('inc-more');
    const visible = [...body.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none');
    const remaining = turnOff ? 0 : Math.max(0, visible.length - _incLimit);
    if (!remaining) { if (tl) tl.remove(); return; }
    visible.slice(_incLimit).forEach(k => k.classList.add('inc-pozdeji'));
    // a group whose cards are all beyond the limit is hidden too
    body.querySelectorAll('details[data-group-key]').forEach(d => {
        const cards = [...d.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none');
        if (cards.length && cards.every(k => k.classList.contains('inc-pozdeji'))) d.classList.add('inc-pozdeji');
    });
    if (!tl) {
        tl = document.createElement('button');
        tl.id = 'inc-more';
        tl.type = 'button';
        tl.className = 'btn inc-more';
        tl.onclick = _incMore;
    }
    // Only when it is not last: moving the node is a childList change watched by
    // the MutationObserver over the list — otherwise it would be called endlessly.
    if (body.lastElementChild !== tl) body.appendChild(tl);
    tl.textContent = t('inc_show_more', { n: Math.min(_INC_BATCH, remaining), rest: remaining });
}

document.addEventListener('DOMContentLoaded', () => {
    const body = document.getElementById('dedicated-modal-body');
    if (body) new MutationObserver(() => { _incBar(); _incApply(); }).observe(body, { childList: true });
    const modal = document.getElementById('dedicated-issues-modal');
    // New channel = clean filter (saved views set it themselves).
    if (modal) new MutationObserver(() => {
        if (getComputedStyle(modal).display === 'none') { _incFilter = { sev: [], ch: [] }; _incLimit = _INC_BATCH; _incTextQ = ''; }
    }).observe(modal, { attributes: true, attributeFilter: ['style'] });
});
document.addEventListener('sentinel:lang', () => { _incBar(); _incApply(); });

// The unified list has its own title.
function _incTitle() {
    if (currentOpenChannel !== 'all') return;
    const el = document.getElementById('dedicated-modal-title');
    if (el) el.innerHTML = `<i class="fa-solid fa-list-check" style="color:var(--accent)"></i> ${t('inc_all_title')}`;
}
document.addEventListener('DOMContentLoaded', () => {
    const el = document.getElementById('dedicated-modal-title');
    if (el) new MutationObserver(() => { if (currentOpenChannel === 'all' && !el.textContent.includes(t('inc_all_title'))) _incTitle(); })
        .observe(el, { childList: true, characterData: true, subtree: true });
});

// Open the unified list directly with a filter (from the overview tiles).
function openIncidents(sev, ch, host) {
    openIssuesModal('all');
    _incFilter = { sev: sev ? [sev] : [], ch: ch ? [ch] : [], host: host || '' };
    _incTitle();
    setTimeout(() => { _incBar(); _incApply(); }, 0);
}

// ── Undo instead of confirmations (23) ──────────────────────────────────────
// The action shows in the UI immediately (the card disappears), it is sent to the server only after 8 s.
// Undo cancels it. When the page is closed, pending actions are sent (keepalive).
const _incHidden = new Set();
const _incPending = new Map();

function _incDeferredAction(kb64, url, msg, err) {
    if (_incPending.has(kb64)) return;
    _incHidden.add(kb64);
    _incApply();
    _ovRender();
    _openIssueDrawerClose(kb64);
    const send = async () => {
        _incPending.delete(kb64);
        try {
            const r = await fetch(url, { method: 'POST' });
            if (!r.ok) throw new Error('HTTP ' + r.status);
        } catch (e) {
            _incHidden.delete(kb64);
            _incApply();
            _ovRender();
            showToast(err + ' (' + e.message + ')', 'error');
            return;
        }
        if (typeof refreshModalIssuesContent === 'function') await refreshModalIssuesContent(false);
        await _ovLoad();
        _incHidden.delete(kb64);
    };
    const timer = setTimeout(send, 8000);
    _incPending.set(kb64, { timer, url });
    showToast({ body: msg, type: 'info', timeout: 8000, action: { label: t('inc_undo'), fn: () => {
        clearTimeout(timer);
        _incPending.delete(kb64);
        _incHidden.delete(kb64);
        _incApply();
        _ovRender();
    } } });
}

window.addEventListener('pagehide', () => {
    _incPending.forEach(v => { clearTimeout(v.timer); try { fetch(v.url, { method: 'POST', keepalive: true }); } catch (e) {} });
    _incPending.clear();
});

// ── Detail in a side panel (11) + timeline (12) ─────────────────────────────
const _INC_EVENTS = {
    opened: ['fa-circle-plus', 'inc_ev_opened'], repeated: ['fa-repeat', 'inc_ev_repeated'], ack: ['fa-check', 'inc_ev_ack'],
    resolved: ['fa-circle-check', 'inc_ev_resolved'], opened_before: ['fa-clock-rotate-left', 'inc_ev_opened_before'],
    comment: ['fa-comment', 'inc_ev_comment'], action_proposed: ['fa-lightbulb', 'inc_ev_action_proposed'],
    action_done: ['fa-terminal', 'inc_ev_action_done'], fix: ['fa-wrench', 'inc_ev_fix'], autonomy: ['fa-robot', 'inc_ev_autonomy'],
};
let _drawerKey = null;

// 501: recurring agent finding -> proposal for a permanent config change (role variable
// in Ansible), not a one-off command. Just a hint: nothing changes by itself.
function _incCfgHint(h) {
    if (!h || !h.yaml) return '';
    return `<div class="sec-title">${t('inc_cfg_hint_title')}</div>
        <div class="inc-cfg-hint">
            <p>${_incEsc(t('inc_cfg_hint_' + h.reason, { n: h.repeats }))}</p>
            <pre><code>${_incEsc(h.yaml)}</code></pre>
            <div class="inc-cfg-hint-foot">
                <small>${t('inc_cfg_hint_where')}</small>
                <button type="button" class="btn btn-sm" onclick="_incCfgCopy(this)"><i class="fa-regular fa-copy"></i> ${t('inc_cfg_copy')}</button>
            </div>
        </div>`;
}

function _incCfgCopy(btn) {
    const code = btn.closest('.inc-cfg-hint').querySelector('code').textContent;
    try { navigator.clipboard.writeText(code).then(() => _showToast(t('inc_cfg_copied'), 'success')); }
    catch (e) { _showToast(t('inc_cfg_copy_failed'), 'error'); }
}

function _openIssueDrawerClose(kb64) {
    if (kb64 && kb64 !== _drawerKey) return;
    const d = document.getElementById('issue-drawer');
    if (d) d.style.display = 'none';
    _drawerKey = null;
}

async function _openIssueDrawer(kb64) {
    let d = document.getElementById('issue-drawer');
    if (!d) {
        d = document.createElement('div');
        d.id = 'issue-drawer';
        d.className = 'modal-overlay inc-drawer-overlay';
        d.setAttribute('role', 'dialog'); d.setAttribute('aria-modal', 'true');
        d.onclick = e => { if (e.target === d) _openIssueDrawerClose(); };
        document.body.appendChild(d);
    }
    _drawerKey = kb64;
    // Above the highest open window: the application raises window z-index at runtime,
    // a fixed value ended up below the incident window.
    const maxZ = Math.max(600, ...[...document.querySelectorAll('.modal-overlay')]
        .filter(x => x !== d && getComputedStyle(x).display !== 'none')
        .map(x => parseInt(getComputedStyle(x).zIndex) || 0));
    d.style.zIndex = String(maxZ + 1);
    d.innerHTML = `<aside class="modal inc-drawer"><div class="modal-header"><span>${t('inc_detail')}</span>
        <i class="fa-solid fa-xmark" data-close onclick="_openIssueDrawerClose()"></i></div>
        <div class="modal-body">${'<div class="skeleton-row"></div>'.repeat(4)}</div></aside>`;
    d.style.display = 'flex';
    let data;
    try {
        const r = await fetch(`/api/issues/${kb64}/detail?lang=${encodeURIComponent(typeof currentLang !== 'undefined' ? currentLang : 'cs')}`);
        if (!r.ok) throw new Error('HTTP ' + r.status);
        data = await r.json();
    } catch (e) {
        d.querySelector('.modal-body').innerHTML = `<div class="inc-empty"><i class="fa-solid fa-triangle-exclamation"></i><p>${e.message === 'HTTP 404' ? t('inc_missing') : `${t('load_error')} (${_incEsc(e.message)})`}</p></div>`;
        return;
    }
    if (_drawerKey !== kb64) return;
    const i = data.issue || {};
    const axis = (data.events || []).map(u => {
        const [ik, key] = _INC_EVENTS[u.typ] || ['fa-circle', u.typ];
        const who = u.by ? ` · <b>${_incEsc(u.by)}</b>` : '';
        const extraCount = u.typ === 'repeated' ? ` ×${u.n}` : '';
        const state = u.typ === 'autonomy' ? (u.ok === null ? ' ?' : u.ok ? ' ✓' : ' ✗') : (u.status ? ` · ${_incEsc(u.status)}` : '');
        return `<li class="inc-ev inc-ev-${u.typ}"><i class="fa-solid ${ik}"></i><div><div class="inc-ev-h">${t(key)}${extraCount}${who}${state}
            <span>${timeHtml(u.ts)}</span></div>${u.text ? `<div class="inc-ev-t">${_incEsc(u.text)}</div>` : ''}</div></li>`;
    }).join('');
    const ch = i.channel || '';
    const meta = `<dl class="inc-d-meta">
                <dt>${t('inc_channel')}</dt><dd>${_incEsc(t('mynotify_cat_' + (['security', 'agent', 'root', 'autonomy', 'maintenance', 'prediction', 'seccenter'].includes(ch) ? ch : 'infra')))}</dd>
                ${i.source_silent_since !== null && i.source_silent_since !== undefined ? `<dt>${t('src_source')}</dt><dd><span class="src-silent"><i class="fa-solid fa-link-slash"></i> ${t('src_silent')}</span> ${i.source_silent_since ? timeHtml(i.source_silent_since) : ''}</dd>` : ''}
                <dt>${t('inc_detector')}</dt><dd>${_incEsc(i.plugin_label || i.plugin || '—')}${i.plugin && i.plugin_label && i.plugin_label !== i.plugin ? ` <code style="opacity:.6;font-size:.8em;">${_incEsc(i.plugin)}</code>` : ''}</dd>
                <dt>${t('inc_first_seen')}</dt><dd>${timeHtml(i.first_seen)}</dd>
                <dt>${t('inc_last_seen')}</dt><dd>${timeHtml(i.last_seen)}</dd>
                <dt>${t('inc_count')}</dt><dd>${i.count || 1}×</dd>
            </dl>`;
    d.querySelector('.inc-drawer').innerHTML = `<div class="modal-header"><span>${sevBadge(i.severity)} <b>${_incEsc(i.host || '')}</b></span>
        <i class="fa-solid fa-xmark" data-close onclick="_openIssueDrawerClose()"></i></div>
        <div class="modal-body">
            ${i.cleared_at ? `<p style="margin:0 0 10px;">${_incOver(i.cleared_at)}</p>` : ''}
            ${_hostNote(data.host_note)}
            ${i.host && window.currentRole !== 'viewer' ? `<p><button type="button" class="btn btn-sm" data-host="${_incEsc(i.host)}" onclick="_hostNoteEdit(this.dataset.host, () => _openIssueDrawer('${kb64}'))"><i class="fa-solid fa-note-sticky"></i> ${t('hn_edit')}</button></p>` : ''}
            ${_incView(i.view, i.text)}
            ${_incAdvice(data.advice)}
            ${i.plugin ? `<p><button type="button" class="btn" data-kind="${_incEsc(i.plugin)}" onclick="_openIssueDrawerClose();openFindingDocs(this.dataset.kind)"><i class="fa-solid fa-book"></i> ${t('inc_docs_row')}</button></p>` : ''}
            ${i.key === 'SENTINEL|health|agent_pending' ? `<p><button type="button" class="btn btn-primary" onclick="_openIssueDrawerClose();openAgentManager('pending')"><i class="fa-solid fa-hourglass-half"></i> ${t('ag_wait_show')}</button></p>` : ''}
            ${i.key ? _incDrawerActions(kb64) : ''}
            ${meta}
            ${_incAlertLinks(i.text)}
            ${_incCfgHint(data.config_hint)}
            <div class="sec-title">${t('inc_timeline')}</div>
            ${axis ? `<ol class="inc-timeline">${axis}</ol>` : `<div class="muted">${t('inc_no_events')}</div>`}
        </div>`;
}

// A window above the others, for the handover and for a finding entered by hand.
function _incSheet(title, body) {
    document.getElementById('inc-sheet')?.remove();
    const d = document.createElement('div');
    d.id = 'inc-sheet';
    d.className = 'modal-overlay';
    d.setAttribute('role', 'dialog'); d.setAttribute('aria-modal', 'true'); d.setAttribute('aria-label', title);
    d.onclick = e => { if (e.target === d) d.remove(); };
    d.innerHTML = `<div class="modal" style="width:640px;max-width:95%;max-height:85vh;display:flex;flex-direction:column;"><div class="modal-header"><span>${_incEsc(title)}</span>
        <button type="button" class="duty-x" data-close aria-label="${t('close')}" onclick="this.closest('#inc-sheet').remove()"><i class="fa-solid fa-xmark"></i></button></div>
        <div class="modal-body" style="overflow-y:auto;">${body}</div></div>`;
    d.style.display = 'flex';
    d.style.zIndex = String(1 + Math.max(900, ...[...document.querySelectorAll('.modal-overlay')]
        .filter(x => getComputedStyle(x).display !== 'none').map(x => parseInt(getComputedStyle(x).zIndex) || 0)));
    document.body.appendChild(d);
    return d;
}

// What whoever takes over needs: new, still open and put off.
async function openHandover(hours) {
    hours = hours || 12;
    const r = await fetch(`/api/handover?hours=${hours}&lang=${encodeURIComponent(typeof currentLang !== 'undefined' ? currentLang : 'cs')}`);
    if (!r.ok) { showToast(t('load_error'), 'error'); return; }
    const d = await r.json();
    const row = x => `<li><button type="button" class="btn btn-ghost btn-sm" data-key="${_incEsc(x.key)}">${sevBadge(x.severity)} <b>${_incEsc(x.host)}</b>: ${_incEsc(x.text)}
        ${x.until ? ` · ${t('ho_until')} ${timeHtml(x.until)}` : ''}${x.by ? ` · <i class="fa-solid fa-user-check"></i> ${_incEsc(x.by)}` : ''}</button></li>`;
    const part = name => `<div class="sec-title">${t('ho_' + name)} (${d.counts[name]})</div>`
        + (d[name].length ? `<ul class="ho-list">${d[name].map(row).join('')}</ul>` : `<p class="muted">${t('ho_none')}</p>`);
    const sheet = _incSheet(t('ho_title'), `<p><select class="field" aria-label="${t('ho_window')}" onchange="openHandover(+this.value)">${[8, 12, 24, 72, 168]
        .map(h => `<option value="${h}"${h === hours ? ' selected' : ''}>${t('ho_hours', {h})}</option>`).join('')}</select></p>` + ['new', 'open', 'snoozed'].map(part).join(''));
    sheet.querySelectorAll('[data-key]').forEach(b => { b.onclick = () => { sheet.remove(); _openIssueDrawer(b.dataset.key); }; });
}

function openManualFinding() {
    const opt = (values, label, chosen) => values.map(v => `<option value="${v}"${v === chosen ? ' selected' : ''}>${label(v)}</option>`).join('');
    const sheet = _incSheet(t('mf_title'), `<form class="mf-form">
        <label>${t('mf_host')}<input class="field" name="host" maxlength="100" required></label>
        <label>${t('mf_text')}<textarea class="field" name="text" rows="4" maxlength="1000" required></textarea></label>
        <label>${t('ui_severity')}<select class="field" name="severity">${opt(_INC_SEV, v => t('sev_' + v), 'medium')}</select></label>
        <label>${t('inc_channel')}<select class="field" name="channel">${opt(['infra', 'security'], v => t('mynotify_cat_' + v), 'infra')}</select></label>
        <button type="submit" class="btn btn-primary">${t('mf_add')}</button></form>`);
    sheet.querySelector('form').onsubmit = async e => {
        e.preventDefault();
        const r = await fetch('/api/issues/manual', {method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(Object.fromEntries(new FormData(e.target)))});
        if (!r.ok) { showToast((await r.json().catch(() => ({}))).error || t('load_error'), 'error'); return; }
        sheet.remove();
        showToast(t('mf_done'), 'success');
        if (typeof refreshModalIssuesContent === 'function') refreshModalIssuesContent(false);
    };
    sheet.querySelector('input').focus();
}

// Watched addresses and domains, one per line: "name | address | timeout | failures" and "domain | A, MX".
async function openWatched() {
    const r = await fetch('/api/config/watched');
    if (!r.ok) { showToast(t('load_error'), 'error'); return; }
    const d = await r.json();
    const urls = d.heartbeat_urls.map(e => [e.name, e.url, e.timeout_s ?? '', e.failures ?? ''].join(' | ').replace(/( \| )+$/, '')).join('\n');
    const domains = d.dns_checks.map(e => `${e.domain} | ${(e.types || ['A']).join(', ')}`).join('\n');
    const sheet = _incSheet(t('wa_title'), `<form class="mf-form">
        <label>${t('wa_urls')}<textarea class="field" name="urls" rows="7" spellcheck="false" placeholder="web | https://example.org/health | 10 | 3">${_incEsc(urls)}</textarea></label>
        <label>${t('wa_dns')}<textarea class="field" name="dns" rows="5" spellcheck="false" placeholder="example.org | A, MX">${_incEsc(domains)}</textarea></label>
        <button type="submit" class="btn btn-primary">${t('dlg_save')}</button></form>`);
    sheet.querySelector('form').onsubmit = async e => {
        e.preventDefault();
        const lines = n => e.target[n].value.split('\n').map(l => l.split('|').map(x => x.trim())).filter(p => p[0]);
        const res = await fetch('/api/config/watched', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
            heartbeat_urls: lines('urls').map(([name, url, timeout_s, failures]) => ({name, url, timeout_s, failures})),
            dns_checks: lines('dns').map(([domain, types]) => ({domain, types: (types || 'A').split(',').map(x => x.trim()).filter(Boolean)}))})});
        if (!res.ok) { showToast((await res.json().catch(() => ({}))).error || t('load_error'), 'error'); return; }
        sheet.remove();
        showToast(t('wa_saved'), 'success');
    };
}

// A note of the machine with an end date (host_notes.py).
function _hostNote(n) {
    return n ? `<div class="host-note"><i class="fa-solid fa-note-sticky" aria-hidden="true"></i> ${_incEsc(n.text)} <small>(${_incEsc(n.until)}, ${_incEsc(n.by)})</small></div>` : '';
}

async function _hostNoteEdit(host, done) {
    const url = `/api/hosts/${encodeURIComponent(host)}/note`;
    const old = (await (await fetch(url)).json().catch(() => ({}))).note;
    const text = await _uiPrompt(t('hn_text', {host}), old ? old.text : '', {okText: t('dlg_save')});
    if (text === null) return;
    let until = '';
    if (text.trim()) {
        const week = new Date(Date.now() + 7 * 86400000).toLocaleDateString('sv');
        until = await _uiPrompt(t('hn_until'), old ? old.until : week, {okText: t('dlg_save')});
        if (until === null) return;
    }
    const r = await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({text, until: until.trim()})});
    if (!r.ok) { showToast(t(r.status === 400 ? 'hn_bad_date' : 'load_error'), 'error'); return; }
    showToast(t('hn_saved'), 'success');
    if (done) done();
}

// The finding as a title, facts and items (finding_view.py). All of it was sent by machines: everything is escaped.
function _incView(v, text) {
    if (!v) return `<div class="inc-d-text">${_incEsc(text || '')}</div>`;
    let last = null;
    const facts = v.facts.map(f => {
        const label = f.label === last ? '' : `<dt>${_incEsc(f.label)}</dt>`;
        last = f.label;
        return `${label}<dd>${_incEsc(f.value)}</dd>`;
    }).join('');
    const lines = (list, cls, sign, label) => (list || []).map(x => `<div class="${cls}" title="${_incEsc(label)}"><span aria-hidden="true">${sign}</span><span class="sr-only">${_incEsc(label)}: </span>${_incEsc(x)}</div>`).join('');
    const items = v.items.map(x => `<li><b>${_incEsc(x.name)}</b>${x.note ? `<small>${_incEsc(x.note)}</small>` : ''}${x.detail ? `<div class="inc-v-lines">` +
        lines(x.detail.added, 'inc-v-add', '+', t('inc_v_added')) + lines(x.detail.removed, 'inc-v-del', '−', t('inc_v_removed')) +
        lines(x.detail.changed, '', '~', t('inc_v_changed')) + '</div>' : ''}</li>`).join('');
    return `<div class="inc-d-text">${_incEsc(v.title)}</div>
        ${v.text ? `<p class="inc-v-text">${_incEsc(v.text)}</p>` : ''}
        ${facts ? `<dl class="inc-d-meta">${facts}</dl>` : ''}
        ${items ? `<ul class="inc-v-items">${items}</ul>` : ''}
        ${v.more ? `<p class="muted">${t('inc_v_more', {n: v.more})}</p>` : ''}
        ${v.advice ? `<p class="inc-v-advice"><i class="fa-solid fa-circle-info"></i> ${_incEsc(v.advice)}</p>` : ''}
        <details class="inc-v-raw"><summary>${t('inc_v_raw')}</summary><div>${_incEsc(v.raw)}</div></details>`;
}

// Why the finding matters and what to do about it (finding_advice.py); a detector without a text shows nothing.
function _incAdvice(a) {
    if (!a) return '';
    return `<div class="sec-title">${t('inc_why')}</div><p class="inc-why">${_incEsc(a.why)}</p>
        <div class="sec-title">${t('inc_what')}</div><ol class="inc-steps">${(a.steps || []).map(x => `<li>${_incEsc(x)}</li>`).join('')}</ol>`;
}

// The same rule as the server: assigned permissions replace the role (an administrator always may).
function _incMayComment() {
    const perms = (window.USER_ACCESS || {}).perms;
    if (['admin', 'superadmin'].includes(window.currentRole)) return true;
    return perms ? perms.includes('incidents.act') : window.currentRole === 'operator';
}

function _incDrawerActions(kb64) {
    const admin = ['admin', 'superadmin'].includes(window.currentRole);
    const item = (ik, txt, fn, cls) => `<button type="button" role="menuitem" class="${cls || ''}" onclick="${fn}"><i class="fa-solid ${ik}"></i> ${txt}</button>`;
    return `<div class="inc-d-actions">
        ${admin ? `<button type="button" class="btn btn-primary" onclick="_resolveIssue('${kb64}')"><i class="fa-solid fa-check"></i> ${t('inc_resolved_btn')}</button>
        <button type="button" class="btn" onclick="event.stopPropagation();snoozeIssue('${kb64}', this)"><i class="fa-solid fa-clock"></i> ${t('inc_snooze')}</button>
` : ''}${window.currentRole !== 'viewer' ? `<button type="button" class="btn" onclick="_analyzeIssue('${kb64}')"><i class="fa-solid fa-brain"></i> ${t('inc_analyze')}</button>` : ''}
        <details class="inc-more"><summary class="btn">${t('inc_more')} <i class="fa-solid fa-chevron-down"></i></summary><div class="inc-more-menu" role="menu">
            ${admin ? item('fa-eye-slash', t('sv_ignore_permanently'), `_ignoreIssue('${kb64}')`) : ''}
            ${item('fa-comment', t(_incMayComment() ? 'inc_comment' : 'comments_title'), `openIssueCommentsModal('${kb64}')`)}
            ${item('fa-link', t('inc_copy_link'), `_incCopyLink('${kb64}')`)}
            ${admin ? item('fa-trash', t('sv_delete_record'), `_deleteIssue('${kb64}')`, 'danger') : ''}
        </div></details></div>`;
}

function _incCopyLink(kb64) {
    const url = location.origin + location.pathname + '#issue/' + kb64;
    if (!navigator.clipboard) { showToast(url, 'info'); return; }        // plain http: the address is at least shown
    navigator.clipboard.writeText(url).then(() => showToast(t('inc_link_copied'), 'success'), () => showToast(url, 'info'));
}

document.addEventListener('click', e => {
    document.querySelectorAll('.inc-more[open]').forEach(d => { if (!d.contains(e.target) || e.target.closest('.inc-more-menu')) d.open = false; });
});

// ── Link to Alert ───────────────────────────────────────────────────────────
// When Sentinel Alert's address is configured (alert_url), every IP address in the finding text gets
// a button that opens that address in Alert (its intel window and, for an attacker, its place on the globe).
function _incAlertLinks(text) {
    const base = (document.querySelector('meta[name="alert-url"]') || {}).content;
    if (!base || !/^https?:\/\//i.test(base)) return '';
    const ips = [...new Set(String(text || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])]
        .filter(ip => ip.split('.').every(n => +n <= 255)).slice(0, 3);
    if (!ips.length) return '';
    return `<div class="inc-d-actions">${ips.map(ip =>
        `<a class="btn btn-sm" href="${_incEsc(base.replace(/\/+$/, ''))}/#ip/${encodeURIComponent(ip)}" target="_blank" rel="noopener">` +
        `<i class="fa-solid fa-up-right-from-square"></i> ${t('inc_in_alert')} ${_incEsc(ip)}</a>`).join('')}</div>`;
}

// ── Deep link from other tools (Alert) ──────────────────────────────────────
// `#find/<text>` opens the incident list filtered by that text (an address, a host, a detector).
// Only the filter is set; nothing is sent anywhere. The hash is removed so a reload does not repeat it.
function _incDeepLink() {
    const issue = location.hash.match(/^#issue\/([A-Za-z0-9_=-]{1,800})$/);
    if (issue) {
        history.replaceState(null, '', location.pathname + location.search);
        _openIssueDrawer(issue[1]);
        return;
    }
    const m = location.hash.match(/^#find\/(.+)$/);
    if (!m) return;
    let q;
    try { q = decodeURIComponent(m[1]).slice(0, 120); } catch (e) { return; }
    history.replaceState(null, '', location.pathname + location.search);
    openIssuesModal('all');
    let tries = 0;
    const apply = () => {
        const el = document.getElementById('issues-filter-input');
        const body = document.getElementById('dedicated-modal-body');
        if (el && body && body.children.length && !body.querySelector('.skeleton-row')) {
            el.value = q;
            if (typeof filterIssueCards === 'function') filterIssueCards(q);
        } else if (tries++ < 25) setTimeout(apply, 300);
    };
    setTimeout(apply, 400);
}
window.addEventListener('load', () => setTimeout(_incDeepLink, 800));
window.addEventListener('hashchange', _incDeepLink);
