// UI stage 3: landing overview, what's new, host heatmap, smarter
// badges in the bar and connection state. Data from /api/overview (one request).

const _OV_VISIT_KEY = 'sentinel_last_visit';
let _ovSince = '';
let _ovData = null;

function _ovLs(k, v) {
    try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; }
}

// Issue key in base64 the same as on the server (UTF-8, URL-safe: a "/" would split the path).
function _ovB64(s) {
    const b = new TextEncoder().encode(String(s || ''));
    let bin = '';
    b.forEach(x => { bin += String.fromCharCode(x); });
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_');
}

function _ovEsc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ── Landing overview (5) + what's new (6) + heatmap (7) ─────────────────────
function _ovCollapsed() {
    // On a phone collapsed by default (tiles only) — the expanded overview
    // would take half the screen. The user's choice takes precedence.
    const v = _ovLs('sentinel_dash_collapsed');
    return v === null ? window.innerWidth <= 768 : v === '1';
}

function _ovToggle() {
    _ovLs('sentinel_dash_collapsed', _ovCollapsed() ? '0' : '1');
    _ovRender();
}

function _ovTrend(hours) {
    const max = Math.max(1, ...hours);
    const w = 4, g = 2, h = 26;
    const columns = hours.map((n, i) => {
        const v = Math.max(n ? 2 : 1, Math.round(n / max * h));
        return `<rect x="${i * (w + g)}" y="${h - v}" width="${w}" height="${v}" rx="1" fill="${n ? 'var(--accent)' : 'var(--border)'}"><title>${n}</title></rect>`;
    }).join('');
    return `<svg class="ov-trend" viewBox="0 0 ${hours.length * (w + g)} ${h}" preserveAspectRatio="none" aria-hidden="true">${columns}</svg>`;
}

function _ovTiles(icon, desc, value, cls, acts, pod) {
    return `<button type="button" class="ov-tile ${cls || ''}" onclick="${acts}">
        <i class="fa-solid ${icon}"></i><b>${value}</b><span>${desc}</span>${pod || ''}</button>`;
}

// ── "What to deal with now" ─────────────────────────────────────────────────
// The rows and totals of every filter come with /api/overview; switching a filter sends nothing.
const _OV_FILTERS = [['all', 'ov_f_all'], ['security', 'ov_f_security'], ['ops', 'ov_f_ops'], ['new', 'ov_f_new']];
let _ovFilter = 'all';
function _ovSetFilter(f) { _ovFilter = f; _ovRender(); }

function _ovTodo(todo) {
    if (!todo) return '';
    const byKey = new Map(todo.items.map(x => [x.key, x]));
    const total = todo.totals[_ovFilter] || 0;
    const rows = (todo.filters[_ovFilter] || []).map(k => byKey.get(k)).filter(x => x && !_incHidden.has(_ovB64(x.key)));
    const admin = ['admin', 'superadmin'].includes(window.currentRole);
    const list = rows.map(x => {
        const kb = _ovB64(x.key), text = _ovEsc(x.text.split('\n')[0]);
        return `<div class="ov-row" onclick="_openIssueDrawer('${kb}')">
            <span class="ov-row-sev">${sevBadge(x.severity)}</span><b class="ov-row-host" title="${_ovEsc(x.host)}">${_ovEsc(x.host)}</b>
            <span class="ov-row-txt"><span title="${text}">${text}</span><small>${_ovEsc(x.detector)} ${_incOver(x.cleared_at)}</small></span>
            <span class="ov-row-age">${timeHtml(x.first_seen)}</span>
            <span class="ov-row-act" onclick="event.stopPropagation()">
                ${admin ? `<button type="button" class="btn btn-sm" onclick="_resolveIssue('${kb}')" title="${t('ov_resolve')}"><i class="fa-solid fa-check"></i> <span>${t('ov_resolve')}</span></button>
                <button type="button" class="btn btn-sm" onclick="snoozeIssue('${kb}', this)" title="${t('inc_snooze')}"><i class="fa-solid fa-clock"></i> <span>${t('inc_snooze')}</span></button>` : ''}
                <button type="button" class="btn btn-sm" onclick="_openIssueDrawer('${kb}')" title="${t('ov_detail')}"><i class="fa-solid fa-chevron-right"></i> <span>${t('ov_detail')}</span></button></span></div>`;
    }).join('');
    const chips = _OV_FILTERS.map(([k, key]) => `<button type="button" class="btn btn-sm ${k === _ovFilter ? 'btn-primary' : ''}" aria-pressed="${k === _ovFilter}" onclick="_ovSetFilter('${k}')">${t(key)}</button>`).join('');
    const empty = _noFindings() ? `<div class="ov-row-none">${t('pm_no_findings')}</div>` : `<div class="ov-row-none"><img class="art art-inline" src="/static/art/commander.svg" width="40" height="40" alt=""> ${t(_ovFilter === 'all' ? 'ov_all_clear' : 'ov_filter_empty')}</div>`;
    const ag = (_ovData || {}).agenti || {};
    return `<div class="ov-todo-head"><h2>${t('ov_todo')}</h2>${total ? `<span>${t('ov_todo_n', { n: rows.length, total })}</span>` : ''}<div class="ov-todo-f">${chips}</div></div>
        ${_agWaitHtml(ag.cekaji_hosty || [], ag.cekaji)}
        <div class="ov-todo">${list || empty}</div>
        <button type="button" class="ov-all" onclick="openIncidents()">${t('ov_show_all')} <i class="fa-solid fa-chevron-right"></i></button>`;
}

function _ovRender() {
    const el = _ovEl || document.getElementById('dash-home');
    if (!el || !_ovData) return;
    const d = _ovData;
    const s = d.issues.podle_sev, k = d.issues.podle_kanalu;
    const fresh = d.nove_24h || {};
    const collapsed = _ovCollapsed();
    const sub = txt => `<em>${txt}</em>`;
    const off = d.agenti.offline_hosty || [];
    const tiles = `<div class="ov-tiles">
        ${_ovTiles('fa-skull-crossbones', t('ov_critical'), s.critical || 0, (s.critical ? 'ov-bad' : 'ov-ok'), "openIncidents('critical')", sub(t('ov_new_n', { n: fresh.critical || 0 })))}
        ${_ovTiles('fa-shield-halved', t('ov_security'), k.security || 0, (k.security ? 'ov-warn' : 'ov-ok'), "openIncidents(null,'security')", sub(t('ov_new_n', { n: fresh.security || 0 })))}
        ${(d.rt && d.rt.celkem) ? _ovTiles('fa-ticket', t('ov_rt_critical'), `${d.rt.kriticke}<small>/${d.rt.celkem}</small>`, (d.rt.kriticke ? 'ov-bad' : 'ov-ok'), "openIssuesModal('rt')") : ''}
        ${_ovTiles('fa-server', t('ov_agents_offline'), `${d.agenti.offline}<small>/${d.agenti.celkem}</small>`, (d.agenti.offline ? 'ov-warn' : 'ov-ok'), d.agenti.offline ? "openAgentManager('offline')" : "openAgentManager('all')",
            off.length ? sub(_ovEsc(off.slice(0, 2).join(', ') + (d.agenti.offline > 2 ? ' +' + (d.agenti.offline - 2) : ''))) : '')}
        ${d.autonomie ? _ovTiles('fa-robot', t('ov_autonomy_24h'), d.autonomie.zasahu, (d.autonomie.chyb ? 'ov-warn' : ''), "typeof openAutonomy==='function'&&openAutonomy()",
                d.autonomie.chyb ? `<em class="ov-fail">${t('ov_failed', { n: d.autonomie.chyb })}</em>` : '') : ''}
        ${_ovTiles('fa-circle-check', t('ov_resolved_24h'), d.trend.vyreseno_24h, 'ov-ok', "_ovResolved()")}
    </div>`;
    const more = `<button type="button" class="ov-more-btn" onclick="_ovToggle()" aria-expanded="${!collapsed}">${t('ov_summary')} <i class="fa-solid fa-chevron-${collapsed ? 'down' : 'up'}"></i></button>`;
    if (collapsed) { el.innerHTML = tiles + _ovTodo(d.todo) + more; return; }

    // Brief: counts only, details in the window (previously stretched across the full width).
    let news = '';
    if (d.od_posledne) {
        const o = d.od_posledne;
        news = `<button type="button" class="ov-box ov-compact" onclick="_ovDetailNews()">
            <span class="sec-title">${t('ov_since_last')} ${timeHtml(o.since)}</span>
            <span class="ov-since"><span><b>+${o.nove}</b> ${t('ov_new')}</span><span><b>${o.vyresene}</b> ${t('ov_resolved')}</span></span>
            <span class="ov-more">${t('ov_detail')} <i class="fa-solid fa-chevron-right"></i></span></button>`;
    }

    const hm = d.heatmapa;
    let mapFn = '';
    if (hm.hosty.length) {
        const worst = hm.hosty.slice(0, 3).map(h => {
            const sev = hm.kategorie.map(c => h[c]).filter(Boolean).sort((a, b) => (_OV_ORDER[b] || 0) - (_OV_ORDER[a] || 0))[0] || 'low';
            return `<span class="ov-chip sev-${sev}">${_ovEsc(h.host)} · ${h.n}</span>`;
        }).join('');
        mapFn = `<button type="button" class="ov-box ov-compact" onclick="_ovDetailMap()">
            <span class="sec-title">${t('ov_hosts_with_findings')}: ${hm.hosty.length}${hm.hosty.length === 15 ? '+' : ''}</span>
            <span class="ov-chips">${worst}</span>
            <span class="ov-more">${t('ov_heatmap')} <i class="fa-solid fa-chevron-right"></i></span></button>`;
    }
    const trend = `<div class="ov-box ov-tile-trend"><span class="sec-title">${t('ov_new_24h')}: ${d.trend.nove_po_hodinach.reduce((a, b) => a + b, 0)}</span>${_ovTrend(d.trend.nove_po_hodinach)}</div>`;
    el.innerHTML = tiles + _ovTodo(d.todo) + more + `<div class="ov-grid">${mapFn}${trend}${news}</div>`;
}

const _OV_ORDER = {critical: 4, high: 3, medium: 2, low: 1};

function _ovModal(title, content) {
    let m = document.getElementById('ov-detail-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'ov-detail-modal'; m.className = 'modal-overlay';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = (e) => { if (e.target === m) m.style.display = 'none'; };
        document.body.appendChild(m);
    }
    m.innerHTML = `<div class="modal" style="width:760px;max-width:96%;max-height:88vh;display:flex;flex-direction:column;">
        <div class="modal-header"><span>${title}</span><i class="fa-solid fa-times" style="cursor:pointer" title="${t('close')}"
            onclick="document.getElementById('ov-detail-modal').style.display='none'"></i></div>
        <div class="modal-body" style="overflow-y:auto;padding:12px 16px;">${content}</div></div>`;
    m.style.display = 'flex';
}

function _ovDetailNews() {
    const o = (_ovData || {}).od_posledne; if (!o) return;
    const pol = (o.polozky || []).map(p => { const kb = _ovB64(p.key); return `<button type="button" class="ov-new" onclick="document.getElementById('ov-detail-modal').style.display='none';_openIssueDrawer('${kb}')">
        ${typeof sevBadge === 'function' ? sevBadge(p.severity) : ''}<span class="ov-new-host">${_ovEsc(p.host)}</span>
        <span class="ov-new-txt">${_ovEsc(p.text)}</span>${typeof timeHtml === 'function' ? timeHtml(p.first_seen) : ''}</button>`; }).join('');
    _ovModal(`${t('ov_since_last')} ${typeof timeHtml === 'function' ? timeHtml(o.since) : ''}`,
        `<div class="ov-since"><span><b>+${o.nove}</b> ${t('ov_new')}</span><span><b>${o.vyresene}</b> ${t('ov_resolved')}</span></div>
         ${pol || `<div class="muted">${t('ov_nothing_new')}</div>`}`);
}

function _ovDetailMap() {
    const hm = (_ovData || {}).heatmapa; if (!hm) return;
    const hl = hm.kategorie.map(c => `<th>${_ovEsc(t('mynotify_cat_' + c))}</th>`).join('');
    const rows = hm.hosty.map(h => `<tr><th title="${_ovEsc(h.host)}">${_ovEsc(h.host)}</th>` + hm.kategorie.map(c => {
        const sev = h[c];
        return sev ? `<td><button type="button" class="ov-cell sev-${sev}" title="${_ovEsc(h.host)} · ${_ovEsc(t('mynotify_cat_' + c))} · ${_ovEsc(t('sev_' + sev))}"
            onclick="document.getElementById('ov-detail-modal').style.display='none';openIncidents('${sev}','${c}',this.dataset.host)" data-host="${_ovEsc(h.host)}"><i class="fa-solid ${(_SEV_ICONS || {})[sev] || 'fa-circle'}"></i></button></td>` : '<td><span class="ov-cell ov-empty"></span></td>';
    }).join('') + '</tr>').join('');
    _ovModal(t('ov_heatmap'), `<div class="ov-hm-wrap"><table class="ov-hm"><thead><tr><th></th>${hl}</tr></thead><tbody>${rows}</tbody></table></div>`);
}

function _ovResolved() {
    // Resolved in 24 h = history (previously opened the list of ACTIVE infra — empty)
    if (typeof openToolsModal !== 'function') return;
    openToolsModal('issue_history');
    const s = document.getElementById('ih-days');
    if (s) { s.value = '1'; if (typeof _ihSearch === 'function') _ihSearch(); }
}

async function _ovLoad() {
    try {
        const r = await fetch('/api/overview?lang=' + encodeURIComponent(currentLang) + (_ovSince ? '&since=' + encodeURIComponent(_ovSince) : ''));
        if (r.status === 403) {                    // an account without the permission: say so instead of an empty page
            if (_ovEl) _ovEl.innerHTML = `<div class="muted">${t('sc_forbidden')}</div>`;
            const c = document.getElementById('sum-critical'); if (c) c.style.display = 'none';
        }
        if (!r.ok) return;
        _ovData = await r.json();
        _ovRender();
        if (typeof _sumSync === 'function') _sumSync();
    } catch (e) { /* the overview is an add-on, chat keeps running */ }
}

// The overview sits in the chat history right below the shortened greeting: it scrolls with the messages
// and has full height. Previously it hung above the chat with a fixed max height, so it was not
// fully visible and covered the greeting. Clearing the chat detaches it from the DOM — so the
// element is kept in a variable and placed again.
let _ovEl = null;
function _ovPlace() {
    // Own panel (Overview tab) — no longer in the chat history.
    const pane = document.getElementById('ov-pane');
    if (!pane) return;
    if (!_ovEl) {
        _ovEl = document.createElement('section');
        _ovEl.id = 'dash-home';
        _ovEl.className = 'ov';
        _ovEl.setAttribute('aria-label', 'Overview');
    }
    if (_ovEl.parentNode !== pane) pane.appendChild(_ovEl);
}

// ── Overview / Chat tabs ────────────────────────────────────────────────────
let _mtActive = 'overview', _mtNewCount = 0;
function _mainTab(tab) {
    _mtActive = tab === 'chat' || tab === 'security' ? tab : 'overview';
    if (_mtActive !== 'security') try { localStorage.setItem('sentinel_main_tab', _mtActive); } catch (e) {}      // Security Center has its own address
    const ov = document.getElementById('ov-pane'), ch = document.getElementById('chat-history');
    if (ov) ov.hidden = _mtActive !== 'overview';
    if (ch) ch.hidden = _mtActive !== 'chat';
    const sc = document.getElementById('sc-pane'); if (sc) sc.hidden = _mtActive !== 'security';
    if (typeof _scPage === 'function') _scPage(_mtActive === 'security');
    document.body.dataset.tab = _mtActive;                          // the chat row belongs to the chat (style.css)
    document.getElementById('menu-overview')?.classList.toggle('active', _mtActive === 'overview');
    document.getElementById('menu-chat')?.classList.toggle('active', _mtActive === 'chat');
    document.getElementById('menu-security')?.classList.toggle('active', _mtActive === 'security');
    document.getElementById('mob-chat')?.classList.toggle('on', _mtActive === 'chat');
    document.getElementById('mt-overview')?.setAttribute('aria-selected', String(_mtActive === 'overview'));
    document.getElementById('mt-chat')?.setAttribute('aria-selected', String(_mtActive === 'chat'));
    if (_mtActive === 'chat') {
        _mtNewCount = 0;
        const b = document.getElementById('mt-chat-badge'); if (b) b.hidden = true;
        const m = document.getElementById('menu-chat-n'); if (m) m.textContent = '';
        if (ch) requestAnimationFrame(() => { ch.scrollTop = ch.scrollHeight; });
    }
}
// New chat message: on the Overview tab only a badge, the user's own message switches to chat.
function _mtNewMessage(sender) {
    if (sender === 'user') { if (_mtActive !== 'chat') _mainTab('chat'); return; }
    if (_mtActive === 'chat') return;
    _mtNewCount++;
    const b = document.getElementById('mt-chat-badge');
    if (b) { b.textContent = _mtNewCount; b.hidden = false; }
    const m = document.getElementById('menu-chat-n'); if (m) m.textContent = _mtNewCount;
}

document.addEventListener('DOMContentLoaded', () => {
    if (!document.getElementById('chat-history')) return;
    _ovPlace();
    let t0 = 'overview';
    try { t0 = localStorage.getItem('sentinel_main_tab') || 'overview'; } catch (e) {}
    _mainTab(t0);
    // "Since last visit": the value from last time, the new one is saved only after a while
    // (so that a page reload does not wipe what the user has not seen yet).
    _ovSince = _ovLs(_OV_VISIT_KEY) || '';
    setTimeout(() => _ovLs(_OV_VISIT_KEY, new Date().toISOString()), 60000);
    _ovLoad();
    setInterval(_ovLoad, 60000);
});
document.addEventListener('sentinel:lang', _ovLoad);          // the finding texts come translated from the server

// ── Smarter badges (8) ──────────────────────────────────────────────────────
// Hovering (or long-pressing) a channel in the menu shows the 5 most severe findings.
const _OV_CHANNELS = ['security', 'agent', 'infra', 'root', 'rt'];
let _ovIssues = null, _ovIssuesTs = 0, _ovPopTimer = null;

async function _ovIssuesCache() {
    if (_ovIssues && Date.now() - _ovIssuesTs < 30000) return _ovIssues;
    try {
        const r = await fetch('/api/v1/issues?lang=' + (typeof currentLang !== 'undefined' ? currentLang : 'cs'));
        const d = await r.json();
        _ovIssues = d.issues || d || [];
        _ovIssuesTs = Date.now();
    } catch (e) { _ovIssues = _ovIssues || []; }
    return _ovIssues;
}

function _ovSevOf(i) {
    // The `severity` field from /api/v1/issues is derived from the channel (security = always
    // CRITICAL) — misleading for the preview. The real one is db_severity; when missing,
    // derive it like notifications: security/root = high, otherwise medium.
    const s = String(i.db_severity || '').toLowerCase();
    if (['critical', 'high', 'medium', 'low'].includes(s)) return s;
    const ch = String(i.channel_type || i.channelType || '').toLowerCase();
    return ['security', 'root'].includes(ch) ? 'high' : 'medium';
}

async function _ovPopover(badge, channel) {
    const all = await _ovIssuesCache();
    const rad = { critical: 0, high: 1, medium: 2, low: 3 };
    // Same sorting as the bar and windows (field `seznam` from channels.issue_list). Previously
    // sorting used channel_type, which does not recognise RT tickets: they fell under
    // log records and the RT preview showed "no incidents".
    const isChannel = i => i.seznam ? i.seznam === channel
        : (String(i.channel_type || i.channelType || '').toLowerCase() === channel
           || (channel === 'infra' && !['security', 'agent', 'root', 'rt'].includes(String(i.channel_type || i.channelType || '').toLowerCase())));
    const sel = all.filter(isChannel).sort((a, b) => rad[_ovSevOf(a)] - rad[_ovSevOf(b)]).slice(0, 5);
    let p = document.getElementById('ov-pop');
    if (!p) { p = document.createElement('div'); p.id = 'ov-pop'; p.setAttribute('role', 'tooltip'); document.body.appendChild(p); }
    p.innerHTML = sel.length
        ? sel.map(i => `<div class="ov-pop-row">${sevBadge(_ovSevOf(i))}<b>${_ovEsc(i.host)}</b><span>${_ovEsc(String((i.view || {}).title || i.last_line || i.lastLine || '').slice(0, 90))}</span></div>`).join('')
          + `<div class="ov-pop-foot">${t('ov_click_for_all')}</div>`
        : `<div class="ov-pop-row muted">${t(_noFindings() ? 'pm_no_findings' : 'ov_all_clear')}</div>`;
    const r = badge.getBoundingClientRect();
    p.style.display = 'block';
    p.style.top = Math.round(Math.max(8, Math.min(r.top, innerHeight - p.offsetHeight - 8))) + 'px';     // beside the menu entry, not over the next ones
    p.style.left = Math.round(Math.max(8, Math.min(r.right + 8, innerWidth - p.offsetWidth - 8))) + 'px';
}

function _ovHide() { clearTimeout(_ovPopTimer); const p = document.getElementById('ov-pop'); if (p) p.style.display = 'none'; }

document.addEventListener('DOMContentLoaded', () => {
    _OV_CHANNELS.forEach(channel => {
        const b = document.querySelector(`#tools-panel .tool-btn[onclick="openIssuesModal('${channel}')"]`);
        if (!b) return;
        b.addEventListener('mouseenter', () => { clearTimeout(_ovPopTimer); _ovPopTimer = setTimeout(() => _ovPopover(b, channel), 350); });
        b.addEventListener('mouseleave', _ovHide);
        b.addEventListener('click', _ovHide);
        // Phone: long press shows the preview, a short tap opens the list.
        b.addEventListener('contextmenu', e => { e.preventDefault(); _ovPopover(b, channel); setTimeout(_ovHide, 4000); });
    });
});

// ── Connection state (24) ───────────────────────────────────────────────────
// Do not show a short outage (it would flicker); after 5 s a strip, on return a toast.
let _ovDisconnected = 0, _ovStripTimer = null;
function _ovStrip(show) {
    let b = document.getElementById('conn-banner');
    if (show) {
        if (!b) {
            b = document.createElement('div');
            b.id = 'conn-banner'; b.setAttribute('role', 'status');
            document.body.appendChild(b);
        }
        b.innerHTML = `<i class="fa-solid fa-rotate fa-spin"></i> ${t('ov_conn_lost')} <button type="button" class="btn btn-sm" onclick="location.reload()">${t('ov_reload')}</button>`;
        b.style.display = 'flex';
    } else if (b) {
        b.style.display = 'none';
    }
}
if (typeof socket !== 'undefined' && socket && socket.on) {
    socket.on('disconnect', () => {
        _ovDisconnected = Date.now();
        clearTimeout(_ovStripTimer);
        _ovStripTimer = setTimeout(() => _ovStrip(true), 5000);
    });
    socket.on('connect', () => {
        clearTimeout(_ovStripTimer);
        const before = _ovDisconnected && Date.now() - _ovDisconnected > 5000;
        _ovDisconnected = 0;
        _ovStrip(false);
        if (before) { showToast(t('ov_conn_back'), 'success'); _ovLoad(); }
    });
}
