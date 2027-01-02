// UI stage 5: Ctrl+K palette (13), host card with metrics (15, 30),
// left panel as an icon bar (16).

function _navEsc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ── Command palette (13) ────────────────────────────────────────────────────
const _PAL_COMMANDS = [
    ['fa-list-check', 'inc_all_title', () => openIncidents()],
    ['fa-skull-crossbones', 'ov_critical', () => openIncidents('critical')],
    ['fa-server', 'manage_agents', () => openAgentManager()],
    ['fa-book', 'docs_title', () => openDocs()],
    ['fa-palette', 'theme_title', () => openThemeModal()],
    ['fa-bell', 'ix_notif_integrations', () => openNotificationsModal()],
    ['fa-magnifying-glass-chart', 'forensics_heading', () => typeof openForensics === 'function' && openForensics()],
    ['fa-robot', 'autonomy_title', () => typeof openAutonomy === 'function' && openAutonomy()],
    ['fa-list-check', 'setup_title', () => openSetup()],
    ['fa-gear', 'hdr_settings', () => typeof openSettingsModal === 'function' && openSettingsModal()],
    ['fa-language', 'hdr_language', () => toggleLang()],
    ['fa-moon', 'toggle_theme', () => toggleTheme()],
    ['fa-sign-out-alt', 'logout', () => { window.location.href = '/logout'; }],
];
let _palResults = [], _palIndex = 0, _palHosts = null, _palIssues = null, _palDocsTimer = null;

async function _palLoadSources() {
    if (!_palHosts) {
        try {
            const a = await (await fetch('/api/agents/list')).json();
            _palHosts = (a.agents || []).map(x => x.hostname).filter(Boolean);
        } catch (e) { _palHosts = []; }
    }
    try {
        const d = await (await fetch('/api/v1/issues?lang=' + (typeof currentLang !== 'undefined' ? currentLang : 'cs'))).json();
        _palIssues = d.issues || [];
        _palIssues.forEach(i => { if (i.host && !_palHosts.includes(i.host)) _palHosts.push(i.host); });
    } catch (e) { _palIssues = _palIssues || []; }
}

function openPalette() {
    let m = document.getElementById('palette-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'palette-modal'; m.className = 'modal-overlay pal-overlay';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = e => { if (e.target === m) _palClose(); };
        m.innerHTML = `<div class="modal pal">
            <div class="pal-in"><i class="fa-solid fa-magnifying-glass"></i>
            <input id="pal-q" type="search" autocomplete="off" aria-label="Search">
            <i class="fa-solid fa-xmark pal-x" data-close onclick="_palClose()"></i></div>
            <div id="pal-list" class="pal-list" role="listbox"></div>
            <div class="pal-foot muted">↑↓ Enter · Esc</div></div>`;
        document.body.appendChild(m);
        const q = m.querySelector('#pal-q');
        q.addEventListener('input', () => _palSearch(q.value));
        q.addEventListener('keydown', e => {
            if (e.key === 'ArrowDown') { e.preventDefault(); _palMark(_palIndex + 1); }
            else if (e.key === 'ArrowUp') { e.preventDefault(); _palMark(_palIndex - 1); }
            else if (e.key === 'Enter') { e.preventDefault(); _palRun(_palIndex); }
        });
    }
    m.querySelector('#pal-q').placeholder = t('pal_placeholder');
    m.style.display = 'flex';
    const q = m.querySelector('#pal-q');
    q.value = '';
    _palSearch('');
    setTimeout(() => q.focus(), 30);
    _palLoadSources().then(() => _palSearch(q.value));
}

function _palClose() { const m = document.getElementById('palette-modal'); if (m) m.style.display = 'none'; }

function _palSearch(text) {
    const q = text.trim().toLowerCase();
    const match = s => String(s || '').toLowerCase().includes(q);
    const out = [];
    _PAL_COMMANDS.forEach(([ik, key, fn]) => { if (!q || match(t(key))) out.push({ sk: 'cmd', ik, txt: t(key), fn }); });
    if (q) {
        (_palHosts || []).filter(match).slice(0, 8).forEach(h =>
            out.push({ sk: 'host', ik: 'fa-desktop', txt: h, fn: () => openHostCard(h) }));
        (_palIssues || []).filter(i => match(i.host) || match((i.view || {}).title) || match(i.last_line) || match(i.plugin_name)).slice(0, 8).forEach(i =>
            out.push({ sk: 'issue', ik: 'fa-triangle-exclamation', txt: `${i.host || '?'} — ${String((i.view || {}).title || i.last_line || '').slice(0, 90)}`,
                       fn: () => _openIssueDrawer(_ovB64(i.key)) }));
    }
    _palResults = out;
    _palRender();
    clearTimeout(_palDocsTimer);
    if (q.length >= 2) _palDocsTimer = setTimeout(async () => {
        try {
            const d = await (await fetch(`/api/docs/search?lang=${currentLang}&q=${encodeURIComponent(q)}`)).json();
            if (document.getElementById('pal-q')?.value.trim().toLowerCase() !== q) return;
            (d.results || []).slice(0, 5).forEach(r => _palResults.push({ sk: 'doc', ik: 'fa-book', txt: `${r.title}${r.heading && r.heading !== r.title ? ' › ' + r.heading : ''}`,
                fn: () => openDocs(r.slug).then(() => r.anchor && _docsJump(r.anchor)) }));
            _palRender();
        } catch (e) {}
    }, 250);
}

function _palRender() {
    const el = document.getElementById('pal-list');
    if (!el) return;
    const section = { cmd: 'pal_commands', host: 'pal_hosts', issue: 'pal_issues', doc: 'docs_title' };
    let last = '';
    _palIndex = Math.min(_palIndex, Math.max(0, _palResults.length - 1));
    el.innerHTML = _palResults.length ? _palResults.map((r, i) => {
        const hl = r.sk !== last ? `<div class="pal-sec">${t(section[r.sk])}</div>` : '';
        last = r.sk;
        return `${hl}<button type="button" role="option" class="pal-item ${i === _palIndex ? 'on' : ''}" data-i="${i}"
            onmouseenter="_palMark(${i}, true)" onclick="_palRun(${i})"><i class="fa-solid ${r.ik}"></i><span>${_navEsc(r.txt)}</span></button>`;
    }).join('') : `<div class="pal-empty muted">${t('inc_no_match')}</div>`;
}

function _palMark(i, mouse) {
    if (!_palResults.length) return;
    _palIndex = (i + _palResults.length) % _palResults.length;
    document.querySelectorAll('#pal-list .pal-item').forEach(b => b.classList.toggle('on', +b.dataset.i === _palIndex));
    if (!mouse) document.querySelector(`#pal-list .pal-item[data-i="${_palIndex}"]`)?.scrollIntoView({ block: 'nearest' });
}

function _palRun(i) {
    const r = _palResults[i];
    if (!r) return;
    _palClose();
    setTimeout(() => r.fn(), 0);
}

document.addEventListener('keydown', e => {
    const inField = e.target && (e.target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(e.target.tagName));
    // Ctrl+K is handled by script-ui.js (calls openPalette); here only "/".
    if (e.key === '/' && !inField && !e.ctrlKey && !e.metaKey) { e.preventDefault(); openPalette(); }
});

// ── Host card (15) with metrics (30) ───────────────────────────────────────
function _navChart(body) {
    const vals = body.map(p => +p[1]).filter(v => !isNaN(v));
    if (vals.length < 2) return '<span class="muted">—</span>';
    const min = Math.min(...vals), max = Math.max(...vals), w = 240, h = 40, range = max - min || 1;
    const pts = vals.map((v, i) => `${(i / (vals.length - 1) * w).toFixed(1)},${(h - (v - min) / range * (h - 4) - 2).toFixed(1)}`).join(' ');
    return `<svg viewBox="0 0 ${w} ${h}" class="hc-graf" preserveAspectRatio="none" aria-hidden="true">
        <polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>`;
}

const _NAV_EVENT = {found: 'fa-triangle-exclamation', resolved: 'fa-check', command: 'fa-terminal', kernel: 'fa-power-off', packages: 'fa-box'};

function _navEvent(e) {
    const counts = e.counts ? Object.entries(e.counts).map(([k, n]) => `${t('hc_ev_' + k)} ${n}`).join(', ') + ': ' : '';
    return `<div class="hc-ev hc-ev-${_navEsc(e.kind)}"><i class="fa-solid ${_NAV_EVENT[e.kind] || 'fa-circle'}" aria-hidden="true"></i>
        ${timeHtml(e.at)}<span><b>${t('hc_ev_' + e.kind)}</b> ${_navEsc(counts + e.text)}${e.by ? ` <span class="muted">(${_navEsc(e.by)})</span>` : ''}</span></div>`;
}

async function openHostCard(host) {
    let m = document.getElementById('host-card-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'host-card-modal'; m.className = 'modal-overlay';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = e => { if (e.target === m) m.style.display = 'none'; };
        document.body.appendChild(m);
    }
    const close = `document.getElementById('host-card-modal').style.display='none'`;
    m.innerHTML = `<div class="modal hc"><div class="modal-header"><span><i class="fa-solid fa-desktop" style="color:var(--accent)"></i> ${_navEsc(host)}</span>
        <i class="fa-solid fa-xmark" data-close onclick="${close}"></i></div>
        <div class="modal-body">${'<div class="skeleton-row"></div>'.repeat(3)}</div></div>`;
    const maxZ = Math.max(500, ...[...document.querySelectorAll('.modal-overlay')].filter(x => x !== m && getComputedStyle(x).display !== 'none').map(x => parseInt(getComputedStyle(x).zIndex) || 0));
    m.style.zIndex = String(maxZ + 1);
    m.style.display = 'flex';
    let d;
    try {
        const r = await fetch('/api/host/' + encodeURIComponent(host) + '?lang=' + currentLang);
        if (!r.ok) throw new Error('HTTP ' + r.status);
        d = await r.json();
    } catch (e) {
        m.querySelector('.modal-body').innerHTML = `<div class="inc-empty"><i class="fa-solid fa-triangle-exclamation"></i><p>${t('load_error')}</p></div>`;
        return;
    }
    const a = d.agent;
    const agent = a ? `<dl class="inc-d-meta">
        <dt>${t('hc_state')}</dt><dd>${a.pending ? `<span class="chip">⏳ ${t('ag_pending')}</span>` : a.online ? `<span class="chip" style="color:var(--success);border-color:var(--success)">● ${t('online_status')}</span>` : `<span class="chip" style="color:var(--sev-critical);border-color:var(--sev-critical)">● ${t('offline_status')}</span>`}</dd>
        <dt>${t('inc_last_seen')}</dt><dd>${timeHtml(a.last_seen)}${a.via_proxy ? ` · ${_viaProxy(a)}` : ''}</dd>
        ${a.os_name ? `<dt>OS</dt><dd>${_navEsc(a.os_name)}</dd>` : ''}
        ${a.agent_version ? `<dt>${t('hc_version')}</dt><dd><code>${_navEsc(a.agent_version)}</code></dd>` : ''}
        ${a.agent_group || a.category ? `<dt>${t('hc_group')}</dt><dd>${_navEsc(a.agent_group || a.category)}</dd>` : ''}
        ${d.ai_sessions !== null && d.ai_sessions !== undefined ? `<dt>${t('hc_ai')}</dt><dd>${d.ai_sessions}</dd>` : ''}
        </dl>` : `<div class="muted" style="margin-bottom:10px">${t('hc_no_agent')}</div>`;
    const inc = d.issues.length ? d.issues.map(i => `<button type="button" class="ov-new" onclick="_openIssueDrawer('${_ovB64(i.key)}')">
        ${sevBadge(i.severity)}<span class="ov-new-txt">${_navEsc(i.text)}</span>${timeHtml(i.last_seen)}</button>`).join('')
        : d.issues_hidden ? `<div class="muted">${t('pm_no_findings')}</div>` : `<div class="ov-empty-state"><i class="fa-solid fa-circle-check"></i> ${t('ov_all_clear')}</div>`;
    const charts = d.series.length ? `<div class="hc-grafy">${d.series.map(s => {
        const lastVal = s.points.length ? s.points[s.points.length - 1][1] : null;
        return `<div class="hc-g"><div class="hc-g-h"><span title="${_navEsc(s.name)}">${_navEsc(s.name)}</span><b>${lastVal !== null ? (+lastVal).toFixed(1) : '—'}</b></div>${_navChart(s.points)}</div>`;
    }).join('')}</div>` : `<div class="muted" style="font-size:var(--fs-sm)">${t('hc_no_series')}</div>`;
    m.querySelector('.modal-body').innerHTML = `${agent}
        <div class="sec-title">${t('hc_issues')}${d.issues_hidden ? '' : ` (${d.issues.length})`}</div>${inc}
        ${(d.timeline || []).length ? `<div class="sec-title">${t('hc_timeline')}</div>${d.timeline.map(_navEvent).join('')}` : ''}
        <div class="sec-title">${t('hc_metrics')}</div>${charts}`;
}

// Host names are clickable where it is natural (heatmap, incident detail).
document.addEventListener('click', e => {
    const el = e.target.closest && e.target.closest('.ov-hm tbody th, .inc-drawer .modal-header b');
    if (el && el.textContent.trim()) openHostCard(el.textContent.trim());
});

// ── Left panel as an icon bar (16) ─────────────────────────────────────────
// Between a phone and a wide screen the panel is an icon bar by itself and widens only while it is used;
// on a wide screen it stays as the person left it.
const _RAIL_NARROW = '(min-width: 851px) and (max-width: 1199px)';
function _railNarrow() { return !!window.matchMedia?.(_RAIL_NARROW).matches; }
function _railState() { try { return localStorage.getItem('sentinel_rail') === '1'; } catch (e) { return false; } }

function _railSet(on) {
    document.body.classList.toggle('rail', on);
    const b = document.getElementById('rail-btn');
    if (!b) return;
    b.innerHTML = `<i class="fa-solid fa-angles-${on ? 'right' : 'left'}"></i>`;
    b.setAttribute('aria-expanded', String(!on));
}
function _railDefault() { _railSet(window.innerWidth > 850 && (_railNarrow() || _railState())); }

function toggleRail() {
    const on = !document.body.classList.contains('rail');
    _railSet(on);
    if (!_railNarrow()) try { localStorage.setItem('sentinel_rail', on ? '1' : '0'); } catch (e) {}
}

document.addEventListener('DOMContentLoaded', () => {
    const p = document.getElementById('tools-panel');
    if (!p) return;
    // Labels for the icon bar: without text there would be no way to tell the buttons apart.
    p.querySelectorAll('.tool-btn, details.qa-group > summary').forEach(b => {
        if (!b.title) b.title = b.innerText.trim();
    });
    const b = document.createElement('button');
    b.id = 'rail-btn'; b.type = 'button'; b.className = 'rail-btn';
    b.setAttribute('aria-label', 'Panel');
    b.onclick = toggleRail;
    p.appendChild(b);
    _railDefault();
    window.matchMedia?.(_RAIL_NARROW).addEventListener?.('change', _railDefault);
    p.addEventListener('click', e => {
        const group = e.target.closest('details.qa-group > summary');
        // In the icon bar a click on a group widens the panel and opens it (its items are hidden there).
        if (group && document.body.classList.contains('rail')) { e.preventDefault(); toggleRail(); group.parentElement.open = true; }
        else if (e.target.closest('.tool-btn') && _railNarrow()) _railSet(true);
    });
    const back = () => { if (_railNarrow() && !document.body.classList.contains('rail')) _railSet(true); };
    document.addEventListener('click', e => { if (!p.contains(e.target)) back(); });
    p.addEventListener('keydown', e => { if (e.key === 'Escape') back(); });
});
document.addEventListener('sentinel:lang', () => {
    document.querySelectorAll('#tools-panel .tool-btn, #tools-panel details.qa-group > summary').forEach(b => { const text = b.cloneNode(true); text.querySelectorAll('.menu-n').forEach(n => n.remove()); b.title = text.textContent.trim(); });
});

// ── The open window and its filter in the address ──────────────────────────
// `#win/<name>` (the list of findings also `/<channel>?q=<filter>`): a reload brings the window back. Security Center
// and the documentation keep their own address.
const _WIN = {
    issues: 'dedicated-issues-modal', devices: 'sentinel-alert-modal', vulns: 'vulns-modal', backups: 'backup-modal',
    roles: 'role-modal', settings: 'settings-modal', forensics: 'forensics-modal', aegis: 'aegis-modal', notifications: 'notifications-modal'
};
const _WIN_OPEN = {
    devices: () => openAgentManager(), vulns: () => openVulns(), backups: () => openBackups(), roles: () => openRoleModal(),
    settings: () => openSettingsModal(), forensics: () => openForensics(), aegis: () => openAegis(), notifications: () => openNotificationsModal()
};

function _winHash() {
    const open = Object.entries(_WIN).map(([name, id]) => [name, document.getElementById(id)])
        .filter(([, el]) => el && el.style.display && el.style.display !== 'none')
        .sort((a, b) => (parseInt(b[1].style.zIndex) || 0) - (parseInt(a[1].style.zIndex) || 0))[0];
    if (!open) return '';
    if (open[0] !== 'issues') return '#win/' + open[0];
    const q = document.getElementById('issues-filter-input')?.value.trim();
    return currentOpenChannel ? '#win/issues/' + encodeURIComponent(currentOpenChannel) + (q ? '?q=' + encodeURIComponent(q) : '') : '';
}

function _winSync() {
    const hash = _winHash();
    // another view's address (#security, #docs/…) is not ours to replace
    if (location.hash && !location.hash.startsWith('#win/')) return;
    if (hash !== location.hash) history.replaceState(history.state, '', location.pathname + location.search + hash);
}

function _winRestore() {
    const m = location.hash.match(/^#win\/([a-z]+)(?:\/([A-Za-z0-9_-]+))?(?:\?q=([^&]*))?$/);
    if (!m) return;
    history.replaceState(history.state, '', location.pathname + location.search);
    if (m[1] !== 'issues') { if (_WIN_OPEN[m[1]]) _WIN_OPEN[m[1]](); return; }
    const input = document.getElementById('issues-filter-input');
    if (!m[2] || !input) return;
    openIssuesModal(m[2]);
    try { input.value = decodeURIComponent(m[3] || '').slice(0, 120); } catch (e) { return; }
    let tries = 0;
    const apply = () => {
        const body = document.getElementById('dedicated-modal-body');
        if (body && body.children.length && !body.querySelector('.skeleton-row')) filterIssueCards(input.value);
        else if (tries++ < 25) setTimeout(apply, 300);
    };
    setTimeout(apply, 300);
}

document.addEventListener('DOMContentLoaded', () => {
    let due = 0;      // after the history entry of the window is made (script-base.js)
    const later = () => { clearTimeout(due); due = setTimeout(_winSync, 100); };
    const watch = new MutationObserver(later);
    Object.values(_WIN).forEach(id => { const el = document.getElementById(id); if (el) watch.observe(el, {attributes: true, attributeFilter: ['style']}); });
    document.getElementById('issues-filter-input')?.addEventListener('input', later);
    window.addEventListener('popstate', later);
});
window.addEventListener('load', () => setTimeout(_winRestore, 800));

// ── First start ────────────────────────────────────────────────────────────
// A checklist for a new installation, ticked by what the server sees. It opens by itself for a superadmin while no
// machine has ever reported, until it is put away; later it is in the command palette.
const _SETUP_STEPS = {password: () => openSettingsModal(), https: () => openDocs(), agent: () => openAgentManager(), notify: () => openNotificationsModal()};

async function openSetup(auto) {
    if (window.currentRole !== 'superadmin') return;
    const d = await fetch('/api/system/setup').then(r => r.ok ? r.json() : null).catch(() => null);
    if (!d || (auto && d.agent)) return;
    let m = document.getElementById('setup-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'setup-modal'; m.className = 'modal-overlay';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        document.body.appendChild(m);
    }
    m.innerHTML = `<div class="modal" style="width:560px;max-width:95%"><div class="modal-header"><span>${t('setup_title')}</span>
        <i class="fa-solid fa-xmark" role="button" tabindex="0" data-close aria-label="${_navEsc(t('close'))}"></i></div><div class="modal-body">
        ${Object.keys(_SETUP_STEPS).map(k => `<div class="setup-step${d[k] ? ' done' : ''}">
            <i class="fa-${d[k] ? 'solid fa-circle-check' : 'regular fa-circle'}" aria-label="${d[k] ? t('setup_done') : t('setup_open')}"></i>
            <span><b>${t('setup_' + (k === 'password' ? 'pwd' : k))}</b><br><span class="muted">${t('setup_' + k + '_hint')}</span></span>
            ${d[k] ? '' : `<button type="button" class="btn btn-sm" data-step="${k}">${t('setup_go')}</button>`}</div>`).join('')}
        <button type="button" class="btn" data-never>${t('setup_never')}</button></div></div>`;
    const hide = () => { m.style.display = 'none'; };
    m.querySelector('[data-close]').onclick = hide;
    m.querySelector('[data-never]').onclick = () => { try { localStorage.setItem('sentinel_setup_off', '1'); } catch (e) {} hide(); };
    m.querySelectorAll('[data-step]').forEach(b => { b.onclick = () => { hide(); _SETUP_STEPS[b.dataset.step](); }; });
    m.style.display = 'flex';
}

window.addEventListener('load', () => setTimeout(() => {
    let off = false;
    try { off = localStorage.getItem('sentinel_setup_off') === '1'; } catch (e) {}
    if (!off) openSetup(true);
}, 1200));
