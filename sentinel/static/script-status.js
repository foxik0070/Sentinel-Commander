// The four summary badges in the header, the window "Provoz" behind them and the numbers in the menu.
// Nothing is fetched here: everything is read from what the page already has (/api/status, /api/overview,
// the device summary, the event centre), so the numbers agree and there is no extra request.

let _sumLast = null;            // the last /api/status answer

function _sumStatus(d) { _sumLast = d; _sumSync(); }

// What is wrong right now: [text, function to open], the most serious first.
function _sumProblems() {
    const out = [], d = _sumLast || {};
    const conn = document.getElementById('online-badge');
    const state = ['off', 'reconnect', 'failed'].find(s => conn && conn.classList.contains(s));
    if (state) out.push([t('sum_offline'), openConnectionModal, 'bad']);
    const ag = ((typeof _ovData !== 'undefined' && _ovData) || {}).agenti || {};
    if (ag.offline) out.push([ag.offline === 1 && ag.offline_hosty && ag.offline_hosty[0] ? t('sum_one_offline', {h: ag.offline_hosty[0]})
                                  : t('sum_agents_offline', {n: ag.offline, names: _sumNames(ag.offline_hosty || [], ag.offline)}),
                              () => openAgentManager('offline')]);
    if (ag.cekaji) out.push([t('sum_waiting', {names: _sumNames(ag.cekaji_hosty || [], ag.cekaji)}), () => openAgentManager('pending')]);
    if ((d.overwatch || {}).offline) out.push([t('sum_overwatch'), () => openOverwatch()]);
    if (d.aegis_sensors && (d.aegis_online || 0) < d.aegis_sensors) out.push([t('sum_aegis'), () => openAegis()]);
    if (d.mqtt_enabled && !d.mqtt_connected && ['admin', 'superadmin'].includes(window.currentRole)) out.push([t('sum_mqtt'), () => openNotificationsModal('mqtt')]);
    return out;
}

// The first two names and how many more; the server gives at most ten names.
function _sumNames(names, n) {
    return n > 2 ? t('ag_and_more', {names: names.slice(0, 2).join(', '), n: n - 2}) : names.join(', ');
}

function _sumStateClick(e) {
    const p = _sumProblems();
    if (p.length === 1) p[0][1](); else _partsToggle(e);
}

function _sumSet(id, cls, icon, text, title) {
    const b = document.getElementById(id);
    if (!b) return;
    b.classList.remove('ok', 'warn', 'bad');
    if (cls) b.classList.add(cls);
    const i = b.querySelector('i'), s = b.querySelector('span');
    if (icon && i) i.className = 'fa-solid ' + icon;
    if (s && s.textContent !== text) s.textContent = text;
    if (title !== undefined) b.title = title;
}

function _menuNumber(name, n) {
    document.querySelectorAll(`.menu-n[data-n="${name}"]`).forEach(el => { el.textContent = n || ''; });
}

function _sumSync() {
    const p = _sumProblems(), d = _sumLast;
    if (p.length) _sumSet('sum-state', p.some(x => x[2] === 'bad') ? 'bad' : 'warn', 'fa-triangle-exclamation',
        p.length === 1 ? p[0][0] : t('sum_problems', {n: p.length}), p.map(x => x[0]).join('\n'));
    else _sumSet('sum-state', 'ok', 'fa-circle-check', t('sum_ok'), t('sum_ok_title'));
    const ov = typeof _ovData !== 'undefined' && _ovData;
    if (ov) {
        const c = ov.issues.podle_sev.critical || 0;
        _sumSet('sum-critical', c ? 'bad' : '', c ? 'fa-skull-crossbones' : 'fa-circle-check', c ? t('sum_critical', {n: c}) : t('sum_no_critical'));
    }
    const unread = (window._ncItems || []).filter(e => _ncUnread(e) && _ncImportant(e)).length;
    _sumSet('notif-center-btn', '', '', unread ? t('sum_unread', {n: unread}) : t('sum_events'));
    if (d) {
        const n = {infra: d.issues || 0, agent: d.agent_issues || 0, security: d.security_issues || 0, root: d.root_issues || 0, rt: d.rt_issues || 0};
        Object.entries(n).forEach(([k, v]) => _menuNumber(k, v));
        _menuNumber('all', n.infra + n.agent + n.security + n.root + n.rt);
    }
    const dev = _devTotals();
    if (dev && dev.tot) _menuNumber('devices', `${dev.on}/${dev.tot}`);
    _partsSync();
}
document.addEventListener('sentinel:lang', _sumSync);

// New findings of the last 7 days as a small line by each channel of the menu
async function _menuTrend() {
    if (document.hidden) return;
    const d = await fetch('/api/channel_trend').then(r => r.ok ? r.json() : null).catch(() => null);
    if (!d) return;
    document.querySelectorAll('#tools-panel .tool-btn .menu-n').forEach(n => {
        const days = d[n.dataset.n], old = n.parentNode.querySelector('.menu-trend');
        if (old) old.remove();
        if (!days) return;
        const top = Math.max(...days), points = days.map((v, i) => `${i * 6},${(13 - v / top * 12).toFixed(1)}`).join(' ');
        n.insertAdjacentHTML('beforebegin', `<svg class="menu-trend" viewBox="0 0 36 14" aria-hidden="true"><title>${t('menu_trend', {n: days.join(' ')})}</title><polyline points="${points}"/></svg>`);
    });
}
window.addEventListener('load', () => { setTimeout(_menuTrend, 1500); setInterval(_menuTrend, 600000); });

// ── The window "Provoz" ─────────────────────────────────────────────────────
// One tile per running part. A state is 'bad', 'warn', 'ok' or 'idle' (not known yet / nothing to run).
const _PART_ORDER = ['bad', 'warn', 'ok', 'idle'];

function _devTotals() {
    const d = typeof _devData !== 'undefined' && _devData;
    if (!d) return null;
    const all = Object.values(d);
    const sum = k => all.reduce((n, x) => n + x[k], 0);
    return {on: sum('on'), tot: sum('tot'), off: sum('off'), offNames: all.flatMap(x => x.offNames)};
}

function _partSet(id, state, words, shown = true) {
    const b = document.getElementById(id);
    if (!b) return;
    const tile = b.closest('.part-tile');
    tile.hidden = !shown;
    tile.dataset.s = state;
    const s = b.querySelector('.part-state');
    if (words !== null && s.textContent !== words) s.textContent = words;
}

function _partText(id, text) {
    const el = document.getElementById(id);
    if (el && el.textContent !== text) el.textContent = text;
}

function _partsSync() {
    const d = _sumLast, wait = t('part_wait');
    const conn = document.getElementById('online-badge');
    if (!conn) return;
    // A lost connection writes its own words (_connState counts the seconds), so they are left alone.
    if (conn.classList.contains('polling')) _partSet('online-badge', 'warn', t('conn_polling_short'));
    else if (['off', 'reconnect', 'failed'].some(c => conn.classList.contains(c))) _partSet('online-badge', 'bad', null);
    else _partSet('online-badge', 'ok', t('online_status'));
    const users = typeof _clientCount !== 'undefined' ? _clientCount : null;
    _partText('client-status-indicator', t('part_clients') + (users === null ? '' : ': ' + users));
    _partText('ai-sessions-indicator', t('part_ai_users') + (d ? ': ' + (d.ai_sessions || 0) : ''));

    const dev = _devTotals();
    const pending = (((typeof _ovData !== 'undefined' && _ovData) || {}).agenti || {}).cekaji || 0;
    if (!dev) _partSet('devices-indicator', 'idle', wait);
    else if (dev.off) _partSet('devices-indicator', 'bad', t('part_offline', {names: _sumNames(dev.offNames, dev.off)}));
    else if (pending) _partSet('devices-indicator', 'warn', t('part_pending', {n: pending}));
    else if (!dev.tot) _partSet('devices-indicator', 'idle', t('dev_none'));
    else _partSet('devices-indicator', 'ok', t('part_online', {on: dev.on, tot: dev.tot}));

    if (!d) { _partSet('ai-badge', 'idle', wait); return; }
    if (!d.rag_ready) _partSet('ai-badge', 'warn', t('part_kb_off'));
    else _partSet('ai-badge', 'ok', d.queue_depth ? t('part_ai_queue', {n: d.queue_depth}) : t('part_ai_idle'));

    const ow = d.overwatch || {}, nodes = d.overwatch_nodes || 0, broken = d.overwatch_bad || 0;
    const owShown = (ow.reporters || 0) > 0 || nodes > 0;
    if (ow.offline) _partSet('overwatch-indicator', 'bad', t('part_ow_silent', {n: ow.offline}), owShown);
    else if (broken) _partSet('overwatch-indicator', 'warn', t('part_ow_bad', {n: broken, tot: nodes}), owShown);
    else _partSet('overwatch-indicator', 'ok', t('part_ow_ok'), owShown);

    const probes = d.aegis_sensors || 0, up = d.aegis_online || 0;
    _partSet('aegis-indicator', up < probes ? 'bad' : 'ok',
             t(up < probes ? 'part_silent' : 'part_reporting'), probes > 0);

    _partSet('mqtt-indicator', d.mqtt_connected ? 'ok' : 'bad', t(d.mqtt_connected ? 'mqtt_connected' : 'mqtt_disconnected'),
             !!d.mqtt_enabled && ['admin', 'superadmin'].includes(window.currentRole));
}

// What does not work goes first; the elements themselves move, so the keyboard and a screen reader agree.
function _partsSort(p) {
    const grid = p.querySelector('.parts-grid');
    [...grid.children].sort((a, b) => _PART_ORDER.indexOf(a.dataset.s) - _PART_ORDER.indexOf(b.dataset.s))
        .forEach(el => grid.appendChild(el));
}

function _partsClose() {
    const p = document.getElementById('parts-panel');
    if (p) p.hidden = true;
    document.getElementById('sum-parts')?.setAttribute('aria-expanded', 'false');
}

function _partsToggle(e) {
    if (e) e.stopPropagation();
    const p = document.getElementById('parts-panel'), b = document.getElementById('sum-parts');
    if (!p || !b) return;
    if (!p.hidden) { _partsClose(); return; }
    _partsSync();
    _partsSort(p);
    p.hidden = false;
    b.setAttribute('aria-expanded', 'true');
    const r = b.getBoundingClientRect();
    p.style.top = Math.round(r.bottom + 8) + 'px';
    p.style.left = Math.round(Math.max(8, Math.min(r.left, innerWidth - p.offsetWidth - 8))) + 'px';
    p.querySelector('.part-tile:not([hidden]) .part-main').focus();
}

document.addEventListener('DOMContentLoaded', () => {
    const p = document.getElementById('parts-panel');
    if (!p) return;
    _partsSync();
    // A tile opens a window, so this one goes away; "connect" only tries again.
    p.addEventListener('click', ev => { const b = ev.target.closest('button'); if (b && b.id !== 'conn-retry') _partsClose(); });
    document.addEventListener('click', ev => { if (!p.hidden && !p.contains(ev.target)) _partsClose(); });
    document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && !p.hidden) { _partsClose(); document.getElementById('sum-parts').focus(); } });
});
