// The four summary badges in the header, the window "Parts" behind them and the numbers in the menu.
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
    const dev = document.querySelector('#devices-indicator span');
    if (dev && /\d/.test(dev.textContent)) _menuNumber('devices', dev.textContent);
}
document.addEventListener('sentinel:lang', _sumSync);

// ── The window "Parts" ──────────────────────────────────────────────────────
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
    // A part this installation does not have keeps its badge hidden: its row goes too.
    p.querySelectorAll('.part-row').forEach(r => { r.hidden = r.querySelector('.badge').style.display === 'none'; });
    p.hidden = false;
    b.setAttribute('aria-expanded', 'true');
    const r = b.getBoundingClientRect();
    p.style.top = Math.round(r.bottom + 8) + 'px';
    p.style.left = Math.round(Math.max(8, Math.min(r.left, innerWidth - p.offsetWidth - 8))) + 'px';
}

document.addEventListener('DOMContentLoaded', () => {
    const p = document.getElementById('parts-panel');
    if (!p) return;
    p.querySelectorAll('.part-row').forEach(r => {
        const b = r.querySelector('.badge');
        if (!b.hasAttribute('onclick')) return;
        r.tabIndex = 0; r.setAttribute('role', 'button');
        // The whole row works as the badge in it does; a click on the badge itself runs only once.
        r.addEventListener('click', ev => { if (!ev.target.closest('.badge')) b.click(); _partsClose(); });
        r.addEventListener('keydown', ev => { if (ev.target === r && (ev.key === 'Enter' || ev.key === ' ')) { ev.preventDefault(); r.click(); } });
    });
    document.addEventListener('click', ev => { if (!p.hidden && !p.contains(ev.target)) _partsClose(); });
    document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && !p.hidden) { _partsClose(); document.getElementById('sum-parts').focus(); } });
});
