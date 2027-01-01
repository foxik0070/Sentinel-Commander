// The users of the window of roles, and what each of them may see: windows and machines (superadmin; permissions.py, /api/users/perms).
// Everything shown comes from the API or the user list and is escaped.

function _pmE(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch])); }
let _pmData = null, _pmEd = null, _pmTimer = 0, _pmAsked = 0;

// ── in words ───────────────────────────────────────────────────────────────────────────
function _pmMachines(n) { return t(n === 1 ? 'pm_m1' : n >= 2 && n <= 4 ? 'pm_m2' : 'pm_m5', {n: n}); }
function _pmSplit(scope) {
    const out = {clusters: [], hosts: [], patterns: []};
    (scope || []).forEach(p => {
        const cluster = /^cluster:/i.test(p), wild = /[*?[]/.test(p);
        if (wild) out.patterns.push(p); else if (cluster) out.clusters.push(p.slice(8)); else out.hosts.push(p);
    });
    return out;
}
function _pmSees(scope, perms) {
    let text;
    if (!scope) text = t('pm_all');
    else if (!scope.length) text = t('pm_none');
    else {
        const p = _pmSplit(scope), parts = [];
        if (p.clusters.length) parts.push(t(p.clusters.length > 1 ? 'pm_clusters_n' : 'pm_cluster_1', {names: p.clusters.join(', ')}));
        if (p.hosts.length) parts.push(p.hosts.length === 1 ? p.hosts[0] : _pmMachines(p.hosts.length));
        text = parts.concat(p.patterns).join(', ');
    }
    return perms ? text + ' · ' + t('pm_some_windows') : text;
}
function _pmRowOf(username) { return ((_pmData || {}).rows || {})[String(username).toLowerCase()] || null; }

// ── the list of users ──────────────────────────────────────────────────────────────────
const _us = {q: '', role: '', open: new Set(), users: [], canEdit: false};
const _US_SOURCES = {db: 'us_src_db', config: 'us_src_config', ldap: 'us_src_ldap', local: 'us_src_local'};

async function _usLoadPerms() {
    _pmData = null;
    if (window.currentRole !== 'superadmin') return;
    try { const r = await fetch('/api/users/perms'); if (r.ok) _pmData = await r.json(); } catch (e) { /* the list works without it */ }
}
function _usHtml(users, roles, canEdit) {
    _us.users = users; _us.canEdit = canEdit; _us.roles = roles;
    const waiting = Object.entries((_pmData || {}).rows || {}).filter(([, r]) => !r.in_force).map(([u]) => u);
    return (_pmData && !_pmData.enabled ? '<div class="us-note">' + _pmE(t('pm_off')) + '</div>' : '') +
        (_pmData && _pmData.enabled && waiting.length ? '<div class="us-note"><i class="fa-solid fa-triangle-exclamation"></i> ' + _pmE(t('pm_waiting', {names: waiting.join(', ')})) + '</div>' : '') +
        '<div class="us-tools"><input type="search" id="us-q" autocomplete="off" value="' + _pmE(_us.q) + '" placeholder="' + _pmE(t('us_search')) + '" aria-label="' + _pmE(t('us_search')) + '" oninput="_us.q=this.value;_usDraw()">' +
        '<select id="us-role" aria-label="' + _pmE(t('us_role')) + '" onchange="_us.role=this.value;_usDraw()"><option value="">' + _pmE(t('us_all_roles')) + '</option>' +
        roles.map(r => '<option' + (r === _us.role ? ' selected' : '') + '>' + _pmE(r) + '</option>').join('') + '</select><span id="us-n" class="us-n" aria-live="polite"></span></div>' +
        '<div id="us-list">' + _usRows() + '</div>';
}
function _usShown() {
    const q = _us.q.trim().toLowerCase();
    return _us.users.filter(u => u.username && (!_us.role || u.role === _us.role) && (!q || [u.username, u.last_ip, u.last_ip_info].some(x => String(x || '').toLowerCase().includes(q))));
}
function _usDraw() { document.getElementById('us-list').innerHTML = _usRows(); _usCount(); }
function _usCount() { const n = document.getElementById('us-n'); if (n) n.textContent = t('us_count', {n: _usShown().length, total: _us.users.filter(u => u.username).length}); }
function _usRows() { return _usShown().map(_usRow).join('') || '<div class="us-none">' + _pmE(t('us_none')) + '</div>'; }

function _usRow(u) {
    const id = u.source + '|' + u.username, open = _us.open.has(id), arg = _pmE(JSON.stringify(u.username)), online = (u.active_sessions || 0) > 0;
    const row = _pmRowOf(u.username), sup = u.role === 'superadmin', limited = row && row.in_force && _pmData.enabled && !sup;
    const sees = _pmSees(limited ? row.scope : null, limited ? row.perms : null);
    const when = u.last_login ? (Date.now() - new Date(u.last_login) < 6048e5 ? _relTime(u.last_login) : fmtDate(u.last_login)) : t('us_never');
    const src = _US_SOURCES[u.source] ? t(_US_SOURCES[u.source]) : u.source;
    const role = _us.canEdit ? '<select aria-label="' + _pmE(t('us_role_of', {name: u.username})) + '" title="' + _pmE(t('role_change_title')) + '" data-prev="' + _pmE(u.role) + '" onchange="_usRoleChange(' + arg + ', this)">' +
        (_us.roles.includes(u.role) ? '' : '<option value="" selected disabled>—</option>') +
        _us.roles.map(r => '<option' + (r === u.role ? ' selected' : '') + '>' + _pmE(r) + '</option>').join('') + '</select>' : '<span class="chip">' + _pmE(u.role) + '</span>';
    const see = '<i class="fa-solid ' + (limited ? 'fa-user-lock' : 'fa-eye') + '"></i><span>' + _pmE(t('us_sees')) + ' <b>' + _pmE(sees) + '</b></span>';
    const field = (name, value) => value ? '<div><dt>' + _pmE(t(name)) + '</dt><dd>' + value + '</dd></div>' : '';
    return '<div class="us-row' + (open ? ' open' : '') + '" data-user="' + _pmE(u.username) + '">' +
        '<button type="button" class="us-who" aria-expanded="' + open + '" onclick="_usToggle(' + _pmE(JSON.stringify(id)) + ')"><i class="fa-solid fa-user' + (online ? ' on' : '') + '"' + (online ? ' title="' + _pmE(t('user_online_now')) + '"' : '') + '></i>' +
        '<span class="us-name"><b>' + _pmE(u.username) + '</b> <small>' + _pmE(src) + '</small></span>' +
        '<span class="us-when" title="' + _pmE(u.last_login ? t('user_last_login') + ': ' + fmtTs(u.last_login) : '') + '">' + _pmE(online ? t('us_online') : when) + '</span><i class="fa-solid fa-chevron-down us-chev"></i></button>' +
        '<span class="us-role">' + role + '</span>' +
        (_us.canEdit && _pmData && !sup ? '<button type="button" class="us-sees' + (limited ? ' limited' : '') + '" title="' + _pmE(t('pm_edit')) + ': ' + _pmE(sees) + '" onclick="openUserPerms(' + arg + ')">' + see + '<i class="fa-solid fa-pen"></i></button>'
            : '<span class="us-sees" title="' + _pmE(sup ? t('pm_super') : sees) + '">' + see + '</span>') +
        (open ? '<div class="us-detail"><dl>' + field('user_last_login', _pmE(u.last_login ? fmtTs(u.last_login) : t('user_never_logged_in'))) +
            field('us_address', u.last_ip ? '<code>' + _pmE(u.last_ip) + '</code>' + (u.last_ip_info ? ' ' + _pmE(u.last_ip_info) : '') : '') +
            (u.last_login ? field('user_total_online', _pmE(_fmtOnline(u.online_seconds))) + field('user_login_count', _pmE(u.login_count || 0)) : '') +
            field('us_sessions', online ? _pmE(u.active_sessions) : '') + field('user_first_seen', u.first_seen ? _pmE(fmtTs(u.first_seen)) : '') + field('us_source', _pmE(src)) + '</dl>' +
            (_us.canEdit && u.source === 'db' ? '<button type="button" class="btn btn-danger" onclick="_usDelete(' + arg + ')"><i class="fa-solid fa-trash"></i> ' + _pmE(t('role_remove_title')) + '</button>' : '') + '</div>' : '') + '</div>';
}
function _usToggle(id) { if (!_us.open.delete(id)) _us.open.add(id); _usDraw(); }
async function _usRoleChange(username, sel) {
    const role = sel.value;
    if (await _uiConfirm(t('us_role_confirm', {name: username, role: role}), {okText: t('dlg_change')})) return setUserRole(username, role, sel);
    sel.value = sel.dataset.prev;
    if (sel.value !== sel.dataset.prev) sel.selectedIndex = 0;
}
async function _usDelete(username) {
    if (await _uiConfirm(t('us_delete_confirm', {name: username}), {danger: true, okText: t('dlg_remove')})) deleteUserRole(username);
}

// ── the editor of one user ─────────────────────────────────────────────────────────────
async function openUserPerms(username) {
    let m = document.getElementById('perms-modal');
    if (!m) { m = document.createElement('div'); m.id = 'perms-modal'; m.className = 'modal-overlay'; m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true'); m.onclick = ev => { if (ev.target === m) closeUserPerms(); }; document.body.appendChild(m); }
    m.style.display = 'flex'; m.style.zIndex = 1500;
    m.innerHTML = '<div class="modal pm-modal"><div class="modal-body">' + _pmE(t('cve_loading')) + '</div></div>';
    await _usLoadPerms();
    if (!_pmData) { m.querySelector('.modal-body').textContent = t('au_error'); return; }
    const u = _pmData.users.find(x => x.username.toLowerCase() === username.toLowerCase()) || {role: (_us.users.find(x => x.username === username) || {}).role || 'viewer', restrictable: true};
    const row = _pmRowOf(username), scope = row ? row.scope : null, p = _pmSplit(scope);
    // a cluster the server does not know (any more) stays as it is
    const known = new Map(_pmData.clusters.map(c => [c.name.toLowerCase(), c.name]));
    _pmEd = {user: username, role: u.role, restrictable: u.restrictable, row: row, some: scope !== null, q: '',
        clusters: new Set(p.clusters.map(c => known.get(c.toLowerCase()) || c)), hosts: new Set(p.hosts), patterns: p.patterns.join('\n'),
        limitPerms: !!row && row.perms !== null, perms: new Set(row && row.perms ? row.perms : _pmData.perms)};
    _pmRender();
}
function closeUserPerms() { const m = document.getElementById('perms-modal'); if (m) m.style.display = 'none'; }

function _pmRender() {
    const m = document.getElementById('perms-modal'), e = _pmEd, d = _pmData;
    const radio = (name, on, key, act, hint) => '<label class="pm-radio"><input type="radio" name="' + name + '"' + (on ? ' checked' : '') + ' onchange="' + act + '"><span><b>' + _pmE(t(key)) + '</b>' + (hint ? '<small>' + _pmE(t(hint)) + '</small>' : '') + '</span></label>';
    const notes = (!d.enabled ? '<div class="us-note">' + _pmE(t(d.complete ? 'pm_off' : 'pm_incomplete')) + '</div>' : '') + (d.enabled && e.row && !e.row.in_force ? '<div class="us-note">' + _pmE(t('pm_old_row')) + '</div>' : '');
    const sets = Object.keys(d.sets).map(k => '<button type="button" class="btn btn-sm" onclick="_pmSet(' + _pmE(JSON.stringify(k)) + ')">' + _pmE(t('pm_set_' + k)) + '</button>').join(' ');
    m.innerHTML = '<div class="modal pm-modal"><div class="modal-header"><span><i class="fa-solid fa-user-lock" style="color:var(--accent);"></i> ' + _pmE(t('pm_heading', {name: e.user})) + '</span>' +
        '<i class="fa-solid fa-times" role="button" title="' + _pmE(t('close')) + '" aria-label="' + _pmE(t('close')) + '" style="cursor:pointer" onclick="closeUserPerms()"></i></div><div class="modal-body">' +
        (!e.restrictable ? '<p>' + _pmE(t('pm_super')) + '</p></div></div>' : notes +
        '<h4>' + _pmE(t('pm_scope')) + '</h4>' + radio('pm-scope', !e.some, 'pm_scope_all', '_pmMode(false)', 'pm_scope_all_hint') + radio('pm-scope', e.some, 'pm_scope_some', '_pmMode(true)') +
        '<div id="pm-some"' + (e.some ? '' : ' hidden') + '><div id="pm-chosen" class="pm-chips"></div>' +
            '<input type="search" id="pm-q" autocomplete="off" placeholder="' + _pmE(t('pm_search')) + '" aria-label="' + _pmE(t('pm_search')) + '" oninput="_pmEd.q=this.value;_pmLists()"><div id="pm-lists"></div>' +
            '<details class="pm-adv"' + (e.patterns ? ' open' : '') + '><summary>' + _pmE(t('pm_patterns')) + '</summary><textarea id="pm-pat" rows="3" spellcheck="false" placeholder="login*&#10;cluster:alp*" aria-label="' + _pmE(t('pm_patterns')) + '" oninput="_pmEd.patterns=this.value;_pmPreview()">' + _pmE(e.patterns) + '</textarea><small>' + _pmE(t('pm_patterns_hint')) + '</small></details>' +
            '<div class="us-note pm-info">' + _pmE(t('pm_scope_closes')) + '</div></div>' +
        '<div id="pm-preview" class="pm-preview" aria-live="polite"></div>' +
        '<h4>' + _pmE(t('pm_windows')) + '</h4>' + radio('pm-perms', !e.limitPerms, 'pm_perms_all', '_pmPermMode(false)', 'pm_perms_all_hint') + radio('pm-perms', e.limitPerms, 'pm_perms_some', '_pmPermMode(true)') +
        '<div id="pm-perms"' + (e.limitPerms ? '' : ' hidden') + '><div class="pm-sets"><span>' + _pmE(t('pm_sets')) + '</span> ' + sets + '</div><div class="pm-grid">' +
            d.perms.map(p => '<label class="pm-check"><input type="checkbox" class="pm-chk" value="' + _pmE(p) + '"' + (e.perms.has(p) ? ' checked' : '') + ' onchange="_pmPerm(this)"><span>' + _pmE(t('pm_p_' + p)) + (d.whole_only.includes(p) ? ' <small class="pm-whole">' + _pmE(t('pm_whole_only')) + '</small>' : '') + (p === 'overview' ? ' <small>' + _pmE(t('pm_shows_findings')) + '</small>' : '') + '</span></label>').join('') + '</div></div>' +
        '</div><div class="modal-footer pm-foot"><div id="pm-msg" role="status"></div>' + (e.row ? '<button type="button" class="btn" onclick="_pmReset()">' + _pmE(t('pm_reset')) + '</button>' : '') +
        '<button type="button" class="btn btn-primary" onclick="_pmSave()">' + _pmE(t('pm_save')) + '</button></div></div>');
    if (e.restrictable) { _pmLists(); _pmPreview(); _pmWhole(); }
}
function _pmMode(some) { _pmEd.some = some; document.getElementById('pm-some').hidden = !some; _pmPreview(); _pmWhole(); }
function _pmPermMode(some) { _pmEd.limitPerms = some; document.getElementById('pm-perms').hidden = !some; }
function _pmWhole() { document.getElementById('perms-modal').classList.toggle('pm-limited', _pmEd.some); }
function _pmPerm(box) { if (box.checked) _pmEd.perms.add(box.value); else _pmEd.perms.delete(box.value); }
function _pmSet(name) { _pmEd.perms = new Set(_pmData.sets[name] || []); document.querySelectorAll('.pm-chk').forEach(c => { c.checked = _pmEd.perms.has(c.value); }); }

function _pmPick(kind, name) { const s = _pmEd[kind]; if (!s.delete(name)) s.add(name); _pmLists(); _pmPreview(); }
function _pmLists() {
    const e = _pmEd, q = e.q.trim().toLowerCase(), hit = n => !q || n.toLowerCase().includes(q), pick = (kind, n) => _pmE("_pmPick('" + kind + "', " + JSON.stringify(n) + ')');
    const chip = (kind, n, text) => '<button type="button" class="pm-chip" title="' + _pmE(t('pm_unpick')) + '" onclick="' + pick(kind, n) + '">' + _pmE(text) + ' <i class="fa-solid fa-xmark"></i></button>';
    document.getElementById('pm-chosen').innerHTML = [...e.clusters].map(n => chip('clusters', n, t('pm_cluster_1', {names: n}))).join('') + [...e.hosts].map(n => chip('hosts', n, n)).join('');
    const box = (kind, n, note) => '<label class="pm-check"><input type="checkbox"' + (e[kind].has(n) ? ' checked' : '') + ' onchange="' + pick(kind, n) + '"><span>' + _pmE(n) + (note ? ' <small>' + _pmE(note) + '</small>' : '') + '</span></label>';
    const clusters = _pmData.clusters.filter(c => hit(c.name)), hosts = _pmData.machines.filter(hit), MOST = 200;
    const lists = document.getElementById('pm-lists'), top = (lists.querySelector('.pm-hosts') || {}).scrollTop || 0;
    lists.innerHTML = (clusters.length ? '<h5>' + _pmE(t('pm_clusters')) + '</h5><div class="pm-list">' + clusters.map(c => box('clusters', c.name, _pmMachines(c.machines))).join('') + '</div>' : '') +
        '<h5>' + _pmE(t('pm_hosts')) + '</h5><div class="pm-list pm-hosts">' + (hosts.slice(0, MOST).map(n => box('hosts', n)).join('') || '<div class="us-none">' + _pmE(t('pm_nothing_found')) + '</div>') +
        (hosts.length > MOST ? '<div class="us-none">' + _pmE(t('pm_more', {n: hosts.length - MOST})) + '</div>' : '') + '</div>';
    lists.querySelector('.pm-hosts').scrollTop = top;
}
function _pmScope() {
    const e = _pmEd;
    return e.some ? [...e.clusters].map(c => 'cluster:' + c).concat([...e.hosts], e.patterns.split(/[\r\n,]+/).map(s => s.trim()).filter(Boolean)) : null;
}
function _pmPreview() {
    clearTimeout(_pmTimer);
    _pmTimer = setTimeout(async () => {
        const mine = ++_pmAsked, scope = _pmScope(), el = document.getElementById('pm-preview');
        let d = null;
        try { const r = await fetch('/api/users/perms/preview', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({scope: scope})}); d = await r.json(); if (!r.ok) d = {error: d.message}; } catch (err) { d = {error: ''}; }
        if (mine !== _pmAsked || !el.isConnected) return;
        if (!d.hosts) { el.className = 'pm-preview bad'; el.textContent = d.error || t('au_error'); return; }
        el.className = 'pm-preview' + (d.count || d.nodes ? '' : ' bad');
        const names = d.hosts.slice(0, 12).join(', ') + (d.count > 12 ? ' …' : '');
        el.innerHTML = '<b>' + _pmE(!scope ? t('pm_prev_all', {machines: _pmMachines(d.count)}) : d.count ? t('pm_prev_some', {machines: _pmMachines(d.count), of: d.of}) : t('pm_prev_none')) + '</b>' +
            (scope && d.count ? ' ' + _pmE(names) : '') + (scope && d.nodes ? '<br>' + _pmE(t('pm_prev_nodes', {n: d.nodes})) : '') +
            (d.without_machine.length ? '<br><span class="pm-warn">' + _pmE(t('pm_prev_idle', {names: d.without_machine.join(', ')})) + '</span>' : '');
    }, 250);
}
function _pmMsg(text, ok) { const m = document.getElementById('pm-msg'); m.className = ok ? 'ok' : 'bad'; m.textContent = text; }
async function _pmSave() {
    const e = _pmEd, body = {username: e.user, perms: e.limitPerms ? _pmData.perms.filter(p => e.perms.has(p)) : null, scope: _pmScope()};
    let j = {};
    try { j = await (await fetch('/api/users/perms', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)})).json(); } catch (err) { /* said below */ }
    if (j.status !== 'ok') { _pmMsg(j.message || t('au_error'), false); return; }
    await _pmDone();
}
async function _pmReset() {
    const user = _pmEd.user;
    if (!(await _uiConfirm(t('pm_reset_confirm', {name: user}), {okText: t('pm_reset')}))) return;
    const r = await fetch('/api/users/perms/' + encodeURIComponent(user), {method: 'DELETE'});
    if (r.ok) await _pmDone(); else _pmMsg(t('au_error'), false);
}
async function _pmDone() {
    closeUserPerms();
    showToast(t('pm_saved'), 'success');
    await _usLoadPerms();
    const list = document.getElementById('us-list');
    if (list) openRoleModal();
}

// ── the menu shows only what the person may use ─────────────────────────────────────────
// function name (and its argument) -> [permission needed, closed to a machine scope]. What is not listed is left as the template made it.
const _ACCESS_MENU = {
    'openIncidents': ['incidents.read', false], "openIssuesModal('infra')": ['incidents.read', false], "openIssuesModal('agent')": ['incidents.read', false],
    "openIssuesModal('security')": ['incidents.read', false], "openIssuesModal('root')": ['root', false], "openIssuesModal('rt')": ['incidents.read', true],
    "openIssuesModal('root_audit')": ['root', false], 'openIgnoredModal': ['admin', true],
    'openSecCenter': ['vulns', false], 'openVulns': ['vulns', false], 'openAegis': ['infra', true], 'openOverwatch': ['infra', false], 'openBlacklist': ['infra', true],
    'openAgentManager': ['agents', false], 'openAiSessions': ['root', false], 'openDashboard': ['overview', false],
    'openForensics': ['forensics', true], 'openProposals': ['reactions', true], 'openPendingActionsModal': ['reactions', true],
    'openPredictions': ['reports', true], 'openReportModal': ['reports', true], 'openAutonomy': ['admin', true], 'openToolsModal': ['admin', true],
    'openBackups': ['admin', true], 'openAudit': ['admin', true], 'openSysInfoModal': ['admin', true], 'openLogViewer': ['admin', true], 'openLogGroups': ['admin', true],
    'openSettingsModal': ['admin', true], "openNotificationsModal('mqtt')": ['admin', true],
};
function _accessClosed(rule) {
    const a = window.USER_ACCESS || {};
    return !!rule && ((rule[0] && a.perms && a.perms.indexOf(rule[0]) < 0) || (rule[1] && !!a.scoped));
}
// The same windows open from the search, the keyboard, a link in a message or the bar of the phone: there they say why not.
function _accessGuard() {
    new Set(Object.keys(_ACCESS_MENU).map(k => k.split('(')[0])).forEach(name => {
        const open = window[name];
        if (typeof open !== 'function') return;
        window[name] = function (...args) {
            const rule = _ACCESS_MENU[args.length ? name + "('" + args[0] + "')" : name] || _ACCESS_MENU[name];
            if (_accessClosed(rule)) { showToast(t('pm_closed') + ' ' + _accessWords(), 'info'); return; }
            return open.apply(this, args);
        };
    });
}
function _noFindings() { return _accessClosed(['incidents.read', false]); }      // a machine without its findings
function _accessWords() {
    const a = window.USER_ACCESS || {};
    return (a.scoped ? a.scope.length ? t('pm_you_see', {what: _pmSees(a.scope, null)}) : t('pm_you_see_none') : '') + (a.perms ? (a.scoped ? ' ' : '') + t('pm_you_windows') : '');
}
// One line in the menu of the person; somebody without a machine has it on the page too, the empty lists would look like peace.
function _accessLine() {
    const a = window.USER_ACCESS || {};
    const line = document.getElementById('my-access'), bar = document.getElementById('my-access-bar');
    if (line) line.textContent = _accessWords();
    if (bar) { bar.hidden = !(a.scoped && !a.scope.length); bar.textContent = bar.hidden ? '' : t('pm_you_see_none'); }
}
function applyAccessMenu() {
    const a = window.USER_ACCESS;
    if (!a || !a.restricted) return;
    const has = p => !_accessClosed([p, false]);
    _accessGuard();
    _accessLine();
    document.querySelectorAll('.tool-btn[onclick], .hdr-menu a[onclick]').forEach(b => {
        const m = (b.getAttribute('onclick') || '').match(/^(\w+)\(([^)]*)\)/);
        if (m && _accessClosed(_ACCESS_MENU[m[2] ? m[1] + '(' + m[2] + ')' : m[1]] || _ACCESS_MENU[m[1]])) b.style.display = 'none';
    });
    if (a.scoped || !has('infra')) document.querySelectorAll('.menu-foot a[href="/api/sso/alert"]').forEach(x => { x.style.display = 'none'; });      // Alert has no limits per machine
    document.querySelectorAll('details.qa-group').forEach(g => {                 // a group with nothing left disappears
        if (![...g.querySelectorAll('.tool-btn')].some(b => b.style.display !== 'none')) g.style.display = 'none';
    });
    if (!has('ai') || a.scoped) document.body.classList.add('no-ai-chat');          // the chat reads all the data: closed to a machine scope
}
document.addEventListener('DOMContentLoaded', applyAccessMenu);
