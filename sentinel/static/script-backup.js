// Window "Backups and retention" (backup.py): make, verify, download and delete backups; how long each kind of data is kept.
// Superadmin only. Restoring is an offline step on the server (see the hint in the window), never a button.

function _bkE(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch])); }
function _bkSize(n) { return n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' kB'; }

function openBackups() { document.getElementById('backup-modal').style.display = 'flex'; _bkLoad(); }
function closeBackups() { document.getElementById('backup-modal').style.display = 'none'; }

async function _bkLoad() {
    const box = document.getElementById('bk-body');
    let d;
    try {
        const r = await fetch('/api/backups');
        if (!r.ok) { box.textContent = t('au_forbidden'); return; }
        d = await r.json();
    } catch (e) { box.textContent = t('au_error'); return; }
    const s = d.schedule || {};
    const sched = s.enabled ? t('bk_sched_on').replace('{h}', s.interval_hours || 24).replace('{k}', s.keep || 7) : t('bk_sched_off');
    const rows = d.backups.map(b => '<tr><td>' + _bkE(b.name) + '<br><small class="prop-when">' + _bkE(b.encrypted ? t('bk_enc_row').replace('{k}', b.key) : t('bk_plain_row')) + '</small></td><td>' + _bkE(fmtTs(b.created)) + '</td><td>' + _bkSize(b.size) + '</td><td>' +
        '<button class="btn btn-sm" onclick="_bkVerify(' + _bkE(JSON.stringify(b.name)) + ')">' + _bkE(t('bk_verify')) + '</button> ' +
        '<a class="btn btn-sm" href="/api/backups/' + encodeURIComponent(b.name) + '">' + _bkE(t('bk_download')) + '</a> ' +
        '<button class="btn btn-sm" onclick="_bkDelete(' + _bkE(JSON.stringify(b.name)) + ')">' + _bkE(t('bk_delete')) + '</button></td></tr>').join('');
    const ret = d.retention.map(r => '<tr><td>' + _bkE(t('bk_ret_' + r.key)) + '</td><td>' + (r.days == null ? '?' : (r.configurable ? '' : r.days + ' ' + _bkE(t('bk_days')))) + '</td><td>' + r.rows + '</td><td>' + _bkE((r.oldest || '').slice(0, 10)) + '</td><td>' +
        (r.configurable ? '<input type="number" min="1" style="width:5em" value="' + _bkE(r.days) + '" onchange="_bkSetRet(' + _bkE(JSON.stringify(r.config_key)) + ', this.value, ' + _bkE(JSON.stringify(t('bk_ret_' + r.key))) + ')"> ' + _bkE(t('bk_days')) : (r.config_key ? '<code>' + _bkE(r.config_key) + '</code>' : _bkE(t('bk_fixed')))) + '</td></tr>').join('');
    box.innerHTML = '<div class="sc-tools"><button class="btn btn-sm" onclick="_bkCreate()">' + _bkE(t('bk_create')) + '</button> <span class="prop-when">' + _bkE(sched) + '</span></div><div id="bk-msg" class="prop-result" style="display:none"></div>' + _bkState(d) +
        '<table class="vuln-tbl bk-files"><thead><tr><th>' + _bkE(t('bk_file')) + '</th><th>' + _bkE(t('au_when')) + '</th><th>' + _bkE(t('bk_size')) + '</th><th></th></tr></thead><tbody>' +
        (rows || '<tr><td colspan="4">' + _bkE(t('bk_none')) + '</td></tr>') + '</tbody></table>' +
        '<p class="prop-intro">' + _bkE(t('bk_restore_hint')) + ' <code>python -m sentinel --restore-backup FILE --identity KEYFILE</code></p>' +
        '<h4>' + _bkE(t('bk_ret_heading')) + '</h4><table class="vuln-tbl"><thead><tr><th>' + _bkE(t('bk_ret_data')) + '</th><th>' + _bkE(t('bk_ret_kept')) + '</th><th>' + _bkE(t('bk_ret_rows')) + '</th><th>' + _bkE(t('bk_ret_oldest')) + '</th><th>' + _bkE(t('bk_ret_setting')) + '</th></tr></thead><tbody>' + ret + '</tbody></table>' +
        '<h4>' + _bkE(t('gd_heading')) + '</h4><p class="prop-intro">' + _bkE(t('gd_intro')) + '</p><div class="sc-tools"><input class="sc-q" id="gd-user" list="gd-users" placeholder="' + _bkE(t('gd_user')) + '"><datalist id="gd-users"></datalist>' +
        '<button class="btn btn-sm" onclick="_gdExport()">' + _bkE(t('gd_export')) + '</button> <button class="btn btn-sm" onclick="_gdErase()">' + _bkE(t('gd_erase')) + '</button></div><div id="gd-msg" class="prop-result" style="display:none"></div>';
    fetch('/api/gdpr/users').then(r => r.json()).then(u => { const dl = document.getElementById('gd-users'); if (dl) dl.innerHTML = (u.users || []).map(n => '<option value="' + _bkE(n) + '">').join(''); }).catch(() => {});
}
// Are the backups encrypted and for which key, and what the newest one does not hold.
function _bkState(d) {
    const e = d.encryption || {}, n = d.newest || {}, why = x => t('bk_why_' + x.why) + (x.detail ? ', ' + x.detail : '');
    const list = (rows, key) => !(rows || []).length ? '' : '<details><summary>' + _bkE(t(key).replace('{n}', rows.length)) + '</summary><ul>' +
        rows.map(x => '<li><code>' + _bkE(x.path) + '</code>: ' + _bkE(why(x)) + '</li>').join('') + '</ul></details>';
    return '<p class="prop-intro">' + _bkE(e.error ? t('bk_err_' + e.error) : e.on ? t('bk_enc_on').replace('{k}', e.key) : t('bk_enc_off')) + '</p>' +
        (d.last_error && !e.error ? '<p class="prop-intro">' + _bkE(t('bk_last_failed') + ' ' + t('bk_err_' + d.last_error)) + '</p>' : '') +
        list(n.missing, 'bk_missing') + list(n.left_out, 'bk_left_out');
}
function _bkMsg(text, ok) { const m = document.getElementById('bk-msg'); m.style.display = ''; m.style.color = ok ? '#2ea043' : '#f85149'; m.textContent = text; }
async function _bkCreate() {
    _bkMsg(t('bk_working'), true);
    try { const r = await fetch('/api/backups', {method: 'POST'}); const j = await r.json(); if (j.status === 'ok') { await _bkLoad(); _bkMsg(t('bk_created') + ' ' + j.name, true); } else _bkMsg(j.code ? t('bk_last_failed') + ' ' + t('bk_err_' + j.code) : j.message || t('au_error'), false); }
    catch (e) { _bkMsg(t('au_error'), false); }
}
async function _bkVerify(name) {
    _bkMsg(t('au_verifying'), true);
    try {
        const r = await fetch('/api/backups/' + encodeURIComponent(name) + '/verify', {method: 'POST'}); const j = await r.json();
        const part = (j.not_verified || []).includes('changes') ? 'bk_verify_shape' : (j.not_verified || []).length ? 'bk_verify_part' : 'bk_verify_ok';
        _bkMsg(j.ok ? t(part).replace('{n}', j.count) : t('bk_verify_bad') + ' ' + (j.error || j.files.filter(f => !f.ok).map(f => f.name + ': ' + f.detail).join(', ')), !!j.ok);
    } catch (e) { _bkMsg(t('au_error'), false); }
}
async function _bkDelete(name) {
    if (!(await _uiConfirm(t('bk_confirm_delete'), {danger: true, okText: t('dlg_delete')}))) return;
    await fetch('/api/backups/' + encodeURIComponent(name), {method: 'DELETE'});
    _bkLoad();
}

async function _bkSetRet(key, value, label) {
    if (!(parseInt(value, 10) >= 1)) { _bkLoad(); return; }
    if (!(await _uiConfirm(t('bk_ret_confirm').replace('{what}', label).replace('{n}', value), {danger: true, okText: t('dlg_change')}))) { _bkLoad(); return; }
    const r = await fetch('/api/config/update', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({[key]: parseInt(value, 10)})});
    const j = await r.json();
    await _bkLoad();
    _bkMsg(j.status === 'ok' ? t('bk_ret_saved') : (j.message || t('au_error')), j.status === 'ok');
}
function _gdMsg(text, ok) { const m = document.getElementById('gd-msg'); m.style.display = ''; m.style.color = ok ? '#2ea043' : '#f85149'; m.textContent = text; }
function _gdExport() {
    const u = document.getElementById('gd-user').value.trim();
    if (u) window.location = '/api/gdpr/export?username=' + encodeURIComponent(u);
}
async function _gdErase() {
    const u = document.getElementById('gd-user').value.trim();
    if (!u) return;
    const typed = await _uiPrompt(t('gd_confirm').replace('{u}', u), '', {danger: true, okText: t('dlg_erase')});
    if (typed === null) return;
    const r = await fetch('/api/gdpr/erase', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({username: u, confirm: typed})});
    const j = await r.json();
    if (j.status === 'ok') {
        const sum = o => Object.values(o).reduce((a, b) => a + b, 0);
        _gdMsg(t('gd_done').replace('{p}', j.pseudonym).replace('{d}', sum(j.deleted)).replace('{a}', sum(j.anonymized)), true);
    } else _gdMsg(j.message || t('au_error'), false);
}
