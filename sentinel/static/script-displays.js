// The "Displays" window: what each paired wall display shows. The dashboard reads it with its next question.
const _DISP_PANELS = ['clock', 'findings', 'attacks', 'duty', 'machines', 'details'];

function openDisplays() {
    document.getElementById('displays-modal').style.display = 'flex';
    document.getElementById('disp-close').focus();
    _dispTab('list');
    _dispLoad();
}

// The tabs of the window; adding and approving a screen are pages of their own, opened from their tab.
function _dispTab(tab) {
    ['list', 'add', 'approve'].forEach(k => {
        const pane = document.getElementById(k === 'list' ? 'disp-body' : 'disp-' + k);
        if (pane) pane.hidden = k !== tab;
        document.getElementById('disp-tab-' + k)?.setAttribute('aria-selected', String(k === tab));
    });
}

function closeDisplays() {
    document.getElementById('displays-modal').style.display = 'none';
}

function _dispSelect(name, value, options) {
    return `<label class="disp-f"><span data-i18n="disp_${name}">${t('disp_' + name)}</span><select name="${name}">` +
        options.map(([v, text]) => `<option value="${v}"${String(value) === String(v) ? ' selected' : ''}>${_escape(text)}</option>`).join('') +
        '</select></label>';
}

function _dispCheck(name, on, text, value) {
    return `<label class="disp-c"><input type="checkbox" name="${name}"${value ? ` value="${value}"` : ''}${on ? ' checked' : ''}> ${_escape(text)}</label>`;
}

function _dispCard(d) {
    const s = d.settings, asIs = ['auto', t('disp_as_paired')];
    const onOff = [asIs, ['true', t('disp_on')], ['false', t('disp_off')]];
    const hours = [asIs, ['off', t('disp_off')], ['22-6', '22–6'], ['23-7', '23–7'], ['20-7', '20–7'], ['0-6', '0–6']];
    if (!hours.some(h => h[0] === s.night)) hours.push([s.night, s.night]);
    let note = '';
    if (!d.last_seen) note = t('disp_never');
    else if (!d.version) note = t('disp_old');
    else if (d.controls === false) note = t('disp_other');
    return `<form class="disp-card" data-id="${d.id}" data-name="${_escape(s.name || d.key_name)}" onsubmit="_dispSave(event)">
        <h3>${_escape(s.name || d.key_name)}</h3>
        <p class="muted">${t('key_last_used')}: ${d.last_seen ? _escape(fmtTs(d.last_seen)) : t('key_never_used')}${d.version ? ' · ' + _escape(d.version) : ''}${d.url ? ' · ' + _escape(d.url) : ''}</p>
        ${note ? `<p class="disp-note">${_escape(note)}</p>` : ''}
        <div class="disp-grid">
            <label class="disp-f"><span data-i18n="disp_name">${t('disp_name')}</span><input name="name" maxlength="60" value="${_escape(s.name)}" placeholder="${_escape(d.key_name)}"></label>
            ${_dispSelect('lang', s.lang, [asIs, ['cs', 'Čeština'], ['en', 'English']])}
            ${_dispSelect('size', s.size, [['auto', t('disp_size_auto')], ['larger', t('disp_larger')], ['smaller', t('disp_smaller')]])}
            ${_dispSelect('weak', s.weak, onOff)}
            ${_dispSelect('night', s.night, hours)}
            ${_dispSelect('sound', s.sound, onOff)}
        </div>
        <fieldset><legend>${t('disp_motion')}</legend>${_dispCheck('globe', s.globe, t('disp_globe'))}${_dispCheck('pulses', s.pulses, t('disp_pulses'))}</fieldset>
        <fieldset><legend>${t('disp_panels')}</legend>${_DISP_PANELS.map(p => _dispCheck('show', !s.hide.includes(p), t('disp_p_' + p), p)).join('')}</fieldset>
        ${_dispCheck('public', s.public, t('disp_public'))}
        <div class="disp-foot"><button type="submit" class="btn btn-sm">${t('disp_save')}</button><span class="disp-said" role="status"></span>
            ${d.removable ? `<button type="button" class="btn btn-sm disp-remove" onclick="_dispRemove(this)"><i class="fa-solid fa-ban" aria-hidden="true"></i> ${t('disp_remove')}</button>` : ''}</div>
    </form>`;
}

async function _dispLoad() {
    const box = document.getElementById('disp-body');
    try {
        const r = await fetch('/api/dashboard/displays');
        if (!r.ok) throw new Error(r.status);
        const list = (await r.json()).displays;
        box.innerHTML = list.length ? `<p class="muted">${t('disp_hint')}</p>` + list.map(_dispCard).join('') : `<p>${t('disp_none')}</p>`;
    } catch (e) {
        box.innerHTML = `<p role="alert">${t('load_error')}</p>`;
    }
}

async function _dispSave(event) {
    event.preventDefault();
    const form = event.target, el = form.elements, said = form.querySelector('.disp-said');
    const word = v => (v === 'true' ? true : v === 'false' ? false : v);
    const body = {
        name: el.namedItem('name').value, lang: el.namedItem('lang').value, size: el.namedItem('size').value,
        weak: word(el.namedItem('weak').value), night: el.namedItem('night').value, sound: word(el.namedItem('sound').value),
        globe: el.namedItem('globe').checked, pulses: el.namedItem('pulses').checked, public: el.namedItem('public').checked,
        hide: [...form.querySelectorAll('[name=show]:not(:checked)')].map(c => c.value),
    };
    const r = await fetch('/api/dashboard/displays/' + form.dataset.id, {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)}).catch(() => null);
    said.textContent = r && r.ok ? t('disp_saved') : t('ui_error');
    if (r && r.ok) form.querySelector('h3').textContent = body.name.trim() || el.namedItem('name').placeholder;
}

async function _dispRemove(button) {
    const form = button.closest('form');
    if (!(await _uiConfirm(t('disp_remove_confirm', {name: form.dataset.name}), {danger: true, okText: t('disp_remove')}))) return;
    const r = await fetch('/api/apikeys/' + form.dataset.id, {method: 'DELETE'}).catch(() => null);
    if (!r || !r.ok) showToast(t('ui_error'), 'error');
    _dispLoad();
}
