// Duty of the day: the badge in the header and the window with the month (GET /api/duty, duty.py).
// Loaded only when config.yaml has the section duty. Names come from a table other people edit: always escaped.

let _dutyMonth = '', _dutyData = null, _dutyTimer = null, _dutyAsked = 0;

function _dutyDay(iso, opts) {             // a day without a time: never moved by the time zone of the browser
    const [y, m, d] = iso.split('-').map(Number);
    return new Date(y, m - 1, d || 1).toLocaleDateString(_uiLocale(), opts);
}

function _dutyNames(x, d) {
    return d.levels.filter(k => x[k]).map(k => `${k.toUpperCase()} ${x[k].name}`).join(', ');
}

function _dutyError(e) {
    return t('duty_err_' + e.code) + (e.detail ? ` (${e.detail})` : '');
}

function _dutyNoPlan(d) {
    return ['sheet_missing', 'no_dates'].includes(d.error.code);
}

function _dutyEmpty(d) {                   // not even the last good copy of this month
    return !d.days.some(x => x.note || d.levels.some(k => x[k]));
}

// Something is wrong with the plan itself, or it has not been read for a day.
function _dutyWarn(d) {
    return !!d.error && (_dutyNoPlan(d) || !d.read || Date.now() - new Date(d.read) > 86400000);
}

function _dutyIsNote(d) {                  // the text says a holiday or the like, not a person
    const x = d.current || (d.nobody || (d.error && _dutyNoPlan(d) && _dutyEmpty(d)) ? null : d.next);
    return !!(x && x.note);
}

function _dutyText(d) {
    const time = iso => iso.slice(11, 16), short = iso => _dutyDay(iso, {weekday: 'short', day: 'numeric', month: 'numeric'});
    if (d.current && d.current.note) return t('duty_note', {day: t('duty_today'), note: d.current.note});
    if (d.current) return t('duty_now', {who: _dutyNames(d.current, d), to: time(d.current.to)});
    if (d.error && _dutyNoPlan(d) && _dutyEmpty(d)) return _dutyError(d.error);     // a later duty would hide that the days before it are unknown
    if (d.nobody) return t('duty_nobody');
    if (d.next && d.next.note) return t('duty_note', {day: short(d.next.day), note: d.next.note});
    if (d.next) return t('duty_next', {day: short(d.next.day), from: time(d.next.from), who: _dutyNames(d.next, d)});
    return t('duty_unknown');
}

// The duty of the signed-in person: while it lasts, and from 18:00 of the day before, in the time of the server.
function _dutyMine(d, now = Date.now()) {
    const levels = x => x ? d.levels.filter(k => x[k] && x[k].me).map(k => k.toUpperCase()).join(' + ') : '';
    const time = iso => iso.slice(11, 16).replace(/^0/, '');
    const mine = (x, phase, text) => ({id: `${x.day} ${levels(x)}`, phase, text: t(text, {level: levels(x), to: time(x.to), from: time(x.from)})});
    if (levels(d.current) && now < Date.parse(d.current.to)) return mine(d.current, 'now', 'duty_mine_now');
    const x = d.next;
    if (!levels(x) || now >= Date.parse(x.from)) return null;
    const zone = Date.parse(x.from.slice(0, 19) + 'Z') - Date.parse(x.from), there = new Date(now + zone).toISOString();
    const before = new Date(Date.parse(x.day + 'T00:00:00Z') - 86400000).toISOString().slice(0, 10);
    if (there < before + 'T18') return null;
    return mine(x, 'soon', there.slice(0, 10) === x.day ? 'duty_mine_today' : 'duty_mine_tomorrow');
}

// Said once in the evening and once during the duty, in this browser; whoever closes it is not told again about that duty.
let _dutyToast = null;
function _dutyRemind(m) {
    if (_dutyToast && (!m || _dutyToast.about !== m.id + m.phase)) { _dutyToast.close(); _dutyToast = null; }
    if (!m) return;
    const KEY = 'sentinel_duty_told';
    let said = {};
    try { said = JSON.parse(localStorage.getItem(KEY)) || {}; } catch (e) {}
    if (said.id !== m.id) said = {id: m.id};
    if (said.closed || said[m.phase]) return;
    const keep = what => { said[what] = true; try { localStorage.setItem(KEY, JSON.stringify(said)); } catch (e) {} };
    keep(m.phase);
    _dutyToast = showToast({body: m.text, timeout: 0, onClose: () => keep('closed'),
        action: {label: t('duty_title'), fn: () => { keep('closed'); openDuty(); }}});
    _dutyToast.about = m.id + m.phase;
}

function _dutyBadge() {
    const b = document.getElementById('duty-badge'), d = _dutyData;
    if (!b || !d) return;
    const mine = _dutyMine(d), all = _dutyText(d), text = mine ? mine.text : all, warn = (d.nobody && !d.current) || _dutyWarn(d) || (!d.current && !d.next);
    b.querySelector('span').textContent = text;
    b.classList.toggle('warn', warn);
    b.classList.toggle('muted', _dutyIsNote(d) && !warn && !mine);
    b.classList.toggle('duty-me', !!mine);
    b.title = [...new Set([text, all, d.error && _dutyWarn(d) ? _dutyError(d.error) : text])].join('\n');
    b.setAttribute('aria-label', b.title);
    b.hidden = false;
}

async function _dutyLoad() {
    clearTimeout(_dutyTimer);
    let wait = 900000;
    try {
        const r = await fetch('/api/duty');
        if (r.ok) {
            _dutyData = await r.json();
            _dutyBadge();
            _dutyRemind(_dutyMine(_dutyData));
            const change = new Date(_dutyData.current ? _dutyData.current.to : (_dutyData.next || {}).from) - Date.now();
            if (change > 0) wait = Math.min(wait, change + 2000);
        }
    } catch (e) {}
    _dutyTimer = setTimeout(_dutyLoad, wait);
}

function openDuty() {
    document.getElementById('duty-modal').style.display = 'flex';
    _dutyShow('');
    document.getElementById('duty-close').focus();
}

function closeDuty() {
    document.getElementById('duty-modal').style.display = 'none';
}

function _dutyMove(step) {
    const [y, m] = _dutyMonth.split('-').map(Number), d = new Date(y, m - 1 + step, 1);
    _dutyShow(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`);
}

async function _dutyShow(month) {
    const box = document.getElementById('duty-body'), asked = ++_dutyAsked;
    let d;
    try {
        const r = await fetch('/api/duty' + (month ? '?month=' + encodeURIComponent(month) : ''));
        if (!r.ok) throw new Error(r.status);
        d = await r.json();
    } catch (e) {
        if (asked === _dutyAsked) box.innerHTML = `<p class="duty-note" role="alert">${t('load_error')}</p>`;
        return;
    }
    if (asked !== _dutyAsked) return;      // another month was chosen meanwhile
    _dutyMonth = d.month;
    if (!month) { _dutyData = d; _dutyBadge(); }
    _dutyRender(box, d);
}

function _dutyWho(p) {
    if (!p) return '<span class="muted">—</span>';
    return _navEsc(p.name) + (p.me ? ` <span class="chip duty-chip">${t('duty_me')}</span>` : '')
        + (p.unknown ? ` <span class="chip" title="${t('duty_unknown_abbr_title')}">${t('duty_unknown_abbr')}</span>` : '');
}

function _dutyRender(box, d) {
    document.getElementById('duty-month').textContent = _dutyDay(d.month + '-01', {month: 'long', year: 'numeric'});
    document.getElementById('duty-prev').disabled = d.month <= d.months[0];
    document.getElementById('duty-following').disabled = d.month >= d.months[d.months.length - 1];
    const notes = [];
    if (d.error && !(_dutyNoPlan(d) && _dutyEmpty(d))) notes.push(_dutyError(d.error) + (d.read ? ' ' + t('duty_last_copy') : ''));
    if (d.state === 'missing') notes.push(t('duty_missing', {sheet: d.sheet}));
    if (d.state === 'unread') notes.push(t('duty_unread'));
    const rows = d.state !== 'ok' ? '' : d.days.map(x => {
        const mine = d.levels.some(k => x[k] && x[k].me), empty = !d.levels.some(k => x[k]);
        const cls = [x.day === d.today ? 'duty-today' : '', mine ? 'duty-mine' : '', empty && !x.expected && !x.note ? 'duty-free' : ''].join(' ').trim();
        return `<tr class="${cls}"${x.day === d.today ? ' aria-current="date"' : ''}><th scope="row">${_navEsc(_dutyDay(x.day, {weekday: 'short', day: 'numeric', month: 'numeric'}))}${x.day === d.today ? ` <span class="chip">${t('duty_today')}</span>` : ''}</th>`
            + (x.note ? `<td colspan="${d.levels.length}" class="muted">${_navEsc(x.note)}</td>` : empty && x.expected ? `<td colspan="${d.levels.length}" class="muted">${t('duty_day_nobody')}</td>` : d.levels.map(k => `<td>${_dutyWho(x[k])}</td>`).join('')) + '</tr>';
    }).join('');
    box.innerHTML = `<p class="duty-head${_dutyIsNote(d) ? ' muted' : ''}">${_navEsc(_dutyText(d))}</p>`
        + notes.map(n => `<p class="duty-note"><i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i> ${_navEsc(n)}</p>`).join('')
        + (rows ? `<table class="duty-tbl"><thead><tr><th scope="col">${t('duty_day')}</th>${d.levels.map(k => `<th scope="col">${k.toUpperCase()}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table>` : '')
        + (d.mapping ? _dutyMapping(d.mapping) : '');
    document.getElementById('duty-link').href = d.link;
    document.getElementById('duty-read').innerHTML = `${t('duty_hours', {h: _navEsc(d.hours)})} · ${d.read ? t('duty_read') + ' ' + timeHtml(d.read) : t('duty_never_read')}`;
    box.scrollTop = 0;
    if (!notes.length) box.querySelector('.duty-today')?.scrollIntoView({block: 'center'});      // a warning is above the days
}

function _dutyMapping(m) {
    const state = p => [p.state !== 'ok' ? t('duty_state_' + p.state) : '', p.silent ? t('duty_silent_' + p.silent) : ''].filter(Boolean).join(', ');
    const wrong = m.unknown.length + m.people.filter(p => state(p)).length;
    return `<details class="duty-map"${wrong ? ' open' : ''}><summary>${t('duty_mapping')} ${wrong ? `<span class="chip duty-bad">${t('duty_mapping_wrong', {n: wrong})}</span>` : ''}</summary>
        <p class="muted">${t('duty_mapping_hint')}</p>
        ${m.unknown.length ? `<p class="duty-note">${t('duty_mapping_unknown')} <b>${m.unknown.map(_navEsc).join(', ')}</b></p>` : ''}
        <table class="duty-tbl"><thead><tr><th scope="col">${t('duty_abbr')}</th><th scope="col">${t('duty_login')}</th><th scope="col">${t('duty_name')}</th><th scope="col">${t('duty_state')}</th></tr></thead><tbody>
        ${m.people.map(p => `<tr><td>${_navEsc(p.abbr)}</td><td>${_navEsc(p.login)}</td><td>${_navEsc(p.name)}</td><td${state(p) ? ' class="duty-bad"' : ''}>${_navEsc(state(p) || 'OK')}</td></tr>`).join('')}
        </tbody></table></details>`;
}

// The own duties as a subscription of a calendar application. A new address ends the one before.
async function _dutyCalendar() {
    const had = await (await fetch('/api/duty/calendar')).json().catch(() => ({}));
    const answer = await _uiConfirm(t(had.exists ? 'duty_cal_exists' : 'duty_cal_ask'),
        had.exists ? {okText: t('duty_cal_new_ok'), alt: t('duty_cal_revoke_ok')} : {});
    if (answer === 'alt') {
        await fetch('/api/duty/calendar', {method: 'DELETE'});
        showToast(t('duty_cal_revoked'), 'success');
        return;
    }
    if (!answer) return;
    const r = await fetch('/api/duty/calendar', {method: 'POST'});
    if (!r.ok) { showToast(t('load_error'), 'error'); return; }
    await _uiPrompt(t('duty_cal_url'), location.origin + (await r.json()).path);
}

if (typeof _PAL_COMMANDS !== 'undefined') _PAL_COMMANDS.splice(3, 0, ['fa-user-clock', 'duty_title', () => openDuty()]);
document.addEventListener('DOMContentLoaded', _dutyLoad);
document.addEventListener('sentinel:lang', () => {
    _dutyBadge();
    if (document.getElementById('duty-modal').style.display !== 'none') _dutyShow(_dutyMonth);
});
