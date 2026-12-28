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
    return !d.days.some(x => d.levels.some(k => x[k]));
}

// Something is wrong with the plan itself, or it has not been read for a day.
function _dutyWarn(d) {
    return !!d.error && (_dutyNoPlan(d) || !d.read || Date.now() - new Date(d.read) > 86400000);
}

function _dutyText(d) {
    const time = iso => iso.slice(11, 16);
    if (d.current) return t('duty_now', {who: _dutyNames(d.current, d), to: time(d.current.to)});
    if (d.error && _dutyNoPlan(d) && _dutyEmpty(d)) return _dutyError(d.error);     // a later duty would hide that the days before it are unknown
    if (d.nobody) return t('duty_nobody');
    if (d.next) return t('duty_next', {day: _dutyDay(d.next.day, {weekday: 'short', day: 'numeric', month: 'numeric'}), from: time(d.next.from), who: _dutyNames(d.next, d)});
    return t('duty_unknown');
}

function _dutyBadge() {
    const b = document.getElementById('duty-badge'), d = _dutyData;
    if (!b || !d) return;
    const text = _dutyText(d), warn = d.nobody || _dutyWarn(d) || (!d.current && !d.next);
    b.querySelector('span').textContent = text;
    b.classList.toggle('warn', warn);
    b.classList.toggle('duty-me', !!d.current && d.levels.some(k => d.current[k] && d.current[k].me));
    const error = d.error && _dutyWarn(d) ? _dutyError(d.error) : text;
    b.title = error === text ? text : `${text}\n${error}`;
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
        const cls = [x.day === d.today ? 'duty-today' : '', mine ? 'duty-mine' : '', empty && !x.expected ? 'duty-free' : ''].join(' ').trim();
        return `<tr class="${cls}"${x.day === d.today ? ' aria-current="date"' : ''}><th scope="row">${_navEsc(_dutyDay(x.day, {weekday: 'short', day: 'numeric', month: 'numeric'}))}${x.day === d.today ? ` <span class="chip">${t('duty_today')}</span>` : ''}</th>`
            + (empty && x.expected ? `<td colspan="${d.levels.length}" class="muted">${t('duty_day_nobody')}</td>` : d.levels.map(k => `<td>${_dutyWho(x[k])}</td>`).join('')) + '</tr>';
    }).join('');
    box.innerHTML = `<p class="duty-head">${_navEsc(_dutyText(d))}</p>`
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

if (typeof _PAL_COMMANDS !== 'undefined') _PAL_COMMANDS.splice(3, 0, ['fa-user-clock', 'duty_title', () => openDuty()]);
document.addEventListener('DOMContentLoaded', _dutyLoad);
document.addEventListener('sentinel:lang', () => {
    _dutyBadge();
    if (document.getElementById('duty-modal').style.display !== 'none') _dutyShow(_dutyMonth);
});
