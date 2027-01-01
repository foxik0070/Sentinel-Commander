// Messages between people (people_messages.py, /api/messages). Not the chat with the AI.
// What people write is always text: _msgText escapes it and makes links of http(s) addresses only.
// Nothing is polled: the server says "something is new" (people_message, without a text) and the page asks for it.

const _msgs = {on: false, unread: 0, data: null, people: null, talk: null, to: null, items: [], more: false, last: 0, drafts: {}, asked: 0, busy: false};

const _msgEl = id => document.getElementById(id);
const _msgOpen = () => _msgEl('messages-modal').style.display !== 'none';
const _msgSeen = () => _msgOpen() && !document.hidden && _msgs.talk !== null && !_msgEl('msg-win').classList.contains('msg-list-only');

async function _msgApi(path, method, body) {
    const o = {method: method || 'GET', headers: {'X-Requested-With': 'XMLHttpRequest'}};
    if (body) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
    const r = await fetch(path, o), d = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(d.error || r.status), {status: r.status, code: d.code || '', wait: d.retry_after});
    return d;
}

function _msgWhy(e) {
    if (e.code === 'slow_down') return t('msgs_err_slow', {s: e.wait});
    return {empty: t('msgs_err_empty'), too_long: t('comments_too_long'), no_person: t('msgs_err_gone')}[e.code] || (e.status ? t('msgs_err_send') : t('msgs_err_unknown'));
}

// ── text ─────────────────────────────────────────────────────────────────────

function _msgText(text) {
    let out = '', from = 0;
    for (const m of String(text ?? '').matchAll(/https?:\/\/[^\s<>"'`]+/gi)) {
        const shown = m[0].replace(/[.,;:!?)\]}]+$/, '');
        let u;
        try { u = new URL(shown); } catch (e) { continue; }
        if (!/^https?:$/.test(u.protocol) || u.username || u.password) continue;      // user@host only pretends to lead elsewhere
        out += _escape(text.slice(from, m.index)) + `<a href="${_escape(u.href)}" title="${_escape(u.href)}" target="_blank" rel="noopener noreferrer nofollow">${_escape(shown)}</a>`;
        from = m.index + shown.length;
    }
    return out + _escape(String(text ?? '').slice(from));
}

// ── the button in the header ─────────────────────────────────────────────────

function _msgBadge(n) {
    if (n !== undefined) _msgs.unread = n;
    const b = _msgEl('msg-badge'), count = _msgs.unread > 99 ? '99+' : String(_msgs.unread);
    b.hidden = !_msgs.on;
    b.classList.toggle('has-new', _msgs.unread > 0);
    b.querySelector('b').textContent = _msgs.unread ? count : '';
    b.title = _msgs.unread ? t('msgs_unread', {n: count}) : t('msgs_title');
    b.setAttribute('aria-label', _msgs.unread ? `${t('msgs_title')}, ${b.title}` : b.title);
    document.querySelectorAll('.msg-on').forEach(e => { e.hidden = !_msgs.on; });
    _msgEl('msg-nav').setAttribute('aria-label', t('msgs_talks'));
    _msgEl('msg-input').setAttribute('aria-label', t('msgs_ph'));
    const inMenu = _msgEl('menu-messages-n');            // a viewer has no such entry in the panel
    if (inMenu) inMenu.textContent = _msgs.unread ? count : '';
}

async function _msgCount() {
    try { const d = await _msgApi('/api/messages/unread'); _msgs.on = true; _msgBadge(d.unread); }
    catch (e) { if (e.status === 403) { _msgs.on = false; _msgBadge(0); } }
}

// ── the window ───────────────────────────────────────────────────────────────

function openMessages() {
    _msgEl('messages-modal').style.display = 'flex';
    _msgPane(false);
    _msgList().then(d => {
        if (!d || _msgs.talk !== null || _msgs.to) return;
        if (window.innerWidth > 768) _msgGo((d.talks.find(x => x.unread) || d.talks[0]).talk);
    });
    if (_msgs.talk !== null) _msgGo(_msgs.talk);
    _msgEl('msg-close').focus();
}

function closeMessages() {
    _msgKeep();
    _msgEl('messages-modal').style.display = 'none';
    _msgViewing();
}

function _msgPane(talk) {                       // phones show one of the two at a time
    _msgEl('msg-win').classList.toggle('msg-list-only', !talk);
    _msgViewing();
}

function _msgBack() {
    _msgKeep();
    _msgPane(false);
    (_msgEl('msg-talks').querySelector('[aria-current]') || _msgEl('msg-new')).focus();
}

function _msgViewing() {
    if (_msgs.on && socket.connected) socket.emit('people_viewing', {talk: _msgSeen() ? _msgs.talk : null});
}

async function _msgList() {
    try {
        const d = await _msgApi('/api/messages?lang=' + (typeof currentLang !== 'undefined' && currentLang === 'en' ? 'en' : 'cs'));
        _msgs.data = d;
        _msgBadge(d.unread);
        _msgListDraw();
        return d;
    } catch (e) {
        if (!_msgs.data) _msgEl('msg-talks').innerHTML = `<p class="msg-empty" role="alert">${t('load_error')}</p>`;
    }
}

const _msgTalk = id => (_msgs.data?.talks || []).find(x => x.talk === id);
const _msgIcon = x => ({channel: 'fa-bullhorn', finding: 'fa-triangle-exclamation'}[x.kind] || 'fa-user');
const _msgName = x => x.kind === 'channel' ? t('msgs_channel') : x.kind === 'finding' ? [x.detector, x.host].filter(Boolean).join(' · ') : x.name;

function _msgListDraw() {
    const talks = _msgs.data?.talks || [];
    _msgEl('msg-talks').innerHTML = talks.map((x, i) => {
        const last = x.last, text = !last ? t('msgs_none_yet') : last.deleted ? t('msgs_deleted') : (last.me ? t('msgs_you') + ': ' : x.kind === 'private' ? '' : last.name + ': ') + last.text;
        return `<button type="button" class="msg-talk${x.unread ? ' new' : ''}" onclick="_msgGo(_msgs.data.talks[${i}].talk)"${x.talk === _msgs.talk ? ' aria-current="true"' : ''}>
            <i class="fa-solid ${_msgIcon(x)}" aria-hidden="true"></i>
            <span class="msg-talk-name">${_escape(_msgName(x))}</span>${last ? timeHtml(last.at) : ''}
            <span class="msg-talk-last">${_escape(text)}</span>${x.unread ? `<b class="msg-n" title="${t('msgs_unread', {n: x.unread})}">${x.unread}</b>` : ''}</button>`;
    }).join('');
}

// ── who to write to ──────────────────────────────────────────────────────────

async function _msgNew() {
    _msgKeep();
    _msgs.talk = _msgs.to = null;
    _msgs.asked++;
    _msgListDraw();
    _msgHead('fa-pen', t('msgs_new'), '');
    _msgEl('msg-form').hidden = true;
    const box = _msgEl('msg-body');
    box.innerHTML = `<div id="msg-duty"></div><input type="search" id="msg-filter" class="msg-filter" placeholder="${t('msgs_find_person')}" aria-label="${t('msgs_find_person')}" oninput="_msgPeopleDraw()" onkeydown="_msgFilterKey(event)" autocomplete="off"><div id="msg-people"></div>`;
    _msgPane(true);
    _msgEl('msg-filter').focus();
    const asked = _msgs.asked;
    const [people, duty] = await Promise.all([_msgApi('/api/messages/people').catch(() => null), _msgApi('/api/messages/duty').catch(() => null)]);
    if (asked !== _msgs.asked) return;
    if (people) _msgs.people = people.people;
    _msgPeopleDraw(!people);
    if (duty && duty.configured) _msgEl('msg-duty').innerHTML = `<h3>${t('msgs_on_duty')}</h3>` + (duty.duty.length ? duty.duty.map(p => p.problem
        ? `<p class="msg-person off"><span class="chip">${_escape(p.level.toUpperCase())}</span> ${_escape(p.name)} <span class="muted">${t(p.problem === 'me' ? 'msgs_duty_me' : 'msgs_duty_no_account')}</span></p>`
        : `<button type="button" class="msg-person" data-login="${_escape(p.login)}" data-name="${_escape(p.name)}" onclick="_msgTo(this.dataset)"><span class="chip">${_escape(p.level.toUpperCase())}</span> ${_escape(p.name)}</button>`).join('')
        : `<p class="msg-person off">${t('msgs_duty_nobody')}</p>`) + `<h3>${t('msgs_people')}</h3>`;
    return duty;
}

async function openDutyMessage() {              // "Write" next to the person on duty
    if (typeof closeDuty === 'function') closeDuty();
    _msgEl('messages-modal').style.display = 'flex';
    _msgList();
    const duty = await _msgNew(), can = duty ? duty.duty.filter(p => !p.problem) : [];
    if (can.length === 1 && duty.duty.length === 1) _msgTo(can[0]);     // more of them, or a problem: the person decides
}

function _msgPeopleDraw(failed) {
    const box = _msgEl('msg-people');
    if (!box) return;
    const q = _msgEl('msg-filter').value.trim().toLocaleLowerCase();
    const found = (_msgs.people || []).filter(p => !q || p.name.toLocaleLowerCase().includes(q) || p.login.toLocaleLowerCase().includes(q));
    box.innerHTML = found.map(p => `<button type="button" class="msg-person" data-login="${_escape(p.login)}" data-name="${_escape(p.name)}" onclick="_msgTo(this.dataset)"><i class="fa-solid fa-user" aria-hidden="true"></i> ${_escape(p.name)}${p.name !== p.login ? ` <span class="muted">${_escape(p.login)}</span>` : ''}</button>`).join('')
        || `<p class="msg-empty">${t(failed === true ? 'load_error' : 'msgs_nobody_found')}</p>`;
}

function _msgFilterKey(e) {
    if (e.key === 'Enter') { e.preventDefault(); _msgEl('msg-people').querySelector('button')?.click(); }
}

function _msgTo(p) {
    const there = (_msgs.data?.talks || []).find(x => x.kind === 'private' && x.with === p.login);
    if (there) return _msgGo(there.talk);
    _msgKeep();
    Object.assign(_msgs, {talk: null, to: {login: p.login, name: p.name}, items: [], more: false});
    _msgs.asked++;
    _msgListDraw();
    _msgHead('fa-user', p.name, t('msgs_note_private'));
    _msgDraw(true);
    _msgForm();
}

// ── one conversation ─────────────────────────────────────────────────────────

const _msgDraftKey = () => _msgs.talk !== null ? 't' + _msgs.talk : _msgs.to ? 'p' + _msgs.to.login : '';

function _msgKeep() {                           // what is written and not sent waits in its conversation
    const k = _msgDraftKey();
    if (k && !_msgEl('msg-form').hidden) _msgs.drafts[k] = _msgEl('msg-input').value;
}

function _msgHead(icon, name, note, extra) {
    _msgEl('msg-head').innerHTML = `<h2><i class="fa-solid ${icon}" aria-hidden="true"></i> <span>${_escape(name)}</span></h2>${extra || ''}`;
    _msgEl('msg-note').textContent = note;
    _msgEl('msg-note').hidden = !note;
    _msgEl('msg-say').textContent = '';
}

function _msgForm(off) {
    _msgEl('msg-form').hidden = !!off;
    const i = _msgEl('msg-input');
    i.value = _msgs.drafts[_msgDraftKey()] || '';
    _msgPane(true);
    _msgTyped();                                // measures the field, so it has to be visible
    if (!off && !matchMedia('(pointer: coarse)').matches) i.focus();
}

const _msgIsFinding = talk => typeof talk === 'string' && talk.startsWith('f:');
const _msgUtc = at => String(at).replace(' ', 'T').replace(/T[\d:.]+$/, '$&Z');      // the database keeps UTC without saying so
const _msgCommentsUrl = talk => `/api/issues/${encodeURIComponent(talk.slice(2))}/comments`;

// Comments of a finding in the shape of messages.
async function _msgFetch(talk, query) {
    if (!_msgIsFinding(talk)) return _msgApi(`/api/messages/talks/${talk}?${query || ''}`);
    const d = await _msgApi(_msgCommentsUrl(talk));
    return {more: false, all: true, messages: d.comments.map(c => ({id: c.id, author: c.author, name: c.author, me: c.me, can_delete: c.can_delete, text: c.text, deleted: false,
        at: _msgUtc(c.created_at)}))};
}

async function _msgGo(talk) {
    if (_msgs.talk !== talk || _msgs.to) _msgKeep();
    const x = _msgTalk(talk), asked = ++_msgs.asked;
    Object.assign(_msgs, {talk, to: null, items: [], more: false});
    _msgListDraw();
    const kind = x ? x.kind : talk === 'channel' ? 'channel' : _msgIsFinding(talk) ? 'finding' : 'private';
    _msgHead(_msgIcon({kind}), x ? _msgName(x) : t('msgs_title'), kind === 'private' && x?.gone ? t('msgs_err_gone') : t('msgs_note_' + kind),
        kind === 'finding' ? `<button type="button" class="btn btn-sm" onclick="_msgFinding()">${t('msgs_open_finding')}</button>` : '');
    _msgEl('msg-body').innerHTML = `<p class="msg-empty"><i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i></p>`;
    _msgForm(kind === 'private' && x?.gone);
    if (kind !== 'private' && !_msgs.people) _msgApi('/api/messages/people').then(d => { _msgs.people = d.people; }).catch(() => {});
    try {
        const d = await _msgFetch(talk);
        if (asked !== _msgs.asked) return;
        Object.assign(_msgs, {items: d.messages, more: d.more});
        _msgDraw(true);
        _msgRead();
    } catch (e) {
        if (asked === _msgs.asked) _msgEl('msg-body').innerHTML = `<p class="msg-empty" role="alert">${t(e.status === 404 ? 'msgs_err_missing' : 'load_error')}</p>`;
    }
}

function _msgFinding() {
    const key = _msgs.talk.slice(2);
    closeMessages();
    _openIssueDrawer(key);
}

function _msgDraw(toEnd) {
    const box = _msgEl('msg-body'), day = iso => new Date(iso).toLocaleDateString(_uiLocale(), {weekday: 'long', day: 'numeric', month: 'long'});
    const bottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60, height = box.scrollHeight;
    let before = null;
    const rows = _msgs.items.map(m => {
        const d = day(m.at), head = d !== before ? `<p class="msg-day"><span>${_escape(d)}</span></p>` : '';
        before = d;
        const del = (m.can_delete ?? m.me) && !m.deleted ? `<button type="button" class="msg-del" onclick="_msgDelete(${m.id})" title="${t('msgs_delete')}" aria-label="${t('msgs_delete')}"><i class="fa-solid fa-trash" aria-hidden="true"></i></button>` : '';
        return `${head}<div class="msg-one${m.me ? ' me' : ''}" data-id="${m.id}"><div class="msg-meta"><b>${_escape(m.me ? t('msgs_you') : m.name)}</b> <time datetime="${_escape(m.at)}" title="${_escape(fmtTs(m.at))}">${_escape(fmtClock(m.at))}</time>${del}</div>`
            + `<div class="msg-text${m.deleted ? ' gone' : ''}">${m.deleted ? t('msgs_deleted') : _msgText(m.text)}</div></div>`;
    }).join('');
    box.innerHTML = (_msgs.more ? `<button type="button" class="btn btn-sm msg-older" onclick="_msgOlder()">${t('msgs_older')}</button>` : '') + (rows || `<p class="msg-empty">${t('msgs_none_yet')}</p>`);
    if (toEnd === 'older') box.scrollTop += box.scrollHeight - height;
    else if (toEnd || bottom) box.scrollTop = box.scrollHeight;
}

async function _msgOlder() {
    const asked = _msgs.asked;
    try {
        const d = await _msgFetch(_msgs.talk, 'before=' + _msgs.items[0].id);
        if (asked !== _msgs.asked) return;
        _msgs.items = d.messages.concat(_msgs.items);
        _msgs.more = d.more;
        _msgDraw('older');
    } catch (e) { showToast(t('load_error'), 'error'); }
}

async function _msgNewer(toEnd) {               // what came since the last one on the page
    const asked = _msgs.asked, talk = _msgs.talk;
    if (talk === null) return;
    try {
        for (let more = true; more;) {
            const d = await _msgFetch(talk, _msgs.items.length ? 'after=' + _msgs.items[_msgs.items.length - 1].id : '');
            if (asked !== _msgs.asked) return;
            const known = new Set(_msgs.items.map(m => m.id)), fresh = d.messages.filter(m => !known.has(m.id));
            _msgs.items = d.all ? d.messages : _msgs.items.concat(fresh);
            more = d.more && fresh.length > 0;
        }
        _msgDraw(toEnd);
        _msgRead();
    } catch (e) {}
}

async function _msgRead() {
    const last = _msgs.items[_msgs.items.length - 1], x = _msgTalk(_msgs.talk);
    if (!last || !_msgSeen() || (x && x.read >= last.id)) return;
    if (x) x.read = last.id;                    // asked once, also when two events come together
    try { _msgBadge((await _msgApi('/api/messages/read', 'POST', {talk: _msgs.talk, id: last.id})).unread); if (x) { x.unread = 0; _msgListDraw(); } } catch (e) {}
}

async function _msgSend() {
    const input = _msgEl('msg-input'), text = input.value.trim(), say = _msgEl('msg-say'), talk = _msgs.talk, to = _msgs.to;
    if (_msgs.busy) return;
    if (!text) { say.textContent = t('msgs_err_empty'); return; }
    if ([...text].length > 4000) { say.textContent = t('comments_too_long'); return; }
    _msgs.busy = _msgEl('msg-send').disabled = true;
    say.textContent = '';
    const draft = _msgDraftKey(), asked = _msgs.asked;
    try {
        const d = to ? await _msgApi('/api/messages/private', 'POST', {to: to.login, text})
            : await _msgApi(_msgIsFinding(talk) ? _msgCommentsUrl(talk) : `/api/messages/talks/${talk}`, 'POST', {text});
        delete _msgs.drafts[draft];
        if (asked === _msgs.asked) {
            input.value = '';
            _msgTyped();
            if (to) { await _msgList(); await _msgGo(d.talk); } else await _msgNewer(true);
            _msgEl('msg-say').textContent = _msgNotTold(text, d.mentions || []);
        }
        _msgList();
    } catch (e) {
        if (asked !== _msgs.asked) { _msgs.drafts[draft] = text; showToast(_msgWhy(e), 'error'); return; }
        say.textContent = _msgWhy(e);           // the text stays in the field
        if (!e.status && !to) _msgNewer(true);
    } finally {
        _msgs.busy = _msgEl('msg-send').disabled = false;
    }
}

// "@name" that nobody was told about, because the person may not read this conversation.
function _msgNotTold(text, told) {
    if (typeof _msgs.talk === 'number') return '';
    const names = [...text.matchAll(/(?<![\w@./-])@([\p{L}\p{N}_.@-]{2,64})/gu)].map(m => m[1].replace(/[.@-]+$/, '').toLowerCase());
    const missed = (_msgs.people || []).filter(p => names.includes(p.login.toLowerCase()) && !told.includes(p.login)).map(p => p.name);
    return missed.length ? t('msgs_not_told', {who: missed.join(', ')}) : '';
}

async function _msgDelete(id) {
    const talk = _msgs.talk;
    if (!(await _uiConfirm(t(_msgIsFinding(talk) ? 'comments_delete_confirm' : 'msgs_delete_confirm'), {danger: true, okText: t('dlg_delete')}))) return;
    try {
        await _msgApi(_msgIsFinding(talk) ? '/api/issues/comments/' + id : '/api/messages/' + id, 'DELETE');
        _msgGone(talk, id);
        _msgList();
    } catch (e) { showToast(t('msgs_err_delete'), 'error'); }
}

function _msgGone(talk, id) {
    if (talk !== _msgs.talk) return;
    if (_msgIsFinding(talk)) _msgs.items = _msgs.items.filter(m => m.id !== id);
    else _msgs.items.filter(m => m.id === id).forEach(m => { m.deleted = true; m.text = ''; });
    _msgDraw();
}

// ── writing, with completion of @names; also in the comments of a finding ────

function _msgTyped() {
    const i = _msgEl('msg-input'), left = 4000 - [...i.value].length, c = _msgEl('msg-left');
    i.style.height = 'auto';
    i.style.height = Math.min(i.scrollHeight + 2, 180) + 'px';
    c.textContent = left < 300 ? t('msgs_left', {n: left}) : '';
    c.classList.toggle('bad', left < 0);
}

function _msgKey(e) {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !matchMedia('(pointer: coarse)').matches) { e.preventDefault(); _msgSend(); }
}

const _msgAt = {input: null, box: null, found: [], pick: 0, from: 0};

function _msgAtClose() {
    if (_msgAt.box) _msgAt.box.remove();
    if (_msgAt.input) { _msgAt.input.removeAttribute('aria-activedescendant'); _msgAt.input.setAttribute('aria-expanded', 'false'); }
    Object.assign(_msgAt, {input: null, box: null, found: []});
}

function _msgAtDraw() {
    _msgAt.box.innerHTML = _msgAt.found.map((p, i) => `<div role="option" id="msg-at-${i}" aria-selected="${i === _msgAt.pick}" data-i="${i}">${_escape(p.name)}${p.name !== p.login ? ` <span class="muted">@${_escape(p.login)}</span>` : ''}</div>`).join('');
    _msgAt.input.setAttribute('aria-activedescendant', 'msg-at-' + _msgAt.pick);
    _msgAt.box.children[_msgAt.pick].scrollIntoView({block: 'nearest'});
}

function _msgAtTake(i) {
    const {input, from} = _msgAt, end = input.selectionStart, word = '@' + _msgAt.found[i].login + ' ';
    input.value = input.value.slice(0, from) + word + input.value.slice(end);
    input.selectionStart = input.selectionEnd = from + word.length;
    _msgAtClose();
    input.focus();
    input.dispatchEvent(new Event('input'));
}

async function _msgAtLook(input) {
    const upto = input.value.slice(0, input.selectionStart), m = upto.match(/(?:^|[^\w@./-])@([\p{L}\p{N}_.@-]{0,64})$/u);
    const channel = input.id === 'msg-input' && _msgs.talk === 'channel';
    if (!m || (input.id === 'msg-input' && !channel && !_msgIsFinding(_msgs.talk))) return _msgAtClose();
    if (!_msgs.people) {
        try { _msgs.people = (await _msgApi('/api/messages/people')).people; } catch (e) { return; }
        if (document.activeElement !== input) return;
        return _msgAtLook(input);
    }
    const q = m[1].toLocaleLowerCase();
    const found = _msgs.people.filter(p => (p.login.toLocaleLowerCase().startsWith(q) || p.name.toLocaleLowerCase().split(/\s+/).some(w => w.startsWith(q)))).slice(0, 8);
    if (!found.length) return _msgAtClose();
    if (_msgAt.input !== input) {
        _msgAtClose();
        const box = document.createElement('div');
        box.className = 'msg-at';
        box.id = 'msg-at';
        box.setAttribute('role', 'listbox');
        box.setAttribute('aria-label', t('msgs_people'));
        box.addEventListener('mousedown', e => { e.preventDefault(); const o = e.target.closest('[data-i]'); if (o) _msgAtTake(+o.dataset.i); });
        input.parentElement.appendChild(box);
        Object.assign(_msgAt, {input, box});
        input.setAttribute('aria-expanded', 'true');
    }
    Object.assign(_msgAt, {found, pick: 0, from: input.selectionStart - m[1].length - 1});
    _msgAtDraw();
}

function _msgAtKey(e) {
    if (_msgAt.input !== e.target || e.isComposing) return;
    const n = _msgAt.found.length;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { _msgAt.pick = (_msgAt.pick + (e.key === 'ArrowDown' ? 1 : n - 1)) % n; _msgAtDraw(); }
    else if (e.key === 'Enter' || e.key === 'Tab') _msgAtTake(_msgAt.pick);
    else if (e.key === 'Escape') _msgAtClose();
    else return;
    e.preventDefault();
    e.stopImmediatePropagation();               // neither sends the message nor closes the window
}

function _msgNames(input) {
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-controls', 'msg-at');
    input.setAttribute('aria-expanded', 'false');
    input.addEventListener('keydown', _msgAtKey, true);
    input.addEventListener('input', () => { if (_msgs.on) _msgAtLook(input); });
    input.addEventListener('blur', _msgAtClose);
}

// The comments window of a finding shows and marks the same discussion.
function _msgCommentsSeen(kb64, comments) {
    if (_msgs.on && comments.length) _msgApi('/api/messages/read', 'POST', {talk: 'f:' + kb64, id: comments[comments.length - 1].id}).then(d => _msgBadge(d.unread)).catch(() => {});
}

// ── live ─────────────────────────────────────────────────────────────────────

let _msgLater = 0;
socket.on('people_message', e => {
    clearTimeout(_msgLater);                    // several at once are one question
    _msgLater = setTimeout(() => _msgOpen() ? _msgList() : _msgCount(), 400);
    if (e.talk !== _msgs.talk || !_msgOpen()) return;
    if (e.what === 'new') _msgNewer();
    else if (e.what === 'deleted') _msgGone(e.talk, e.id);
});

function _msgAgain() {                          // after a break, or when the page is looked at again
    if (document.hidden) return _msgViewing();
    _msgCount().then(() => { _msgViewing(); if (_msgs.on && _msgOpen()) { _msgList(); _msgNewer(); } });
}
socket.on('connect', _msgAgain);
document.addEventListener('visibilitychange', _msgAgain);
window.addEventListener('hashchange', _msgHash);

function _msgHash() {
    if (location.hash !== '#messages') return;
    history.replaceState(history.state, '', location.pathname + location.search);
    openMessages();
}

if (typeof _PAL_COMMANDS !== 'undefined') _PAL_COMMANDS.splice(3, 0, ['fa-envelope', 'msgs_title', () => openMessages()]);
document.addEventListener('DOMContentLoaded', () => {
    ['msg-input', 'comments-input'].forEach(id => { const i = _msgEl(id); if (i) _msgNames(i); });
    _msgEl('msg-input').addEventListener('keydown', _msgKey);
    _msgEl('msg-input').addEventListener('input', _msgTyped);
    _msgCount().then(() => { if (_msgs.on) _msgHash(); });
});
document.addEventListener('sentinel:lang', () => {
    _msgBadge();
    if (!_msgOpen()) return;
    _msgKeep();
    _msgList().then(() => _msgs.talk !== null ? _msgGo(_msgs.talk) : _msgs.to ? _msgTo(_msgs.to) : _msgNew());
});
