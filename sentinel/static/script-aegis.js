// Aegis — network probe (Suricata on an L2 bridge). Tabbed window:
// overview and traffic, IDS alerts, devices on the network, HW and NPU, tools.
// Data: routes/aegis.py. Only the overview and HW refresh automatically (data
// arrive once a minute); alert and device lists only on request,
// so that a refresh does not close an open detail (lesson from comments in 42h).

let _aegTabNow = 'overview';
let _aegData = null;          // /api/aegis/overview
let _aegHost = '';
let _aegCharts = {};
let _aegTimer = null;
let _aegAlertSel = null;
let _aegDevSel = null;
let _aegAlertsCache = null;
let _aegDevCache = null;
let _aegCurAlert = null;

// Argument for onclick="fn(...)": a JS literal (JSON), then escaped for an HTML
// attribute. _aegE alone is not enough — the browser decodes &#39; in an attribute back
// to an apostrophe and a name from DNS (attacker data) would break out of the string.
function _aegJs(s) {
    return _aegE(JSON.stringify(String(s == null ? '' : s)));
}

function _aegE(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
}

function _aegHours() {
    const el = document.getElementById('aegis-modal') && document.getElementById('aeg-hours');
    return el ? parseInt(el.value, 10) || 24 : 24;
}

function _aegLoc() { return currentLang === 'en' ? 'en-US' : 'cs-CZ'; }

// Decimal number in the UI language (Czech uses a decimal comma).
function _aegDec(n, digits) {
    if (n == null || isNaN(n)) return '—';
    return Number(n).toLocaleString(_aegLoc(), {minimumFractionDigits: digits, maximumFractionDigits: digits});
}

// Suricata classtype descriptions (classification.config) in Czech; English keeps the original.
const _AEG_CAT_CS = {
    'Not Suspicious Traffic': 'Nepodezřelý provoz',
    'Unknown Traffic': 'Neznámý provoz',
    'Attempted Information Leak': 'Pokus o únik informací',
    'Information Leak': 'Únik informací',
    'Large Scale Information Leak': 'Rozsáhlý únik informací',
    'Attempted Denial of Service': 'Pokus o odepření služby',
    'Denial of Service': 'Odepření služby',
    'Attempted User Privilege Gain': 'Pokus o získání uživatelských práv',
    'Unsuccessful User Privilege Gain': 'Neúspěšný pokus o uživatelská práva',
    'Successful User Privilege Gain': 'Získána uživatelská práva',
    'Attempted Administrator Privilege Gain': 'Pokus o získání práv správce',
    'Successful Administrator Privilege Gain': 'Získána práva správce',
    'Decode of an RPC Query': 'Dekódování dotazu RPC',
    'Executable code was detected': 'Zjištěn spustitelný kód',
    'A suspicious string was detected': 'Zjištěn podezřelý řetězec',
    'A suspicious filename was detected': 'Zjištěn podezřelý název souboru',
    'An attempted login using a suspicious username was detected': 'Pokus o přihlášení podezřelým jménem',
    'A system call was detected': 'Zjištěno systémové volání',
    'A TCP connection was detected': 'Zjištěno spojení TCP',
    'A Network Trojan was detected': 'Zjištěn síťový trojan',
    'A client was using an unusual port': 'Klient používá neobvyklý port',
    'Detection of a Network Scan': 'Skenování sítě',
    'Detection of a Denial of Service Attack': 'Útok odepřením služby',
    'Detection of a non-standard protocol or event': 'Nestandardní protokol nebo událost',
    'Generic Protocol Command Decode': 'Dekódování příkazu protokolu',
    'access to a potentially vulnerable web application': 'Přístup k potenciálně zranitelné webové aplikaci',
    'Web Application Attack': 'Útok na webovou aplikaci',
    'Misc activity': 'Různá aktivita',
    'Misc Attack': 'Různý útok',
    'Generic ICMP event': 'Obecná událost ICMP',
    'Inappropriate Content was Detected': 'Nevhodný obsah',
    'Potential Corporate Privacy Violation': 'Možné porušení firemního soukromí',
    'Attempt to login by a default username and password': 'Pokus o přihlášení výchozím jménem a heslem',
    'Targeted Malicious Activity was Detected': 'Cílená škodlivá aktivita',
    'Exploit Kit Activity Detected': 'Aktivita exploit kitu',
    'Device Retrieving External IP Address Detected': 'Zařízení zjišťuje svou veřejnou IP adresu',
    'Domain Observed Used for C2 Detected': 'Doména použitá pro řízení malwaru (C2)',
    'Possibly Unwanted Program Detected': 'Možný nežádoucí program',
    'Successful Credential Theft Detected': 'Úspěšná krádež přihlašovacích údajů',
    'Possible Social Engineering Attempted': 'Možný pokus o sociální inženýrství',
    'Crypto Currency Mining Activity Detected': 'Těžba kryptoměny',
    'Malware Command and Control Activity Detected': 'Řízení malwaru (C2)',
    'Potentially Bad Traffic': 'Potenciálně škodlivý provoz',
};

function _aegCat(c) {
    if (!c) return '';
    return currentLang === 'en' ? c : (_AEG_CAT_CS[c] || c);
}

function _aegBytes(n) {
    if (n == null || isNaN(n)) return '—';
    const u = ['B', 'kB', 'MB', 'GB', 'TB'];
    let i = 0; n = Number(n);
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? _aegDec(n, n < 10 ? 1 : 0) : n) + ' ' + u[i];
}

function _aegBits(bytesPerSec) {
    if (bytesPerSec == null || isNaN(bytesPerSec)) return '—';
    let b = bytesPerSec * 8;
    const u = ['b/s', 'kb/s', 'Mb/s', 'Gb/s'];
    let i = 0;
    while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
    return _aegDec(b, b < 10 ? 1 : 0) + ' ' + u[i];
}

function _aegNum(n) {
    if (n == null) return '—';
    return Number(n).toLocaleString(_aegLoc());
}

function _aegDur(sec) {
    if (sec == null) return '—';
    sec = Math.floor(sec);
    const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
    if (d) return `${d} d ${h} h`;
    if (h) return `${h} h ${m} min`;
    return `${m} min`;
}

function _aegTime(iso) {
    if (!iso) return '—';
    try {
        const d = new Date(iso);
        return d.toLocaleString(currentLang === 'en' ? 'en-GB' : 'cs-CZ', {day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit'});
    } catch { return iso; }
}

function _aegRel(iso) {
    return typeof _relTime === 'function' ? _relTime(iso) : _aegTime(iso);
}

function _aegSev(s) {
    const n = s || 3;
    return `<span class="aeg-sev s${Math.min(n, 3)}" title="${_aegE(t('aeg_sev_' + Math.min(n, 3)))}">${n}</span>`;
}

function _aegCss(name, fallback) {
    const v = getComputedStyle(document.body).getPropertyValue(name).trim();
    return v || fallback;
}

function _aegIpLabel(ip, info) {
    let s = `<span class="aeg-link aeg-mono" onclick="_aegLookup(${_aegJs(ip)})">${_aegE(ip)}</span>`;
    if (info) {
        const bits = [];
        if (info.ptr) bits.push(_aegE(info.ptr));
        if (info.vpn_user) bits.push('VPN ' + _aegE(info.vpn_user));
        if (info.country) bits.push(_aegE(info.country));
        if (info.isp || info.org) bits.push(_aegE(info.isp || info.org));
        if (bits.length) s += ` <span class="aeg-muted">${bits.join(' · ')}</span>`;
    }
    return s;
}

// ── open / close ─────────────────────────────────────────────────────────

function openAegis(tab) {
    const m = document.getElementById('aegis-modal');
    if (!m) return;
    m.style.display = 'flex';
    const own = document.getElementById('aeg-tab-sensor');
    if (own) own.style.display = window.currentRole === 'superadmin' ? '' : 'none';
    _aegTab(tab || _aegTabNow);
    clearInterval(_aegTimer);
    _aegTimer = setInterval(() => {
        if (m.style.display === 'none') { clearInterval(_aegTimer); return; }
        if (_aegTabNow === 'overview' || _aegTabNow === 'hw') _aegLoad(_aegTabNow, true);
    }, 60000);
}

function closeAegis() {
    const m = document.getElementById('aegis-modal');
    if (m) m.style.display = 'none';
    clearInterval(_aegTimer);
    Object.values(_aegCharts).forEach(c => { try { c.destroy(); } catch (e) {} });
    _aegCharts = {};
}

function _aegTab(tab) {
    _aegTabNow = tab;
    document.querySelectorAll('#aegis-modal .aeg-tab').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    document.querySelectorAll('#aegis-modal .aeg-panel').forEach(p => p.classList.toggle('active', p.dataset.panel === tab));
    _aegLoad(tab);
}

function _aegReload() {
    _aegAlertsCache = null; _aegDevCache = null;
    _aegLoad(_aegTabNow);
}

async function _aegOverview() {
    const r = await fetch('/api/aegis/overview?hours=' + _aegHours());
    if (!r.ok) throw new Error('HTTP ' + r.status);
    _aegData = await r.json();
    const sensors = _aegData.sensors || [];
    if (!_aegHost || !sensors.find(s => s.host === _aegHost)) _aegHost = sensors.length ? sensors[0].host : '';
    const s = sensors.find(x => x.host === _aegHost);
    const head = document.getElementById('aeg-head-info');
    const rootBadge = s ? _privBadge(s.privilege) : '';
    const trustBadge = s && !s.trusted
        ? ` <span style="color:var(--warning);" title="${_aegE(t('aeg_untrusted_title'))}">⚠ ${_aegE(t('aeg_untrusted'))}</span> <button onclick="_aegTrustSensor()" style="display:inline-block; width:auto; margin:0; font-size:.8em; padding:2px 8px;">${_aegE(t('aeg_trust'))}</button>`
        : '';
    if (head) head.innerHTML = s ? `${_aegE(s.host)} · v${_aegE(s.version)}${rootBadge}${trustBadge}${window.currentRole === 'superadmin' ? ` <button onclick="_aegRemoveSensor()" title="${_aegE(t('aeg_remove_title'))}" style="display:inline-block; width:auto; margin:0; font-size:.8em; padding:2px 8px;">${_aegE(t('aeg_remove'))}</button>` : ''} · ${s.online ? '<span style="color:var(--success)">' + t('aeg_online') + '</span>' : '<span style="color:var(--error)">' + t('aeg_offline') + '</span>'}` : '';
    const an = document.getElementById('aeg-tab-alerts-n');
    if (an && _aegData.alerts) {
        const bs = _aegData.alerts.by_severity || {};
        const severe = (bs['1'] || 0) + (bs['2'] || 0);
        an.textContent = _aegData.alerts.total ? String(_aegData.alerts.total) : '';
        an.classList.toggle('warn', severe > 0);
    }
    const dn = document.getElementById('aeg-tab-devices-n');
    if (dn) dn.textContent = _aegData.devices ? String(_aegData.devices) : '';
    return s;
}

async function _aegLoad(tab, quiet) {
    const box = document.getElementById('aeg-panel-' + tab);
    if (!box) return;
    if (!quiet && !box.innerHTML) box.innerHTML = `<div class="aeg-empty"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    try {
        const s = await _aegOverview();
        if (!s) {
            box.innerHTML = `<div class="aeg-empty"><img class="art art-block" src="/static/art/aegis.svg" width="72" height="72" alt=""><p>${t('aeg_no_sensor')}</p></div>`;
            return;
        }
        if (tab === 'overview') await _aegRenderOverview(box, s);
        else if (tab === 'alerts') await _aegRenderAlerts(box);
        else if (tab === 'devices') await _aegRenderDevices(box);
        else if (tab === 'hw') await _aegRenderHw(box, s);
        else if (tab === 'tools') await _aegRenderTools(box, s);
        else if (tab === 'blocks') await _aegRenderBlocks(box);
        else if (tab === 'sensor') await _aegRenderSensor(box, s);
    } catch (e) {
        if (!quiet) box.innerHTML = `<div class="aeg-empty" style="color:var(--error);">${_aegE(t('aeg_load_error'))}: ${_aegE(e.message)}</div>`;
    }
}

// ── charts ───────────────────────────────────────────────────────────────

function _aegChart(id, cfg) {
    if (_aegCharts[id]) { try { _aegCharts[id].destroy(); } catch (e) {} }
    const el = document.getElementById(id);
    if (!el || !window.Chart) return;
    const muted = _aegCss('--text-muted', '#888'), grid = _aegCss('--border', '#333');
    cfg.options = Object.assign({
        animation: false, responsive: true, maintainAspectRatio: false,
        interaction: {mode: 'index', intersect: false},
        plugins: {legend: {labels: {color: muted, boxWidth: 12, font: {size: 11}}}},
    }, cfg.options || {});
    cfg.options.scales = cfg.options.scales || {};
    ['x', 'y'].forEach(k => {
        cfg.options.scales[k] = Object.assign({ticks: {color: muted, font: {size: 10}, maxTicksLimit: k === 'x' ? 8 : 5}, grid: {color: grid}}, cfg.options.scales[k] || {});
    });
    _aegCharts[id] = new Chart(el, cfg);
}

function _aegLabel(ts) {
    const d = new Date(ts);
    return d.toLocaleTimeString(currentLang === 'en' ? 'en-GB' : 'cs-CZ', {hour: '2-digit', minute: '2-digit'}) +
        (_aegHours() > 24 ? ' ' + d.getDate() + '.' + (d.getMonth() + 1) + '.' : '');
}

async function _aegSeries() {
    const r = await fetch(`/api/aegis/series?host=${encodeURIComponent(_aegHost)}&hours=${Math.min(_aegHours(), 168)}`);
    return r.ok ? ((await r.json()).points || []) : [];
}

// ── Overview and traffic ─────────────────────────────────────────────────

async function _aegRenderOverview(box, s) {
    const pts = await _aegSeries();
    const st = s.status || {}, su = s.suricata || {}, a = _aegData.alerts;
    const up = st.uplink_port || '';
    const last = pts.length ? pts[pts.length - 1] : null;
    const down = last && up && last.ports[up] ? last.ports[up].rx : null;
    const uplink = last && up && last.ports[up] ? last.ports[up].tx : null;
    const dropPct = su.packets ? (100 * (su.drops || 0) / su.packets) : 0;
    const bs = (a && a.by_severity) || {};
    const suriOk = st.suricata === 'active';

    let tiles = `
        <div class="aeg-tile ${s.online ? 'ok' : 'bad'}"><small>${t('aeg_sensor')}</small><b>${s.online ? t('aeg_online') : t('aeg_offline')}</b><span>${t('aeg_last_report')}: ${_aegE(_aegRel(s.last_seen))}</span></div>
        <div class="aeg-tile ${suriOk ? 'ok' : 'bad'}"><small>Suricata</small><b>${suriOk ? t('aeg_running') : _aegE(st.suricata || '—')}</b><span>${_aegE(st.suricata_version || '')}${su.uptime != null ? ' · ' + _aegDur(su.uptime) : ''}</span></div>
        <div class="aeg-tile"><small>${t('aeg_download')}</small><b>${_aegBits(down)}</b><span>${t('aeg_upload')}: ${_aegBits(uplink)}</span></div>
        <div class="aeg-tile ${dropPct > 1 ? 'warn' : ''}"><small>${t('aeg_packets')}</small><b>${_aegNum(su.packets)}</b><span>${t('aeg_drops')}: ${_aegNum(su.drops)} (${_aegDec(dropPct, dropPct && dropPct < 0.01 ? 3 : 2)} %)</span></div>
        <div class="aeg-tile"><small>${t('aeg_flows_active')}</small><b>${_aegNum(su.flows_active)}</b><span>${t('aeg_rules')}: ${_aegNum(su.rules_loaded)}${su.rules_failed ? ' / ' + t('aeg_failed') + ' ' + _aegNum(su.rules_failed) : ''}</span></div>`;
    if (a) {
        const severe = (bs['1'] || 0) + (bs['2'] || 0);
        tiles += `<button type="button" class="aeg-tile ${bs['1'] ? 'bad' : (severe ? 'warn' : 'ok')}" onclick="_aegTab('alerts')"><small>${t('aeg_alerts_period')}</small><b>${_aegNum(a.total)}</b><span>${_aegSev(1)} ${bs['1'] || 0} &nbsp;${_aegSev(2)} ${bs['2'] || 0} &nbsp;${_aegSev(3)} ${bs['3'] || 0}${a.suppressed ? ' · ' + t('aeg_muted_n', {n: a.suppressed}) : ''}</span></button>
            <button type="button" class="aeg-tile" onclick="_aegTab('devices')"><small>${t('aeg_devices_today')}</small><b>${_aegNum(_aegData.devices)}</b><span>${t('aeg_open_list')}</span></button>`;
    }

    let html = `<div class="aeg-tiles">${tiles}</div>${_aegLosses(s.losses)}
        <div class="aeg-card"><h4><i class="fa-solid fa-chart-area"></i> ${t('aeg_traffic')}${up ? ` <span class="aeg-muted">(${t('aeg_uplink')}: ${_aegE(up)})</span>` : ''}</h4><div class="aeg-chart"><canvas id="aeg-ch-traffic"></canvas></div></div>`;
    if (a) {
        html += `<div class="aeg-two">
            <div class="aeg-card"><h4><i class="fa-solid fa-chart-column"></i> ${t('aeg_alerts_hourly')}</h4><div class="aeg-chart small"><canvas id="aeg-ch-alerts"></canvas></div></div>
            <div class="aeg-card"><h4><i class="fa-solid fa-wave-square"></i> ${t('aeg_packets_rate')}</h4><div class="aeg-chart small"><canvas id="aeg-ch-pkts"></canvas></div></div>
        </div>
        <div class="aeg-two">
            <div class="aeg-card"><h4><i class="fa-solid fa-list-ol"></i> ${t('aeg_top_sigs')}</h4>${_aegTopSigs(a.top_signatures)}</div>
            <div class="aeg-card"><h4><i class="fa-solid fa-location-crosshairs"></i> ${t('aeg_top_sources')}</h4>${_aegTopSrc(a.top_sources)}</div>
        </div>`;
    }
    box.innerHTML = html;

    const labels = pts.map(p => _aegLabel(p.ts));
    const acc = _aegCss('--accent', '#0078d4'), warn = _aegCss('--warning', '#f0ad4e'), err = _aegCss('--error', '#dc3545'), ok = _aegCss('--success', '#28a745');
    const ds = [];
    if (up) {
        ds.push({label: t('aeg_download'), data: pts.map(p => p.ports[up] ? p.ports[up].rx * 8 / 1e6 : null), borderColor: acc, backgroundColor: acc + '22', fill: true, borderWidth: 1.5, pointRadius: 0});
        ds.push({label: t('aeg_upload'), data: pts.map(p => p.ports[up] ? p.ports[up].tx * 8 / 1e6 : null), borderColor: warn, borderWidth: 1.5, pointRadius: 0});
    } else {
        const names = Object.keys((last && last.ports) || {}).filter(n => n !== 'br0');
        const pal = [acc, warn, ok, err];
        names.forEach((n, i) => ds.push({label: n + ' rx', data: pts.map(p => p.ports[n] ? p.ports[n].rx * 8 / 1e6 : null), borderColor: pal[i % 4], borderWidth: 1.5, pointRadius: 0}));
    }
    _aegChart('aeg-ch-traffic', {type: 'line', data: {labels, datasets: ds},
        options: {scales: {y: {beginAtZero: true, title: {display: true, text: 'Mb/s', color: _aegCss('--text-muted', '#888'), font: {size: 10}}}}}});
    if (a) {
        _aegChart('aeg-ch-alerts', {type: 'bar', data: {
            labels: (a.hourly || []).map(h => h.hour.slice(11, 13) + ':00'),
            datasets: [{label: t('aeg_alerts'), data: (a.hourly || []).map(h => h.count), backgroundColor: warn}]},
            options: {plugins: {legend: {display: false}}, scales: {y: {beginAtZero: true}}}});
        _aegChart('aeg-ch-pkts', {type: 'line', data: {labels, datasets: [
            {label: t('aeg_packets_min'), data: pts.map(p => p.packets), borderColor: acc, borderWidth: 1.5, pointRadius: 0},
            {label: t('aeg_drops'), data: pts.map(p => p.drops), borderColor: err, borderWidth: 1.5, pointRadius: 0}]},
            options: {scales: {y: {beginAtZero: true}}}});
    }
}

// What the sensor or the size limit of a report left out: without it a flood looks like a quiet network.
function _aegLosses(l) {
    if (!l || !Object.keys(l).length) return '';
    const rows = [['alerts_dropped', 'aeg_lost_alerts'], ['flows_dropped', 'aeg_lost_flows'], ['names_dropped', 'aeg_lost_names'], ['truncated_reports', 'aeg_lost_truncated']]
        .filter(([k]) => l[k]).map(([k, label]) => `<span>${t(label)}</span><span>${_aegNum(l[k])}${k === 'flows_dropped' && l.flows_dropped_bytes ? ' (' + _aegBytes(l.flows_dropped_bytes) + ')' : ''}</span>`);
    const odd = Object.entries(l.anomalies || {}).map(([k, v]) => `${_aegE(k)} ${_aegNum(v)}×`).join(', ');
    if (odd) rows.push(`<span>${t('aeg_anomalies')}</span><span class="aeg-mono">${odd}</span>`);
    return `<div class="aeg-card"><h4><i class="fa-solid fa-triangle-exclamation" style="color:var(--warning);"></i> ${t('aeg_lost_title')}</h4><div class="aeg-kv">${rows.join('')}</div></div>`;
}

function _aegTopSigs(list) {
    if (!list || !list.length) return `<div class="aeg-muted" style="font-size:.85em;">${t('aeg_none')}</div>`;
    return `<table class="aeg-t"><tbody>${list.map(r => `
        <tr class="click" onclick="_aegAlertsBySid(${Number(r.sid)})"><td>${_aegSev(r.severity)}</td>
        <td>${_aegE(r.signature)}<div class="aeg-muted" style="font-size:.85em;">${_aegE(_aegCat(r.category))}</div></td>
        <td class="num">${_aegNum(r.count)}</td></tr>`).join('')}</tbody></table>`;
}

function _aegTopSrc(list) {
    if (!list || !list.length) return `<div class="aeg-muted" style="font-size:.85em;">${t('aeg_none')}</div>`;
    const max = Math.max(...list.map(r => r.count));
    return `<table class="aeg-t"><tbody>${list.map(r => `
        <tr><td>${_aegIpLabel(r.ip)}</td><td style="width:40%;"><div class="aeg-bar"><i style="width:${Math.round(100 * r.count / max)}%"></i></div></td>
        <td class="num">${_aegNum(r.count)}</td></tr>`).join('')}</tbody></table>`;
}

// ── IDS alerts ───────────────────────────────────────────────────────────

let _aegAF = {q: '', severity: '', group: true, suppressed: false, sid: '', ip: ''};

function _aegAlertsBySid(sid) {
    _aegAF = Object.assign(_aegAF, {sid: String(sid), group: false, q: '', ip: ''});
    _aegAlertsCache = null;
    _aegTab('alerts');
}

function _aegAlertsByIp(ip) {
    _aegAF = Object.assign(_aegAF, {ip: ip, sid: '', group: false, q: ''});
    _aegAlertsCache = null;
    _aegTab('alerts');
}

function _aegAFSet(k, v) {
    _aegAF[k] = v;
    _aegAlertsCache = null;
    _aegLoad('alerts');
}

async function _aegRenderAlerts(box) {
    if (!box.querySelector('#aeg-alert-list')) {
        box.innerHTML = `
        <div class="aeg-filters">
            <input class="aeg-in" id="aeg-af-q" placeholder="${_aegE(t('aeg_filter_ph'))}" style="width:220px;" onkeydown="if(event.key==='Enter')_aegAFSet('q', this.value)">
            <select class="aeg-sel" id="aeg-af-sev" onchange="_aegAFSet('severity', this.value)">
                <option value="">${t('aeg_sev_all')}</option><option value="1">${t('aeg_sev_1')}</option><option value="2">${t('aeg_sev_12')}</option>
            </select>
            <label><input type="checkbox" id="aeg-af-group" onchange="_aegAFSet('group', this.checked)"> ${t('aeg_group_sig')}</label>
            <label><input type="checkbox" id="aeg-af-sup" onchange="_aegAFSet('suppressed', this.checked)"> ${t('aeg_show_muted')}</label>
            <span id="aeg-af-chips"></span>
            <span id="aeg-af-count" class="aeg-muted" style="margin-left:auto; font-size:.82em;"></span>
        </div>
        <div class="aeg-split"><div class="aeg-card" style="padding:6px;" id="aeg-alert-list"></div><div class="aeg-detail" id="aeg-alert-detail"></div></div>`;
    }
    document.getElementById('aeg-af-q').value = _aegAF.q;
    document.getElementById('aeg-af-sev').value = _aegAF.severity;
    document.getElementById('aeg-af-group').checked = _aegAF.group;
    document.getElementById('aeg-af-sup').checked = _aegAF.suppressed;
    const chips = [];
    if (_aegAF.sid) chips.push(`<span class="aeg-pill">SID ${_aegE(_aegAF.sid)} <i class="fa-solid fa-xmark" style="cursor:pointer" onclick="_aegAFSet('sid','')"></i></span>`);
    if (_aegAF.ip) chips.push(`<span class="aeg-pill">IP ${_aegE(_aegAF.ip)} <i class="fa-solid fa-xmark" style="cursor:pointer" onclick="_aegAFSet('ip','')"></i></span>`);
    document.getElementById('aeg-af-chips').innerHTML = chips.join(' ');

    const p = new URLSearchParams({hours: _aegHours(), limit: 200, q: _aegAF.q, severity: _aegAF.severity,
        group: _aegAF.group ? 1 : 0, suppressed: _aegAF.suppressed ? 1 : 0, sid: _aegAF.sid, ip: _aegAF.ip});
    const r = await fetch('/api/aegis/alerts?' + p);
    const list = document.getElementById('aeg-alert-list');
    if (r.status === 403) { list.innerHTML = `<div class="aeg-empty">${t('aeg_admin_only')}</div>`; return; }
    const d = await r.json();
    _aegAlertsCache = d;
    document.getElementById('aeg-af-count').textContent = t('aeg_shown_of', {n: d.items.length, total: d.total});
    if (!d.items.length) { list.innerHTML = `<div class="aeg-empty">${t('aeg_no_alerts')}</div>`; return; }
    if (_aegAF.group) {
        list.innerHTML = `<table class="aeg-t"><thead><tr><th></th><th>${t('aeg_signature')}</th><th class="num">${t('aeg_count')}</th><th class="num aeg-hide-m">${t('aeg_sources')}</th><th class="num">${t('aeg_last')}</th></tr></thead><tbody>
        ${d.items.map(r => `<tr class="click ${_aegAlertSel === r.last_id ? 'sel' : ''}" onclick="_aegAlertDetail(${Number(r.last_id)}, this)">
            <td>${_aegSev(r.severity)}</td>
            <td>${_aegE(r.signature)} ${r.suppressed ? `<span class="aeg-pill mut">${t('aeg_muted')}</span>` : ''}<div class="aeg-muted" style="font-size:.85em;">${_aegE(_aegCat(r.category))} · SID ${_aegE(r.sid)}</div></td>
            <td class="num"><span class="aeg-link" onclick="event.stopPropagation(); _aegAlertsBySid(${Number(r.sid)})">${_aegNum(r.count)}</span></td>
            <td class="num aeg-hide-m">${_aegNum(r.sources)}</td>
            <td class="num" title="${_aegE(_aegTime(r.last))}">${_aegE(_aegRel(r.last))}</td></tr>`).join('')}</tbody></table>`;
    } else {
        list.innerHTML = `<table class="aeg-t"><thead><tr><th>${t('aeg_time')}</th><th></th><th>${t('aeg_signature')}</th><th class="aeg-hide-m">${t('aeg_src_dst')}</th></tr></thead><tbody>
        ${d.items.map(r => `<tr class="click ${_aegAlertSel === r.id ? 'sel' : ''}" onclick="_aegAlertDetail(${Number(r.id)}, this)">
            <td class="aeg-mono" style="white-space:nowrap;">${_aegE(_aegTime(r.ts))}</td>
            <td>${_aegSev(r.severity)}</td>
            <td>${_aegE(r.signature)} ${r.suppressed ? `<span class="aeg-pill mut">${t('aeg_muted')}</span>` : ''}</td>
            <td class="aeg-mono aeg-hide-m" style="white-space:nowrap;">${_aegE(r.src_ip)}${r.src_port ? ':' + r.src_port : ''} → ${_aegE(r.dest_ip)}${r.dest_port ? ':' + r.dest_port : ''}</td></tr>`).join('')}</tbody></table>`;
    }
    if (_aegAlertSel) _aegAlertDetail(_aegAlertSel, null, true);
}

let _aegAlertSeq = 0;

async function _aegAlertDetail(id, row, keep) {
    const seq = ++_aegAlertSeq;
    _aegAlertSel = id;
    if (row) {
        document.querySelectorAll('#aeg-alert-list tr.sel').forEach(r => r.classList.remove('sel'));
        row.classList.add('sel');
    }
    const box = document.getElementById('aeg-alert-detail');
    if (!box) return;
    if (!keep) box.innerHTML = `<div class="aeg-card aeg-empty"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    const r = await fetch('/api/aegis/alerts/' + id);
    if (seq !== _aegAlertSeq) return;
    if (!r.ok) { box.innerHTML = ''; _aegCurAlert = null; return; }
    const a = await r.json();
    if (seq !== _aegAlertSeq) return;        // a newer choice was made meanwhile: "Mute" would act on the wrong alert
    _aegCurAlert = a;
    const d = a.data || {};
    const extra = [];
    if (d.dns && (d.dns.rrname || d.dns.query)) extra.push(['DNS', d.dns.rrname || JSON.stringify(d.dns.query)]);
    if (d.tls && d.tls.sni) extra.push(['TLS SNI', d.tls.sni]);
    if (d.http && (d.http.hostname || d.http.url)) extra.push(['HTTP', (d.http.hostname || '') + (d.http.url || '')]);
    if (d.metadata) Object.keys(d.metadata).slice(0, 6).forEach(k => extra.push([k, [].concat(d.metadata[k]).join(', ')]));
    const prevAi = box.querySelector('.aeg-ai');
    box.innerHTML = `<div class="aeg-card">
        <h4>${_aegSev(a.severity)} <span style="color:var(--text-main);">${_aegE(a.signature)}</span></h4>
        <div class="aeg-kv">
            <span>${t('aeg_time')}</span><span>${_aegE(_aegTime(a.ts))}</span>
            <span>${t('aeg_category')}</span><span>${_aegE(_aegCat(a.category))}</span>
            <span>SID</span><span class="aeg-mono">${_aegE(a.gid)}:${_aegE(a.sid)}:${_aegE(a.rev)} · ${t('aeg_sid_total', {n: _aegNum(a.sid_count)})}</span>
            <span>${t('aeg_source')}</span><span>${_aegIpLabel(a.src_ip, a.src_info)}${a.src_port ? ' <span class="aeg-mono">:' + a.src_port + '</span>' : ''}${a.src_mac ? ' <span class="aeg-muted aeg-mono">' + _aegE(a.src_mac) + '</span>' : ''}</span>
            <span>${t('aeg_target')}</span><span>${_aegIpLabel(a.dest_ip, a.dest_info)}${a.dest_port ? ' <span class="aeg-mono">:' + a.dest_port + '</span>' : ''}${a.dest_mac ? ' <span class="aeg-muted aeg-mono">' + _aegE(a.dest_mac) + '</span>' : ''}</span>
            <span>${t('aeg_protocol')}</span><span>${_aegE(a.proto)}${a.app_proto ? ' / ' + _aegE(a.app_proto) : ''}</span>
            ${extra.map(([k, v]) => `<span>${_aegE(k)}</span><span class="aeg-mono">${_aegE(v)}</span>`).join('')}
        </div>
        <div class="aeg-btns">
            <button onclick="_aegExplain(${Number(a.id)})"><i class="fa-solid fa-wand-magic-sparkles"></i> ${t('aeg_ai_explain')}</button>
            ${a.suppressed ? '' : `<button onclick="_aegSuppress(false)"><i class="fa-solid fa-volume-xmark"></i> ${t('aeg_mute_sig')}</button>
            <button onclick="_aegSuppress(true)"><i class="fa-solid fa-filter-circle-xmark"></i> ${t('aeg_mute_src')}</button>`}
            <button onclick="_aegAlertsByIp(${_aegJs(a.src_ip)})"><i class="fa-solid fa-magnifying-glass"></i> ${t('aeg_all_from_src')}</button>
            <button onclick="_aegLookup(${_aegJs(a.dest_ip)})"><i class="fa-solid fa-crosshairs"></i> ${t('aeg_lookup_target')}</button>
            ${a.block_ip ? `<button onclick="_aegBlock(${_aegJs(a.block_ip)}, ${_aegJs(a.signature || '')}, ${Number(a.sid) || 'null'})" style="color:var(--error);"><i class="fa-solid fa-ban"></i> ${_aegE(t('aeg_blk_btn', {ip: a.block_ip}))}</button>` : ''}
        </div>
        <div id="aeg-ai-box"></div>
    </div>`;
    if (keep && prevAi) document.getElementById('aeg-ai-box').appendChild(prevAi);
}

async function _aegExplain(id) {
    const box = document.getElementById('aeg-ai-box');
    if (!box) return;
    box.innerHTML = `<div class="aeg-ai"><i class="fa-solid fa-spinner fa-spin"></i> ${t('aeg_ai_wait')}</div>`;
    try {
        const r = await fetch(`/api/aegis/alerts/${id}/explain`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({lang: currentLang})});
        const d = await r.json();
        // The answer is escaped on the server (html.escape) — it is inserted as text.
        const div = document.createElement('div');
        div.className = 'aeg-ai';
        const tmp = document.createElement('textarea');
        tmp.innerHTML = d.reply || d.error || '—';
        div.textContent = tmp.value;
        box.innerHTML = '';
        box.appendChild(div);
    } catch (e) {
        box.innerHTML = `<div class="aeg-ai" style="border-color:var(--error);">${_aegE(e.message)}</div>`;
    }
}

async function _aegSuppress(perSource) {
    const a = _aegCurAlert;
    if (!a) return;
    const sid = a.sid, ip = perSource ? a.src_ip : '', sig = a.signature;
    const what = ip ? t('aeg_mute_confirm_ip', {sig: sig, ip: ip}) : t('aeg_mute_confirm', {sig: sig});
    const note = await _uiPrompt(what + '\n\n' + t('aeg_mute_note'), '', {okText: t('dlg_mute')});
    if (note === null) return;
    const r = await fetch('/api/aegis/suppress', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({sid, ip, note})});
    if (r.ok) {
        showToast(t('aeg_muted_ok'), 'success');
        _aegAlertsCache = null;
        _aegLoad('alerts');
    } else {
        showToast(t('aeg_action_failed'), 'error');
    }
}

// ── Devices ──────────────────────────────────────────────────────────────

let _aegDevQ = '';

async function _aegRenderDevices(box) {
    if (!box.querySelector('#aeg-dev-list')) {
        box.innerHTML = `
        <div class="aeg-filters">
            <input class="aeg-in" id="aeg-dev-q" placeholder="${_aegE(t('aeg_dev_filter_ph'))}" style="width:220px;" oninput="_aegDevQ=this.value; _aegDevRender()">
            <select class="aeg-sel" id="aeg-dev-days" onchange="_aegDevCache=null; _aegLoad('devices')">
                <option value="1">${t('aeg_today')}</option><option value="7">${t('aeg_7days')}</option>
            </select>
            <span id="aeg-dev-count" class="aeg-muted" style="margin-left:auto; font-size:.82em;"></span>
        </div>
        <div class="aeg-split"><div class="aeg-card" style="padding:6px;" id="aeg-dev-list"></div><div class="aeg-detail" id="aeg-dev-detail"></div></div>`;
    }
    const days = document.getElementById('aeg-dev-days').value;
    const r = await fetch('/api/aegis/devices?days=' + days);
    if (r.status === 403) { document.getElementById('aeg-dev-list').innerHTML = `<div class="aeg-empty">${t('aeg_admin_only')}</div>`; return; }
    _aegDevCache = (await r.json()).devices || [];
    _aegDevRender();
    if (_aegDevSel) _aegDevDetail(_aegDevSel, null, true);
}

function _aegDevRender() {
    const list = document.getElementById('aeg-dev-list');
    if (!list || !_aegDevCache) return;
    const q = _aegDevQ.trim().toLowerCase();
    const rows = _aegDevCache.filter(d => !q || [d.ip, d.mac, d.info && d.info.ptr].some(v => v && String(v).toLowerCase().includes(q)));
    document.getElementById('aeg-dev-count').textContent = t('aeg_shown_of', {n: rows.length, total: _aegDevCache.length});
    if (!rows.length) { list.innerHTML = `<div class="aeg-empty">${t('aeg_none')}</div>`; return; }
    const max = Math.max(...rows.map(d => d.bytes_out + d.bytes_in), 1);
    list.innerHTML = `<table class="aeg-t"><thead><tr><th>${t('aeg_device')}</th><th class="num">${t('aeg_out')}</th><th class="num">${t('aeg_in')}</th><th class="aeg-hide-m" style="width:18%;"></th><th class="num aeg-hide-m">${t('aeg_peers')}</th><th class="num">${t('aeg_alerts')}</th><th class="num aeg-hide-m">${t('aeg_last')}</th></tr></thead><tbody>
    ${rows.map(d => `<tr class="click ${_aegDevSel === d.ip ? 'sel' : ''}" onclick="_aegDevDetail(${_aegJs(d.ip)}, this)">
        <td><span class="aeg-mono">${_aegE(d.ip)}</span> ${d.new ? `<span class="aeg-pill new">${t('aeg_new')}</span>` : ''}
            <div class="aeg-muted" style="font-size:.85em;">${_aegE((d.info && d.info.ptr) || '')}${d.mac ? ' <span class="aeg-mono">' + _aegE(d.mac) + '</span>' : ''}</div></td>
        <td class="num">${_aegBytes(d.bytes_out)}</td><td class="num">${_aegBytes(d.bytes_in)}</td>
        <td class="aeg-hide-m"><div class="aeg-bar"><i style="width:${Math.max(1, Math.round(100 * (d.bytes_out + d.bytes_in) / max))}%"></i></div></td>
        <td class="num aeg-hide-m">${_aegNum(d.peers)}</td>
        <td class="num">${d.alerts ? `<span class="aeg-link" style="color:var(--warning);" onclick="event.stopPropagation(); _aegAlertsByIp(${_aegJs(d.ip)})">${_aegNum(d.alerts)}</span>` : '<span class="aeg-muted">0</span>'}</td>
        <td class="num aeg-hide-m" title="${_aegE(_aegTime(d.last_seen))}">${_aegE(_aegRel(d.last_seen))}</td></tr>`).join('')}</tbody></table>`;
}

async function _aegDevDetail(ip, row, keep) {
    _aegDevSel = ip;
    if (row) {
        document.querySelectorAll('#aeg-dev-list tr.sel').forEach(r => r.classList.remove('sel'));
        row.classList.add('sel');
    }
    const box = document.getElementById('aeg-dev-detail');
    if (!box) return;
    if (!keep) box.innerHTML = `<div class="aeg-card aeg-empty"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    const days = (document.getElementById('aeg-dev-days') || {}).value || 1;
    const r = await fetch(`/api/aegis/devices/${encodeURIComponent(ip)}?days=${days}`);
    if (!r.ok) { box.innerHTML = ''; return; }
    const d = await r.json();
    const names = {dns: [], tls: [], http: []};
    (d.names || []).forEach(n => (names[n.kind] || (names[n.kind] = [])).push(n));
    const nameList = (arr) => arr.length ? arr.slice(0, 25).map(n => `<div style="display:flex; gap:8px;"><span class="aeg-link aeg-mono" style="flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis;" onclick="_aegLookup(${_aegJs(n.name)})">${_aegE(n.name)}</span><span class="aeg-muted">${_aegNum(n.n)}</span></div>`).join('') : `<span class="aeg-muted">—</span>`;
    box.innerHTML = `<div class="aeg-card">
        <h4><i class="fa-solid fa-laptop"></i> <span class="aeg-mono" style="color:var(--text-main);">${_aegE(d.ip)}</span>
            <span class="aeg-right"><button onclick="_aegLookup(${_aegJs(d.ip)})" style="font-size:.8em; padding:3px 8px;"><i class="fa-solid fa-magnifying-glass"></i> ${t('aeg_lookup')}</button></span></h4>
        <div class="aeg-kv">
            <span>${t('aeg_name')}</span><span>${_aegE((d.info && d.info.ptr) || '—')}</span>
            <span>MAC</span><span class="aeg-mono">${_aegE(d.mac || '—')}</span>
            <span>${t('aeg_first_seen')}</span><span>${_aegE(_aegTime(d.first_seen))}</span>
            <span>${t('aeg_last')}</span><span>${_aegE(_aegTime(d.last_seen))}</span>
        </div>
        <h4 style="margin-top:14px;"><i class="fa-solid fa-arrow-right-arrow-left"></i> ${t('aeg_top_peers')}</h4>
        ${d.peers.length ? `<table class="aeg-t"><thead><tr><th>${t('aeg_peer')}</th><th>${t('aeg_service')}</th><th class="num">${t('aeg_out')}</th><th class="num">${t('aeg_in')}</th></tr></thead><tbody>
        ${d.peers.slice(0, 20).map(p => `<tr><td>${_aegIpLabel(p.peer, p.info)}</td><td class="aeg-mono">${_aegE(p.app || p.proto)}${p.port ? ':' + p.port : ''}</td><td class="num">${_aegBytes(p.bytes_out)}</td><td class="num">${_aegBytes(p.bytes_in)}</td></tr>`).join('')}</tbody></table>` : `<div class="aeg-muted">—</div>`}
        <div class="aeg-two" style="margin-top:14px; font-size:.84em;">
            <div><h4><i class="fa-solid fa-globe"></i> DNS</h4>${nameList(names.dns)}</div>
            <div><h4><i class="fa-solid fa-lock"></i> TLS / HTTP</h4>${nameList(names.tls.concat(names.http))}</div>
        </div>
    </div>`;
}

// ── HW and NPU ───────────────────────────────────────────────────────────

async function _aegRenderHw(box, s) {
    const pts = await _aegSeries();
    const hw = s.hw || {}, st = s.status || {}, mem = hw.mem || {}, disk = hw.disk || {}, npu = hw.npu || {};
    const temps = hw.temps || {};
    const tmax = Object.values(temps).length ? Math.max(...Object.values(temps)) : null;
    const memUsed = mem.total ? (mem.total - (mem.available || 0)) : null;
    const memPct = mem.total ? Math.round(100 * memUsed / mem.total) : 0;
    const swapUsed = mem.swap_total ? mem.swap_total - (mem.swap_free || 0) : 0;
    const diskPct = disk.total ? Math.round(100 * (disk.total - disk.free) / disk.total) : 0;
    const bar = (pct, cls) => `<div class="aeg-bar ${pct > 90 ? 'bad' : (pct > 75 ? 'warn' : '')} ${cls || ''}"><i style="width:${Math.min(100, pct)}%"></i></div>`;
    const cpu = hw.cpu || [];
    const ports = s.ports || {};
    box.innerHTML = `
    <div class="aeg-tiles">
        <div class="aeg-tile ${tmax > 80 ? 'bad' : (tmax > 70 ? 'warn' : 'ok')}"><small>${t('aeg_temp')}</small><b>${tmax != null ? _aegDec(tmax, 1) + ' °C' : '—'}</b><span>${Object.entries(temps).map(([k, v]) => _aegE(k.replace('-thermal', '')) + ' ' + _aegDec(v, 1) + '°').join(' · ')}</span></div>
        <div class="aeg-tile ${memPct > 90 ? 'bad' : (memPct > 80 ? 'warn' : '')}"><small>${t('aeg_memory')}</small><b>${memPct} %</b><span>${_aegBytes(memUsed)} / ${_aegBytes(mem.total)}${swapUsed ? ' · swap ' + _aegBytes(swapUsed) : ''}</span>${bar(memPct)}</div>
        <div class="aeg-tile"><small>${t('aeg_suricata_mem')}</small><b>${_aegBytes(st.suricata_rss)}</b><span>${mem.total && st.suricata_rss ? Math.round(100 * st.suricata_rss / mem.total) + ' % RAM' : ''}</span></div>
        <div class="aeg-tile"><small>${t('aeg_load')}</small><b>${hw.load1 != null ? _aegDec(hw.load1, 2) : '—'}</b><span>${t('aeg_uptime')}: ${_aegDur(st.uptime)}</span></div>
        <div class="aeg-tile"><small>NPU</small><b>${npu.load != null ? _aegE(npu.load) + ' %' : '—'}</b><span>${npu.freq_mhz ? _aegE(npu.freq_mhz) + ' MHz' : t('aeg_npu_idle')}</span></div>
        <div class="aeg-tile ${diskPct > 90 ? 'bad' : ''}"><small>${t('aeg_disk')}</small><b>${diskPct} %</b><span>${_aegBytes(disk.free)} ${t('aeg_free')}</span>${bar(diskPct)}</div>
    </div>
    <div class="aeg-two">
        <div class="aeg-card"><h4><i class="fa-solid fa-microchip"></i> ${t('aeg_cpu_cores')}</h4>
            <div class="aeg-cores">${cpu.map((v, i) => `<div><span>CPU ${i} · <b>${Math.round(v)} %</b></span>${bar(v)}</div>`).join('') || '—'}</div>
            <div class="aeg-muted" style="font-size:.78em; margin-top:8px;">${t('aeg_cpu_hint')}</div>
        </div>
        <div class="aeg-card"><h4><i class="fa-solid fa-ethernet"></i> ${t('aeg_ports')}</h4>
            ${Object.entries(ports).map(([n, p]) => `<div class="aeg-port"><span class="dot ${p.up ? 'up' : ''}"></span><b class="aeg-mono" style="min-width:70px;">${_aegE(n)}</b>
                <span>${p.speed ? _aegE(p.speed) + ' Mb/s' : (p.up ? '' : t('aeg_down'))}</span>
                <span class="aeg-muted" style="margin-left:auto;">rx ${_aegBytes(p.rx_bytes)} · tx ${_aegBytes(p.tx_bytes)}${p.rx_dropped ? ' · drop ' + _aegNum(p.rx_dropped) : ''}${p.rx_errors ? ' · err ' + _aegNum(p.rx_errors) : ''}</span></div>`).join('')}
        </div>
    </div>
    <div class="aeg-two">
        <div class="aeg-card"><h4><i class="fa-solid fa-chart-line"></i> ${t('aeg_cpu_hist')}</h4><div class="aeg-chart small"><canvas id="aeg-ch-cpu"></canvas></div></div>
        <div class="aeg-card"><h4><i class="fa-solid fa-temperature-half"></i> ${t('aeg_temp_mem_hist')}</h4><div class="aeg-chart small"><canvas id="aeg-ch-temp"></canvas></div></div>
    </div>`;
    const labels = pts.map(p => _aegLabel(p.ts));
    const acc = _aegCss('--accent', '#0078d4'), warn = _aegCss('--warning', '#f0ad4e'), err = _aegCss('--error', '#dc3545'), ok = _aegCss('--success', '#28a745');
    const pal = [acc, warn, ok, err];
    const ncpu = Math.max(0, ...pts.map(p => (p.cpu || []).length));
    _aegChart('aeg-ch-cpu', {type: 'line', data: {labels, datasets: Array.from({length: ncpu}, (_, i) => (
        {label: 'CPU ' + i, data: pts.map(p => (p.cpu || [])[i]), borderColor: pal[i % 4], borderWidth: 1.2, pointRadius: 0}))},
        options: {scales: {y: {min: 0, max: 100}}}});
    const tk = Object.keys(temps)[0];
    _aegChart('aeg-ch-temp', {type: 'line', data: {labels, datasets: [
        {label: t('aeg_temp') + ' °C', data: pts.map(p => (p.temps || {})[tk]), borderColor: err, borderWidth: 1.5, pointRadius: 0, yAxisID: 'y'},
        {label: t('aeg_mem_avail') + ' GB', data: pts.map(p => p.mem_avail != null ? +(p.mem_avail / 1073741824).toFixed(2) : null), borderColor: acc, borderWidth: 1.5, pointRadius: 0, yAxisID: 'y'}]},
        options: {scales: {y: {beginAtZero: true}}}});
}

// ── Tools ────────────────────────────────────────────────────────────────

async function _aegRenderTools(box, s) {
    if (!box.querySelector('#aeg-lookup-out')) {
        box.innerHTML = `
        <div class="aeg-card"><h4><i class="fa-solid fa-magnifying-glass"></i> ${t('aeg_lookup_title')}</h4>
            <div class="aeg-filters" style="margin:0;">
                <input class="aeg-in" id="aeg-lookup-q" placeholder="${_aegE(t('aeg_lookup_ph'))}" style="flex:1; min-width:200px;" onkeydown="if(event.key==='Enter')_aegLookup(this.value)">
                <button onclick="_aegLookup(document.getElementById('aeg-lookup-q').value)"><i class="fa-solid fa-magnifying-glass"></i> ${t('aeg_lookup')}</button>
            </div>
            <div id="aeg-lookup-out" style="margin-top:10px;"></div>
        </div>
        <div class="aeg-two">
            <div class="aeg-card"><h4><i class="fa-solid fa-scroll"></i> ${t('aeg_rules_title')}<span class="aeg-right"><button id="aeg-rules-btn" onclick="_aegRulesUpdate()" style="font-size:.8em; padding:4px 10px;"><i class="fa-solid fa-cloud-arrow-down"></i> ${t('aeg_rules_update')}</button></span></h4>
                <div id="aeg-rules-info"></div></div>
            <div class="aeg-card"><h4><i class="fa-solid fa-volume-xmark"></i> ${t('aeg_mutes_title')}</h4><div id="aeg-mutes"></div></div>
        </div>`;
    }
    const st = s.status || {}, su = s.suricata || {};
    const [cmds, mutes] = await Promise.all([
        fetch('/api/aegis/commands?host=' + encodeURIComponent(s.host)).then(r => r.ok ? r.json() : {items: []}),
        fetch('/api/aegis/suppress').then(r => r.ok ? r.json() : {items: []}),
    ]);
    document.getElementById('aeg-rules-info').innerHTML = `
        <div class="aeg-kv">
            <span>${t('aeg_rules_loaded')}</span><span>${_aegNum(su.rules_loaded)}${su.rules_failed ? ` <span style="color:var(--warning);">(${t('aeg_failed')} ${_aegNum(su.rules_failed)})</span>` : ''}</span>
            <span>${t('aeg_rules_file')}</span><span>${st.rules_mtime ? _aegE(_aegTime(new Date(st.rules_mtime * 1000).toISOString())) : '—'}</span>
            <span>${t('aeg_rules_sources')}</span><span class="aeg-mono">${_aegE((st.rule_sources || []).join(', ') || '—')}</span>
            <span>${t('aeg_state')}</span><span>${st.rules_updating ? '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('aeg_rules_running') : t('aeg_idle')}</span>
        </div>
        <div class="aeg-muted" style="font-size:.78em; margin:8px 0;">${t('aeg_rules_hint')}</div>
        ${(cmds.items || []).length ? `<table class="aeg-t"><tbody>${cmds.items.slice(0, 6).map(c => `<tr><td>${_aegE(_aegTime(c.created_at))}</td><td>${_aegE(c.created_by)}</td><td><span class="aeg-pill">${_aegE(t('aeg_cmd_' + c.status))}</span></td></tr>`).join('')}</tbody></table>` : ''}`;
    const btn = document.getElementById('aeg-rules-btn');
    if (btn) btn.disabled = !!st.rules_updating || (cmds.items || []).some(c => c.status === 'pending' || c.status === 'sent');
    const items = mutes.items || [];
    document.getElementById('aeg-mutes').innerHTML = items.length ? `<table class="aeg-t"><tbody>${items.map(m => `
        <tr><td>${_aegE(m.signature || 'SID ' + m.sid)}<div class="aeg-muted" style="font-size:.85em;">SID ${_aegE(m.sid)}${m.ip ? ' · IP ' + _aegE(m.ip) : ' · ' + t('aeg_all_ips')} · ${_aegE(m.created_by)}, ${_aegE(_aegRel(m.created_at))}${m.note ? ' · „' + _aegE(m.note) + '“' : ''}</div></td>
        <td class="num">${_aegNum(m.hits)}×</td>
        <td><i class="fa-solid fa-trash" style="cursor:pointer; color:var(--error);" title="${_aegE(t('aeg_unmute'))}" onclick="_aegUnmute(${Number(m.id)})"></i></td></tr>`).join('')}</tbody></table>`
        : `<div class="aeg-muted" style="font-size:.85em;">${t('aeg_no_mutes')}</div>`;
}

// ── Sensor settings (superadmin) ─────────────────────────────────────────

const _AEG_SET_LISTS = ['home_networks', 'never_block'];

async function _aegRenderSensor(box, s) {
    const url = '/api/aegis/sensors/' + encodeURIComponent(s.host) + '/settings';
    const r = await fetch(url);
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const d = await r.json();
    box.dataset.host = s.host;
    const sensors = (_aegData.sensors || []);
    box.innerHTML = `
        <div class="aeg-card"><h4><i class="fa-solid fa-sliders"></i> ${_aegE(t('aeg_set_title', {host: s.host}))}
            ${sensors.length > 1 ? `<span class="aeg-right"><select class="aeg-in" onchange="_aegHost=this.value; _aegLoad('sensor')">${sensors.map(x => `<option${x.host === s.host ? ' selected' : ''}>${_aegE(x.host)}</option>`).join('')}</select></span>` : ''}</h4>
            <div id="aeg-set-state"></div>
            <div class="aeg-muted" style="font-size:.82em; margin:6px 0 10px;">${_aegE(t('aeg_set_intro'))}</div>
            ${_AEG_SET_LISTS.map(k => `
            <label class="aeg-set"><b>${_aegE(t('aeg_set_' + k))}</b><span class="aeg-muted">${_aegE(t('aeg_set_' + k + '_hint'))}</span>
                <textarea class="aeg-in aeg-mono" id="aeg-set-${k}" rows="4" spellcheck="false">${_aegE((d.settings[k] || []).join('\n'))}</textarea>
                <span class="aeg-muted" id="aeg-set-local-${k}"></span></label>`).join('')}
            <label class="aeg-set"><b>${_aegE(t('aeg_set_interval'))}</b><span class="aeg-muted">${_aegE(t('aeg_set_interval_hint', {min: d.limits.interval_min, max: d.limits.interval_max}))}</span>
                <input class="aeg-in" type="number" id="aeg-set-interval" min="${Number(d.limits.interval_min)}" max="${Number(d.limits.interval_max)}" style="width:110px;" value="${_aegE(d.settings.interval || '')}">
                <span class="aeg-muted" id="aeg-set-local-interval"></span></label>
            <div class="aeg-filters" style="margin:10px 0 0;">
                <button onclick="_aegSaveSensor(false)"><i class="fa-solid fa-floppy-disk"></i> ${_aegE(t('aeg_set_save'))}</button>
                <button onclick="_aegSaveSensor(true)"><i class="fa-solid fa-rotate-left"></i> ${_aegE(t('aeg_set_reset'))}</button>
            </div>
        </div>`;
    _aegSensorState(d);
}

function _aegSensorState(d) {
    const box = document.getElementById('aeg-set-state');
    if (!box) return;
    const sn = d.sensor;
    let text, color = 'var(--warning)';
    if (!sn) text = t('aeg_set_old');
    else if (!sn.accepts) text = t(sn.why === 'unverified' ? 'aeg_set_unverified' : 'aeg_set_refuses');
    else if (!d.trusted) text = t('aeg_set_untrusted');
    else if (sn.error) { text = t('aeg_set_error', {e: sn.error}); color = 'var(--error)'; }
    else if (sn.rev !== d.rev) text = t('aeg_set_waiting');
    else { text = t(d.rev ? 'aeg_set_applied' : 'aeg_set_local_only'); color = 'var(--success)'; }
    const who = d.updated_at ? ' · ' + t('aeg_set_by', {who: d.updated_by || '—', when: _aegTime(d.updated_at)}) : '';
    box.innerHTML = `<div style="color:${color};">${_aegE(text)}<span class="aeg-muted">${_aegE(who)}</span></div>`;
    const local = (sn && sn.local) || {};
    [..._AEG_SET_LISTS, 'interval'].forEach(k => {
        const el = document.getElementById('aeg-set-local-' + k);
        const v = Array.isArray(local[k]) ? local[k].join(', ') : local[k];
        if (el) el.textContent = t('aeg_set_in_file', {v: v || '—'});
    });
}

async function _aegSaveSensor(reset) {
    const box = document.getElementById('aeg-panel-sensor');
    const host = box && box.dataset.host;
    if (!host) return;
    const body = {};
    if (!reset) {
        _AEG_SET_LISTS.forEach(k => {
            const v = document.getElementById('aeg-set-' + k).value.split(/[\s,;]+/).filter(Boolean);
            if (v.length) body[k] = v;
        });
        const n = document.getElementById('aeg-set-interval');
        if (n.validity.badInput) { showToast(t('aeg_set_err_interval'), 'error'); return; }
        if (n.value !== '') body.interval = Number(n.value);
    }
    if (!(await _uiConfirm(t(reset ? 'aeg_set_reset_confirm' : 'aeg_set_confirm', {host}), {okText: t(reset ? 'aeg_set_reset' : 'aeg_set_save')}))) return;
    const r = await fetch('/api/aegis/sensors/' + encodeURIComponent(host) + '/settings', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
        const known = ['invalid', 'too_wide', 'too_many', 'interval'].includes(d.error);
        showToast(known ? t('aeg_set_err_' + d.error, {key: d.key ? t('aeg_set_' + d.key) : '', v: d.value || ''}) : t('aeg_action_failed'), 'error');
        return;
    }
    showToast(t('aeg_set_saved'), 'success');
    _aegLoad('sensor');
}

// ── Blocking on the router ───────────────────────────────────────────────

let _aegBlkQ = '';
let _aegBlkData = null;

function _aegBlkDur(days) {
    return days ? t('aeg_blk_days_n', {n: days}) : t('aeg_blk_forever');
}

async function _aegRenderBlocks(box) {
    const r = await fetch('/api/aegis/blocks');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    _aegBlkData = await r.json();
    const st = _aegBlkData.settings || {};
    if (!box.querySelector('#aeg-blk-list')) {
        box.innerHTML = `
        <div class="aeg-card"><h4><i class="fa-solid fa-ban"></i> ${t('aeg_blk_title')}</h4>
            <div id="aeg-blk-warn"></div>
            <label class="aeg-chk"><input type="checkbox" id="aeg-blk-enabled" onchange="_aegBlkSet('enabled', this.checked)"> ${t('aeg_blk_enabled')}</label>
            <label class="aeg-chk"><input type="checkbox" id="aeg-blk-offer_ha" onchange="_aegBlkSet('offer_ha', this.checked)"> ${t('aeg_blk_offer_ha')}</label>
            <label class="aeg-chk"><input type="checkbox" id="aeg-blk-auto_severe" onchange="_aegBlkSet('auto_severe', this.checked)"> ${t('aeg_blk_auto_severe')}</label>
            <label class="aeg-chk"><input type="checkbox" id="aeg-blk-auto_blacklist" onchange="_aegBlkSet('auto_blacklist', this.checked)"> ${t('aeg_blk_auto_bl')}</label>
            <label class="aeg-chk">${t('aeg_blk_days')} <input class="aeg-in" type="number" min="0" max="365" id="aeg-blk-days" style="width:80px;" onchange="_aegBlkSet('days', Number(this.value))"></label>
            <label class="aeg-chk">${t('aeg_blk_backend')} <select class="aeg-in" id="aeg-blk-backend" onchange="_aegBlkSet('backend', this.value)">
                <option value="router">${t('aeg_blk_be_router')}</option><option value="sensor">${t('aeg_blk_be_sensor')}</option><option value="both">${t('aeg_blk_be_both')}</option></select></label>
            <div id="aeg-blk-where" class="aeg-muted" style="font-size:.85em; margin:4px 0 0;"></div>
            <div class="aeg-filters" style="margin:10px 0 0;">
                <input class="aeg-in" id="aeg-blk-ip" placeholder="${_aegE(t('aeg_blk_ip_ph'))}" style="flex:1; min-width:150px;">
                <input class="aeg-in" id="aeg-blk-reason" placeholder="${_aegE(t('aeg_blk_reason_ph'))}" style="flex:2; min-width:150px;">
                <button onclick="_aegBlock(document.getElementById('aeg-blk-ip').value, document.getElementById('aeg-blk-reason').value, null)"><i class="fa-solid fa-ban"></i> ${t('aeg_blk_add')}</button>
            </div>
        </div>
        <div class="aeg-card"><h4><span id="aeg-blk-count"></span><span class="aeg-right"><input class="aeg-in" id="aeg-blk-q" placeholder="${_aegE(t('aeg_blk_filter_ph'))}" oninput="_aegBlkQ=this.value; _aegBlkList()" style="width:180px;"></span></h4>
            <div id="aeg-blk-list"></div></div>`;
    }
    ['enabled', 'offer_ha', 'auto_severe', 'auto_blacklist'].forEach(k => {
        const el = document.getElementById('aeg-blk-' + k);
        if (el) { el.checked = !!st[k]; el.disabled = !st.configured || (k !== 'enabled' && !st.enabled); }
    });
    const dd = document.getElementById('aeg-blk-days');
    if (dd && document.activeElement !== dd) dd.value = st.days;
    const be = document.getElementById('aeg-blk-backend');
    if (be && document.activeElement !== be) { be.value = st.backend || 'router'; be.disabled = !st.configured; }
    // Where blocks really go now (the chosen backend limited to what exists)
    // and whether each sensor enforces the current list.
    const tg = _aegBlkData.targets || [];
    const where = [t('aeg_blk_where', {w: tg.map(x => t('aeg_blk_tg_' + x)).join(' + ') || '—'})];
    (_aegBlkData.sensors || []).forEach(x => where.push(`${_aegE(x.host)}: ${x.error ? `<span style="color:var(--error);">${_aegE(x.error)}</span>` : (x.applied ? t('aeg_blk_sensor_ok', {n: x.count}) : t('aeg_blk_sensor_wait'))}${(x.skipped || []).length ? ` <span style="color:var(--warning);" title="${_aegE(x.skipped.map(k => k.ip + ': ' + k.reason).join('\n'))}">${_aegE(t('aeg_blk_sensor_skipped', {n: x.skipped.length}))}</span>` : ''}`));
    document.getElementById('aeg-blk-where').innerHTML = where.map(w => `<div>${w}</div>`).join('');
    const warn = [];
    if (!st.configured) warn.push(t('aeg_blk_not_configured'));
    else if (tg.includes('router') && !_aegBlkData.connected) warn.push(t('aeg_blk_router_down'));
    document.getElementById('aeg-blk-warn').innerHTML = warn.map(w => `<div class="aeg-muted" style="color:var(--warning); font-size:.85em; margin-bottom:8px;">${_aegE(w)}</div>`).join('');
    _aegBlkList();
}

function _aegBlkList() {
    const box = document.getElementById('aeg-blk-list');
    if (!box || !_aegBlkData) return;
    const all = _aegBlkData.items || [];
    const n = document.getElementById('aeg-tab-blocks-n');
    if (n) n.textContent = all.length ? String(all.length) : '';
    document.getElementById('aeg-blk-count').textContent = t('aeg_blk_count', {n: _aegNum(all.length)});
    const q = _aegBlkQ.trim().toLowerCase();
    const items = q ? all.filter(b => [b.ip, b.reason, b.comment, b.source].join(' ').toLowerCase().includes(q)) : all;
    if (!items.length) { box.innerHTML = `<div class="aeg-muted" style="font-size:.85em;">${t('aeg_blk_none')}</div>`; return; }
    box.innerHTML = `<table class="aeg-t"><tbody>${items.slice(0, 300).map(b => {
        const src = b.source ? t('aeg_blk_src_' + b.source) : t('aeg_blk_src_router');
        const until = b.until ? t('aeg_blk_until', {d: _aegTime(b.until)}) : (b.timeout ? b.timeout : t('aeg_blk_forever'));
        const when = b.created_at || (b.since ? b.since.replace(' ', 'T') : '');
        const fail = b.source && (!b.ok || b.error) ? ` · <span style="color:var(--error);">${_aegE(t('aeg_blk_failed_rec', {e: b.error || ''}))}</span>` : '';
        const tgt = b.target ? ' · ' + b.target.split(',').map(x => _aegE(t('aeg_blk_tg_' + x))).join(' + ')
            + (b.target.includes('sensor') && b.ok && !b.on_sensor ? ` <span style="color:var(--warning);">(${_aegE(t('aeg_blk_sensor_wait'))})</span>` : '') : '';
        return `<tr><td>${_aegIpLabel(b.ip, b.info)}<div class="aeg-muted" style="font-size:.85em;">${_aegE(src)}${b.by && b.source === 'ui' ? ' · ' + _aegE(b.by) : ''} · ${_aegE(when ? _aegRel(when) : '')} · ${_aegE(until)}${tgt}${fail}</div>${b.reason || b.comment ? `<div class="aeg-muted" style="font-size:.85em;">${_aegE(b.reason || b.comment)}</div>` : ''}</td>
            <td><i class="fa-solid fa-unlock" style="cursor:pointer; color:var(--accent);" title="${_aegE(t('aeg_blk_unblock'))}" onclick="_aegUnblock(${_aegJs(b.ip)})"></i></td></tr>`;
    }).join('')}</tbody></table>`;
}

// ── Blacklist window (Devices → Alert) ──────────────────────────────────────

let _blData = null;
let _blMax = 200;

function openBlacklist() {
    document.getElementById('blacklist-modal').style.display = 'flex';
    _blMax = 200;
    _blLoad();
}

function closeBlacklist() {
    document.getElementById('blacklist-modal').style.display = 'none';
}

async function _blLoad() {
    const box = document.getElementById('bl-body');
    if (!_blData) box.innerHTML = `<div class="bl-muted" style="padding:20px;"><i class="fa-solid fa-spinner fa-spin"></i> ${t('loading')}</div>`;
    try {
        const r = await fetch('/api/aegis/blocks');
        if (!r.ok) throw new Error('HTTP ' + r.status);
        _blData = await r.json();
    } catch (e) {
        box.innerHTML = `<div style="padding:20px; color:var(--error);">${_aegE(t('load_error_detail', {msg: e.message}))}</div>`;
        return;
    }
    _blRender();
}

// Who had the address blocked: Sentinel's record knows, otherwise the comment on the router says.
const _BL_SOURCES = ['honeypot', 'auto', 'geo', 'threatintel', 'bulk', 'blacklist', 'severe', 'ha', 'ui'];

function _blSource(b) {
    if (b.host) return 'login';
    const s = b.source || String(b.comment || '').replace(/^(short-)?sentinel-(aegis-)?/, '');
    return _BL_SOURCES.includes(s) ? s : 'router';
}

function _blSourceName(s) {
    return t((['severe', 'ha', 'ui', 'router'].includes(s) ? 'aeg_blk_src_' : 'bl_src_') + s);
}

function _blReason(b) {
    const out = [];
    if (b.host) {
        out.push(t('bl_on_host', {h: b.host}));
        out.push(t('bl_logins', {n: _aegNum(b.attempts), a: (b.accounts || []).join(', ') || '—'}));
        if (b.who && b.who !== b.ip) out.push(b.who);
        return out;
    }
    if (b.reason) out.push(b.reason);
    else if (_blSource(b) === 'router' && b.comment) out.push(b.comment);
    const a = b.attacks;
    if (a && a.count) out.push(t('bl_attacks', {n: _aegNum(a.count), s: (a.services || []).map(x => String(x[0]).toUpperCase() + (x[1] ? ' (' + x[1] + ')' : '')).join(', ')}));
    if (String(b.comment || '').startsWith('short-')) out.push(t('bl_short'));
    if (b.source && (!b.ok || b.error)) out.push(t('aeg_blk_failed_rec', {e: b.error || ''}));
    return out;
}

function _blSpan(ms) {
    const h = ms / 3600000;
    return h < 1 ? t('bl_minutes', {n: Math.max(1, Math.round(ms / 60000))}) : h < 48 ? t('bl_hours', {n: Math.round(h)}) : t('aeg_blk_days_n', {n: Math.round(h / 24)});
}

function _blDate(iso) {
    const d = new Date(String(iso || '').replace(' ', 'T'));
    return isNaN(d) ? null : d;
}

function _blCountry(b) { return (b.attacks && b.attacks.country) || (b.info && b.info.country) || ''; }

// Rows that match the search and the chosen reason, the newest first.
function _blItems() {
    const cur = document.getElementById('bl-src').value;
    const q = document.getElementById('bl-q').value.trim().toLowerCase();
    const time = b => +(_blDate(b.created_at || b.since) || 0);     // ISO in UTC and local time of the router mixed
    return (_blData.items || []).concat(_blData.login_bans || []).filter(b => (!cur || _blSource(b) === cur)
        && (!q || [b.ip, _blCountry(b), _blSourceName(_blSource(b)), b.by, ..._blReason(b)].join(' ').toLowerCase().includes(q)))
        .sort((a, b) => time(b) - time(a));
}

function _blDownload(text, name, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], {type: type}));
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

function _blRow(b) {
    const iso = v => { const d = _blDate(v); return d ? d.toISOString() : ''; }, a = b.attacks || {};
    return {address: b.ip, country: _blCountry(b), provider: (b.info && b.info.isp) || '', source: _blSource(b),
        reason: [_blSourceName(_blSource(b)), ..._blReason(b)].join('; '), blocked_by: b.host || b.by || '',
        blocked_at: iso(b.created_at || b.since), until: iso(b.until), attacks: a.count || b.attempts || 0,
        first_attack: a.first || '', last_attack: a.last || ''};
}

function _blCsv(rows) {
    // a cell that starts like a formula would run in a spreadsheet
    const cell = v => '"' + String(v == null ? '' : _csvSafe(v)).replace(/"/g, '""') + '"';
    const cols = Object.keys(rows[0]);
    return '\ufeff' + [cols.join(',')].concat(rows.map(r => cols.map(c => cell(r[c])).join(','))).join('\r\n') + '\r\n';
}

function _blExport(kind, ip) {
    if (!_blData) return;
    const rows = _blItems().filter(b => !ip || b.ip === ip).map(_blRow);
    if (!rows.length) { showToast(t('bl_no_match'), 'error'); return; }
    const name = 'blacklist-' + (ip ? ip.replace(/[^\w.]/g, '_') + '-' : '') + new Date().toISOString().slice(0, 10);
    if (kind === 'json') _blDownload(JSON.stringify(rows, null, 2), name + '.json', 'application/json');
    else _blDownload(_blCsv(rows), name + '.csv', 'text/csv;charset=utf-8');
}

function _blRender() {
    if (!_blData) return;
    const box = document.getElementById('bl-body');
    const all = (_blData.items || []).concat(_blData.login_bans || []);
    const sel = document.getElementById('bl-src');
    const n = {};
    all.forEach(b => { const s = _blSource(b); n[s] = (n[s] || 0) + 1; });
    const cur = n[sel.value] ? sel.value : '';
    sel.innerHTML = `<option value="">${_aegE(t('bl_all_sources'))}</option>` + Object.keys(n).sort((a, b) => n[b] - n[a])
        .map(s => `<option value="${_aegE(s)}"${s === cur ? ' selected' : ''}>${_aegE(_blSourceName(s))} (${_aegNum(n[s])})</option>`).join('');
    document.getElementById('bl-count').textContent = '· ' + t('aeg_blk_count', {n: _aegNum(all.length)});
    let warn = '';
    if (!_blData.configured && !all.length) warn = t('aeg_blk_not_configured');
    else if (_blData.router_configured && !_blData.connected) warn = t('aeg_blk_router_down');
    const country = _blCountry, q = document.getElementById('bl-q').value;
    const items = _blItems();
    const loc = currentLang === 'en' ? 'en-GB' : 'cs-CZ';
    const fmt = d => d.toLocaleString(loc, {day: 'numeric', month: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit'});
    const base = (document.querySelector('meta[name="alert-url"]') || {}).content || '';
    const rows = items.slice(0, _blMax).map(b => {
        const from = _blDate(b.created_at || b.since), to = _blDate(b.until);
        const reason = _blReason(b);
        const ip = /^https?:\/\//i.test(base)
            ? `<a class="aeg-mono" href="${_aegE(base.replace(/\/+$/, ''))}/#ip/${encodeURIComponent(b.ip)}" target="_blank" rel="noopener">${_aegE(b.ip)}</a>`
            : `<span class="aeg-mono">${_aegE(b.ip)}</span>`;
        const length = !to ? _aegE(b.timeout || (b.host ? '—' : t('aeg_blk_forever')))
            : `${from ? _aegE(_blSpan(to - from)) : ''}<div class="bl-muted">${_aegE(t('aeg_blk_until', {d: fmt(to)}))}</div>`;
        return `<tr><td>${ip}<div class="bl-muted">${_aegE(country(b))}</div></td>
            <td><b>${_aegE(_blSourceName(_blSource(b)))}</b>${b.by && b.source === 'ui' ? ' · ' + _aegE(b.by) : ''}${reason.map(x => `<div class="bl-muted">${_aegE(x)}</div>`).join('')}</td>
            <td class="bl-nw" data-l="${_aegE(t('bl_col_when'))}">${from ? _aegE(fmt(from)) : '—'}</td><td class="bl-nw" data-l="${_aegE(t('bl_col_long'))}">${length}</td>
            <td class="bl-act"><i class="fa-solid fa-magnifying-glass" title="${_aegE(t('aa_title'))}" onclick="openAddressAudit(${_aegJs(b.ip)})"></i>
                <i class="fa-solid fa-download" title="${_aegE(t('bl_export_row'))}" onclick="_blExport('csv', ${_aegJs(b.ip)})"></i>
                ${b.host ? '' : `<i class="fa-solid fa-unlock" title="${_aegE(t('aeg_blk_unblock'))}" onclick="_blUnblock(${_aegJs(b.ip)})"></i>`}</td></tr>`;
    }).join('');
    box.innerHTML = (warn ? `<div style="color:var(--warning); padding:10px 0;">${_aegE(warn)}</div>` : '')
        + (rows ? `<table class="bl-t"><thead><tr><th>${t('bl_col_ip')}</th><th>${t('bl_col_why')}</th><th>${t('bl_col_when')}</th><th>${t('bl_col_long')}</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
            : `<div class="bl-muted" style="padding:20px 0;">${t(q || cur ? 'bl_no_match' : 'aeg_blk_none')}</div>`)
        + (items.length > _blMax ? `<button class="log-tool-btn" style="margin-top:10px;" onclick="_blMax += 500; _blRender()">${_aegE(t('bl_more', {n: _aegNum(items.length - _blMax)}))}</button>` : '');
}

// ── Everything known about one address ─────────────────────────────────────────
let _aa = null;

async function openAddressAudit(ip) {
    const row = _blData && _blItems().find(b => b.ip === ip);
    _aa = {address: ip, block: row ? _blRow(row) : null};
    document.getElementById('address-modal').style.display = 'flex';
    document.getElementById('aa-ip').textContent = ip;
    document.getElementById('aa-body').innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i>`;
    const r = await fetch('/api/aegis/address/' + encodeURIComponent(ip)).catch(() => null);
    const d = r && r.ok ? await r.json() : null;
    if (!_aa || _aa.address !== ip) return;            // another address was opened meanwhile
    _aa.local = d;
    _aaRender();
}

function closeAddressAudit() { document.getElementById('address-modal').style.display = 'none'; _aa = null; }

function _aaExport() {
    if (_aa) _blDownload(JSON.stringify(_aa, null, 2), 'address-' + _aa.address.replace(/[^\w.]/g, '_') + '.json', 'application/json');
}

async function _aaOnline() {
    const mine = _aa;
    mine.loading = true; _aaRender();
    const r = await fetch('/api/aegis/address/' + encodeURIComponent(mine.address), {method: 'POST'}).catch(() => null);
    delete mine.loading;
    if (r && r.ok) mine.registries = await r.json();
    else showToast(t('aeg_action_failed'), 'error');
    if (_aa === mine) _aaRender();
}

function _aaRender() {
    const d = _aa.local || {}, on = _aa.registries, al = d.alert || {}, info = d.info || {}, s = d.sensor || {};
    const loc = currentLang === 'en' ? 'en-GB' : 'cs-CZ';
    const when = v => { const x = _blDate(v); return x ? x.toLocaleString(loc, {day: 'numeric', month: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit'}) : ''; };
    const known = v => v && !['Unknown', 'Invalid', 'LAN', 'Local'].includes(v) ? v : '';
    const kv = rows => { const r = rows.filter(x => x[1] !== '' && x[1] != null); return r.length ? `<div class="aa-kv">${r.map(x => `<span>${_aegE(x[0])}</span><span>${_aegE(x[1])}</span>`).join('')}</div>` : ''; };
    const card = (title, html) => html ? `<div class="aa-card"><h4>${_aegE(title)}</h4>${html}</div>` : '';
    const failed = x => x && x.error ? `<div class="bl-muted">${_aegE(t('aa_failed'))}</div>` : '';
    let html = _aa.local ? '' : `<div style="color:var(--error); margin-bottom:10px;">${_aegE(t('load_error'))}</div>`;
    if (_aa.block) html += card(t('aa_block'), kv([[t('bl_col_why'), _aa.block.reason], [t('bl_col_when'), when(_aa.block.blocked_at)], [t('aa_until'), when(_aa.block.until) || t('aeg_blk_forever')], [t('aa_by'), _aa.block.blocked_by]]));
    html += card(t('aa_where'), kv([[t('aeg_country'), known(al.country) || info.country], ['ISP', known(al.isp) || info.isp], [t('aa_name'), info.ptr], ['VPN', info.vpn_user],
        [t('aa_known_bad'), d.alert ? t(al.known_bad ? 'aa_yes' : 'aa_no') : ''], [t('aa_score'), d.alert ? al.reputation + ' / 100' : '']])
        // wording and link given by the licence of Alert's database, not translated
        + (al.geo_dbip ? '<div class="bl-muted"><a href="https://db-ip.com" target="_blank" rel="noopener" style="color:inherit;">IP Geolocation by DB-IP</a></div>' : ''));
    if (d.public) {
        const reg = (on || {}).registry || {}, net = (on || {}).network || {}, geo = (on || {}).geo || {}, rep = (on || {}).reputation || {};
        html += card(t('aa_online'), !on
            ? `<div class="bl-muted" style="margin-bottom:8px;">${_aegE(t('aa_online_hint'))}</div><button class="log-tool-btn" ${_aa.loading ? 'disabled' : ''} onclick="_aaOnline()"><i class="fa-solid ${_aa.loading ? 'fa-spinner fa-spin' : 'fa-globe'}"></i> ${_aegE(t('aa_online_btn'))}</button>`
            : kv([[t('aa_owner'), reg.owner], [t('aa_net'), reg.name], [t('aa_range'), reg.name || reg.owner ? reg.range : ''], [t('aa_as'), (net.asns || []).map(a => 'AS' + a.asn + ' ' + a.holder).join(', ')], [t('aa_prefix'), net.prefix],
                [t('aa_place'), [geo.city, geo.country || reg.country].filter(Boolean).join(', ')], [t('aa_abuse'), [...new Set([...((on.abuse || {}).contacts || []), reg.abuse].filter(Boolean))].join(', ')],
                [t('aa_registered'), when(reg.registered)], [t('aa_changed'), when(reg.changed)],
                ...Object.entries(rep).map(([k, v]) => [k, Object.entries(v).filter(([f, x]) => f !== 'configured' && x != null && x !== '').map(([f, x]) => f + ': ' + (Array.isArray(x) ? x.join(', ') : x)).join(' · ')])])
                + ([on.registry, on.network, on.abuse, on.geo].some(x => x && x.error) ? failed({error: 1}) : ''));
    }
    const tbl = rows => rows.length ? `<table class="bl-t"><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${_aegE(c)}</td>`).join('')}</tr>`).join('')}</tbody></table>` : '';
    html += card(t('aa_attacks'), tbl((al.protocols || []).map(p => [String(p.protocol).toUpperCase(), _aegNum(p.n) + '×', when(p.first_ts) + ' – ' + when(p.last_ts)])));
    html += card(t('aa_logins'), tbl((d.login_bans || []).map(b => [b.host, _aegNum(b.attempts) + '×', (b.accounts || []).join(', '), when(b.since) + ' – ' + when(b.until)])));
    html += card(t('aa_traffic'), tbl((s.talkers || []).slice(0, 20).map(x => [x.ip, (x.app || '') + (x.port ? ':' + x.port : ''), _aegBytes(x.bytes), when(x.last)])));
    html += card(t('aeg_related_alerts'), tbl((s.alerts || []).slice(0, 20).map(x => [when(x.ts), x.signature, x.src_ip + ' → ' + x.dest_ip])));
    html += card(t('aa_findings'), tbl((d.findings || []).map(f => [when(f.first_seen), f.host, f.text, f.resolved_at ? t('aa_closed') : t('aa_open')])));
    if (d.public) {
        const ip = encodeURIComponent(_aa.address);
        html += card(t('aa_tools'), `<div class="bl-muted" style="margin-bottom:8px;">${_aegE(t('aa_tools_hint'))}</div><div style="display:flex; flex-wrap:wrap; gap:8px;">`
            + [['AbuseIPDB', 'https://www.abuseipdb.com/check/'], ['VirusTotal', 'https://www.virustotal.com/gui/ip-address/'], ['Shodan', 'https://www.shodan.io/host/'], ['GreyNoise', 'https://viz.greynoise.io/ip/'], ['bgp.tools', 'https://bgp.tools/prefix/']]
                .map(x => `<a class="log-tool-btn" style="text-decoration:none;" href="${x[1]}${ip}" target="_blank" rel="noopener noreferrer">${x[0]} <i class="fa-solid fa-arrow-up-right-from-square"></i></a>`).join('') + '</div>');
    }
    document.getElementById('aa-body').innerHTML = html;
}

async function _blUnblock(ip) {
    if (!(await _uiConfirm(t('aeg_blk_unblock_confirm', {ip: ip}), {okText: t('dlg_unblock')}))) return;
    const r = await fetch('/api/aegis/blocks/' + encodeURIComponent(ip), {method: 'DELETE'});
    showToast(r.ok ? t('aeg_blk_unblocked') : t('aeg_action_failed'), r.ok ? 'success' : 'error');
    _blLoad();
}

async function _aegBlkSet(k, v) {
    const r = await fetch('/api/aegis/block_settings', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({[k]: v})});
    showToast(r.ok ? t('aeg_blk_saved') : t('aeg_action_failed'), r.ok ? 'success' : 'error');
    _aegLoad('blocks');
}

async function _aegBlock(ip, reason, sid) {
    ip = String(ip || '').trim();
    if (!ip) return;
    const days = _aegBlkData && _aegBlkData.settings ? _aegBlkData.settings.days : 30;
    if (!(await _uiConfirm(t('aeg_blk_confirm', {ip: ip, d: _aegBlkDur(days)}), {danger: true, okText: t('dlg_block')}))) return;
    const r = await fetch('/api/aegis/blocks', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ip, reason, sid})});
    const d = await r.json().catch(() => ({}));
    showToast(r.ok ? t('aeg_blk_ok') : (t('aeg_action_failed') + (d.error ? ': ' + d.error : '')), r.ok ? 'success' : 'error');
    if (r.ok && _aegTabNow === 'blocks') {
        const i = document.getElementById('aeg-blk-ip'); if (i) i.value = '';
        const rr = document.getElementById('aeg-blk-reason'); if (rr) rr.value = '';
        _aegLoad('blocks');
    }
}

async function _aegUnblock(ip) {
    if (!(await _uiConfirm(t('aeg_blk_unblock_confirm', {ip: ip}), {okText: t('dlg_unblock')}))) return;
    const r = await fetch('/api/aegis/blocks/' + encodeURIComponent(ip), {method: 'DELETE'});
    showToast(r.ok ? t('aeg_blk_unblocked') : t('aeg_action_failed'), r.ok ? 'success' : 'error');
    _aegLoad('blocks');
}

async function _aegTrustSensor() {
    const host = _aegHost;
    if (!(await _uiConfirm(t('aeg_trust_confirm', {host}), {okText: t('dlg_trust')}))) return;
    const r = await fetch('/api/aegis/sensors/trust', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({host})});
    showToast(r.ok ? t('aeg_trusted_done') : t('aeg_action_failed'), r.ok ? 'success' : 'error');
    _aegLoad(_aegTabNow);
}

async function _aegRemoveSensor() {
    const host = _aegHost;
    if (!(await _uiConfirm(t('aeg_remove_confirm', {host}), {danger: true, okText: t('aeg_remove')}))) return;
    const r = await fetch('/api/aegis/sensors/' + encodeURIComponent(host), {method: 'DELETE'});
    showToast(r.ok ? t('aeg_removed') : t('aeg_action_failed'), r.ok ? 'success' : 'error');
    _aegHost = '';
    document.getElementById('aeg-panel-' + _aegTabNow).innerHTML = '';
    _aegLoad(_aegTabNow);
}

async function _aegRulesUpdate() {
    const host = _aegHost;
    if (!(await _uiConfirm(t('aeg_rules_confirm'), {danger: true, okText: t('dlg_update')}))) return;
    const r = await fetch('/api/aegis/rules_update', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({host})});
    showToast(r.ok ? t('aeg_rules_queued') : t('aeg_action_failed'), r.ok ? 'success' : 'error');
    _aegLoad('tools');
}

async function _aegUnmute(id) {
    if (!(await _uiConfirm(t('aeg_unmute_confirm'), {okText: t('dlg_unmute')}))) return;
    const r = await fetch('/api/aegis/suppress/' + id, {method: 'DELETE'});
    showToast(r.ok ? t('aeg_unmuted') : t('aeg_action_failed'), r.ok ? 'success' : 'error');
    _aegLoad('tools');
}

async function _aegLookup(q) {
    q = String(q || '').trim();
    if (!q) return;
    if (_aegTabNow !== 'tools') { _aegTab('tools'); await new Promise(r => setTimeout(r, 300)); }
    const inp = document.getElementById('aeg-lookup-q');
    if (inp) inp.value = q;
    const out = document.getElementById('aeg-lookup-out');
    if (!out) return;
    out.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i>`;
    const r = await fetch('/api/aegis/lookup?q=' + encodeURIComponent(q));
    if (!r.ok) { out.innerHTML = `<span style="color:var(--error);">${t('aeg_action_failed')}</span>`; return; }
    const d = await r.json();
    let html = '';
    if (d.ip) {
        const i = d.info || {};
        html += `<div class="aeg-kv" style="margin-bottom:10px;">
            <span>${t('aeg_type')}</span><span>${_aegE(i.type || '—')}${d.as_device ? ' · ' + t('aeg_is_device') : ''}</span>
            ${i.ptr ? `<span>PTR</span><span class="aeg-mono">${_aegE(i.ptr)}${i.ptr_ok === false ? ' <span class="aeg-muted">(' + t('aeg_ptr_unverified') + ')</span>' : ''}</span>` : ''}
            ${i.vpn_user ? `<span>VPN</span><span>${_aegE(i.vpn_user)}</span>` : ''}
            ${i.country ? `<span>${t('aeg_country')}</span><span>${_aegE(i.country)}${i.city ? ', ' + _aegE(i.city) : ''}</span>` : ''}
            ${i.isp || i.org || i.asn ? `<span>ISP / AS</span><span>${_aegE(i.isp || i.org || '')}${i.asn ? ' AS' + _aegE(i.asn) : ''}</span>` : ''}
        </div>`;
        if ((d.talkers || []).length) html += `<h4>${t('aeg_talked_with')}</h4><table class="aeg-t"><tbody>${d.talkers.map(x => `<tr><td><span class="aeg-link aeg-mono" onclick="_aegTab('devices'); setTimeout(()=>_aegDevDetail(${_aegJs(x.ip)}), 400)">${_aegE(x.ip)}</span></td><td class="aeg-mono">${_aegE(x.app || '')}${x.port ? ':' + x.port : ''}</td><td class="num">${_aegBytes(x.bytes)}</td><td class="num">${_aegE(_aegRel(x.last))}</td></tr>`).join('')}</tbody></table>`;
        if ((d.names || []).length) html += `<h4 style="margin-top:10px;">${t('aeg_names_asked')}</h4><div class="aeg-mono" style="font-size:.84em;">${d.names.slice(0, 30).map(n => _aegE(n.name) + ' <span class="aeg-muted">(' + n.n + ')</span>').join(', ')}</div>`;
    } else {
        if ((d.clients || []).length) html += `<h4>${t('aeg_who_asked')}</h4><table class="aeg-t"><tbody>${d.clients.map(x => `<tr><td class="aeg-mono">${_aegE(x.name)}</td><td><span class="aeg-pill">${_aegE(x.kind.toUpperCase())}</span></td><td><span class="aeg-link aeg-mono" onclick="_aegTab('devices'); setTimeout(()=>_aegDevDetail(${_aegJs(x.ip)}), 400)">${_aegE(x.ip)}</span></td><td class="num">${_aegNum(x.n)}×</td><td class="num">${_aegE(_aegRel(x.last))}</td></tr>`).join('')}</tbody></table>`;
    }
    if ((d.alerts || []).length) html += `<h4 style="margin-top:10px;">${t('aeg_related_alerts')}</h4><table class="aeg-t"><tbody>${d.alerts.map(a => `<tr class="click" onclick="_aegTab('alerts'); setTimeout(()=>_aegAlertDetail(${Number(a.id)}), 400)"><td class="aeg-mono" style="white-space:nowrap;">${_aegE(_aegTime(a.ts))}</td><td>${_aegSev(a.severity)}</td><td>${_aegE(a.signature)}</td><td class="aeg-mono aeg-hide-m">${_aegE(a.src_ip)} → ${_aegE(a.dest_ip)}${a.dest_port ? ':' + a.dest_port : ''}</td></tr>`).join('')}</tbody></table>`;
    out.innerHTML = html || `<div class="aeg-muted">${t('aeg_lookup_nothing')}</div>`;
}

// ── menu entry (called from updateStatus in script-core.js) ────────────

function _aegBadge(d) {
    // The menu entry exists only where there is a probe, like the tile in the window "Provoz".
    const menu = document.getElementById('aegis-menu-btn');
    if (menu) menu.style.display = d.aegis_sensors ? '' : 'none';
}
