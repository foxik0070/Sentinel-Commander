// Renders the connected-clients table and a direct-chat bubble with hostile values; prints SAFE or what leaked.
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
function fn(name) {
    const m = src.match(new RegExp('(async )?function ' + name + '\\([\\s\\S]*?\\n}\\n'));
    if (!m) throw new Error('missing ' + name);
    return m[0];
}
const BAD = `x');alert(1);//"><img src=x onerror=alert(1)>`;
const tbody = {innerHTML: ''};
const bubble = {style: {}, innerHTML: '', appendChild() {}};
const body = {appendChild() {}};
global.window = {currentUsername: 'me', currentClientIP: '192.0.2.1'};
global.document = {
    getElementById: id => id === 'client-table-body' ? tbody : body,
    createElement: () => bubble, createTextNode: s => s,
};
global.t = k => k;
global.setTimeout = () => {};
global.fetch = async () => ({json: async () => ({system: {active_clients: [
    {user: BAD, ip: BAD, device_id: BAD, ip_info: BAD, connected_since: BAD, last_seen: BAD}]}})});
eval(fn('_escape') + fn('_jsArg') + fn('loadClientList') + fn('appendDirectBubble') + `
loadClientList(true).then(() => {
    appendDirectBubble('hi', 'bot', BAD);
    const html = tbody.innerHTML + bubble.innerHTML;
    if (!html) return console.log('EMPTY');
    if (html.includes('<img')) return console.log('LEAK tag');
    // what the browser would run for onclick: the attribute with entities decoded
    const call = html.match(/onclick="([^"]*)"/)[1].replace(/&quot;/g, '"').replace(/&#39;/g, "'")
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    let alerts = 0, args = null;
    new Function('closeClientModal', 'openDirectChat', 'alert', call)(() => {}, (...a) => args = a, () => alerts++);
    console.log(!alerts && args && args[1] === BAD ? 'SAFE' : 'LEAK onclick');
}).catch(e => console.log('ERR ' + e.message));
`);
