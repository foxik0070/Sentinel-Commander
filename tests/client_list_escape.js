// Renders the connected-clients table with hostile values; prints SAFE or what leaked.
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
function fn(name) {
    const m = src.match(new RegExp('(async )?function ' + name + '\\([\\s\\S]*?\\n}\\n'));
    if (!m) throw new Error('missing ' + name);
    return m[0];
}
const BAD = `x');alert(1);//"><img src=x onerror=alert(1)>`;
const tbody = {innerHTML: ''};
global.window = {currentUsername: 'me'};
global.document = {
    getElementById: () => tbody,
};
global.t = k => k;
global.setTimeout = () => {};
global.fetch = async () => ({json: async () => ({system: {active_clients: [
    {user: BAD, ip: BAD, device_id: BAD, ip_info: BAD, connected_since: BAD, last_seen: BAD}]}})});
eval(fn('_escape') + fn('loadClientList') + `
loadClientList(true).then(() => {
    const html = tbody.innerHTML;
    if (!html) return console.log('EMPTY');
    if (html.includes('<img')) return console.log('LEAK tag');
    console.log(/onclick|onerror=alert\(1\)>/.test(html) ? 'LEAK' : 'SAFE');
}).catch(e => console.log('ERR ' + e.message));
`);
