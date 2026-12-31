// The reconnect logic of script-core.js over a stand-in for the Socket.IO client.
const src = require('fs').readFileSync(process.argv[2], 'utf8');
const code = src.slice(src.indexOf('// Without waiting out the pause'), src.indexOf("socket.on('new_alert'"));
let clock = 100000, timers = [], status = 200, reloads = 0, errors = 0, connects = 0;
const handlers = {}, events = {};
const socket = { connected: false, active: true,
    on: (n, f) => (handlers[n] = handlers[n] || []).push(f), disconnect() { this.active = false; }, connect() { this.active = true; connects++; } };
const fire = n => (handlers[n] || []).forEach(f => f());
const document = { hidden: false, addEventListener: (n, f) => { events[n] = f; } };
const window = { addEventListener: (n, f) => { events[n] = f; } };
new Function('socket', 'document', 'window', 'location', 'fetch', 'setTimeout', 'Date', '_connState', code)(
    socket, document, window, { reload: () => reloads++ }, async () => ({ status }), f => timers.push(f), { now: () => clock }, () => {});
const is = (name, a, b) => { if (a !== b) { errors++; console.log('FAIL', name, a, b); } };

(async () => {
    events.visibilitychange(); events.online();
    is('one attempt for two events', connects, 1);
    clock += 6000; events.online();
    is('a later event tries again', connects, 2);
    fire('connect_error');
    is('a failed transport is left to the client', timers.length, 0);
    socket.active = false; fire('connect_error'); fire('connect_error');
    is('a refusal is retried once', timers.length, 1);
    await timers.shift()();
    is('retried', connects, 3);
    socket.active = false; status = 401; fire('connect_error');
    await timers.shift()();
    is('signed out: reload', reloads, 1);
    is('signed out: no socket', connects, 3);
    process.exit(errors ? 1 : 0);
})();
