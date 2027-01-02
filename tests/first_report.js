// Registering a machine sets its last_seen: the window waits for a report, which changes it.
const fs = require('fs'), vm = require('vm'), path = require('path');
const src = fs.readFileSync(path.join(__dirname, '..', 'sentinel', 'static', 'script-agents.js'), 'utf8');
const code = src.slice(src.indexOf('function _awaitFirstReport'), src.indexOf('async function submitNetRegister'));
let seen = 't1', timer = null;
const state = { isConnected: true, offsetParent: {}, innerHTML: '' }, button = {};
const box = { insertAdjacentHTML() {}, querySelector: s => s === '.btn-sm' ? button : state };
const ctx = { _agentInstallLines: () => [], _escape: s => s, t: k => k, loadAgentsList() {}, setTimeout: f => { timer = f; },
              fetch: async () => ({ ok: true, json: async () => ({ agents: [{ hostname: 'h', last_seen: seen }] }) }) };
vm.createContext(ctx); vm.runInContext(code, ctx);
const tick = () => new Promise(r => setImmediate(r));
(async () => {
    ctx._awaitFirstReport(box, 'h', 'x'); await tick();
    await timer(); await tick();
    if (state.innerHTML.includes('ag_first_came')) throw new Error('registration is not a report');
    seen = 't2';
    await timer(); await tick();
    if (!state.innerHTML.includes('ag_first_came')) throw new Error('the report was not seen');
    console.log('ok');
})().catch(e => { console.error(e.message); process.exit(1); });
