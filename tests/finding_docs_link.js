// openFindingDocs opens the index of findings at the row of the kind, also a kind covered by a wildcard row.
const fs = require('fs');
const vm = require('vm');

const rows = ['k-agent_disk', 'k-overwatch_ib_*'].map(id => ({ id }));
const jumped = [], opened = [];
const modal = { style: {} };
const ctx = {
    document: {
        getElementById: id => id === 'docs-modal' ? modal : null,
        querySelectorAll: sel => sel.startsWith('#docs-content') ? rows : [],
        addEventListener() {},
    },
    window: { addEventListener() {} }, location: { hash: '' }, getComputedStyle: () => ({}),
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
ctx.openDocs = async slug => opened.push(slug);
ctx._docsJump = id => jumped.push(id);
(async () => {
    for (const kind of ['agent_disk', 'overwatch_ib_port', 'unknown']) await ctx.openFindingDocs(kind);
    const ok = opened.every(s => s === 'user/finding-index') && opened.length === 3 &&
        jumped.join() === 'k-agent_disk,k-overwatch_ib_*' && modal.style.zIndex === '601';
    console.log(ok ? 'OK' : JSON.stringify({ opened, jumped, z: modal.style.zIndex }));
})();
