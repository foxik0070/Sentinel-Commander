// Opens the inline detail of a finding whose text carries markup: the text must arrive as text.
const src = require('fs').readFileSync(process.argv[2], 'utf8');
const pick = re => src.match(re)[0];
const el = {style: {display: 'none'}, dataset: {fullMsg: '<img src=x onerror=alert(1)>', firstSeen: '<b>', occ: '<i>'}, innerHTML: ''};
global.document = {getElementById: id => id.startsWith('inline-detail-') ? el : null};
global.t = k => k;
global.fetch = async () => ({json: async () => ({})});
const code = pick(/function _escape\(s\)[\s\S]*?\n}\n/) + pick(/function _jsArg\(s\)[\s\S]*?\n}\n/)
    + pick(/async function _toggleInlineDetail[\s\S]*?\n}\n/) + '; _toggleInlineDetail("x");';
eval(code);
const raw = ['<img', 'onerror=alert(1)>', '<b><', '<i><'].filter(x => el.innerHTML.includes(x));
const tile = pick(/onclick="_aiFilterTo\([^"]*"/);
console.log(!raw.length && el.innerHTML.includes('&lt;img') && tile.includes('_jsArg(tool)') ? 'SAFE' : 'BROKEN ' + raw + tile);
