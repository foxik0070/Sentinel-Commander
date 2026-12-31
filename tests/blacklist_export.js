const src = require('fs').readFileSync(process.argv[2], 'utf8');
const pick = re => src.match(re)[0];
const base = require('fs').readFileSync(require('path').join(require('path').dirname(process.argv[2]), 'script-base.js'), 'utf8');
eval(base.match(/function _csvSafe\(v\)[\s\S]*?\n}\n/)[0] + ';globalThis._csvSafe=_csvSafe');
eval(pick(/function _blCsv\(rows\)[\s\S]*?\n}\n/) + ';globalThis._blCsv=_blCsv');
const out = _blCsv([{address: '192.0.2.1', reason: '=HYPERLINK("x")'}, {address: '192.0.2.2', reason: 'a,"b"\nc'}]);
console.log(out === '\ufeffaddress,reason\r\n"192.0.2.1","\'=HYPERLINK(""x"")"\r\n"192.0.2.2","a,""b""\nc"\r\n' ? 'OK' : JSON.stringify(out));
