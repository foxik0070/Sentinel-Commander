// Clicks in the table "Which way it goes" (My notifications).
const assert = require('assert');
const src = require('fs').readFileSync(process.argv[2], 'utf8');
const part = src.slice(src.indexOf('const _MN_WAYS'), src.indexOf('function _myNotifySummary()'));
const checked = {ha: false, email: false};
globalThis.window = globalThis;
globalThis.document = {getElementById: id => ({checked: checked[id.slice(3, -3)]}), querySelector: () => null};
globalThis._myNotifySummary = () => {};
globalThis.t = k => k;
(0, eval)(part.replace(/^const /gm, 'var '));
const load = (on, routes) => {
    Object.assign(checked, {ha: false, email: false}); on.forEach(w => { checked[w] = true; });
    Object.assign(window, {_mnWays: ['ha', 'email'], _mnWaysOn: on, _mnRoutes: routes, _mnRoutesOff: null, _mnKat: {security: 'on', infra: 'off'}});
};
const flip = (w, on) => { checked[w] = on; _mnWaySwitched(w, on); };
const is = (k, main, backup) => assert.deepStrictEqual(_mnRoutes[k], {main, backup});

load(['ha', 'email'], {});                                     // stored before the table: both ways, said so
assert.deepStrictEqual(_mnCells('security'), {ha: 'main', email: 'main'});
assert(_mnBothWays('security') && !_mnBothWays('infra'));
flip('email', false); flip('email', true);                     // there and back changes nothing
assert.deepStrictEqual(_mnRoutes, {});
_mnOneWay('security'); is('security', 'ha', 'email'); assert(!_mnRoutes.infra);
_mnOneWay(); is('infra', 'ha', 'email');                       // also the one that is off now

_mnRouteClick('security', 'email'); is('security', 'email', 'ha');      // backup -> main
_mnRouteClick('security', 'email'); is('security', 'ha', '');           // main -> no
_mnRouteClick('security', 'ha'); is('security', '', '');                // nothing at all
_mnRouteClick('security', 'email'); is('security', 'email', '');
_mnRouteClick('security', 'ha'); is('security', 'email', 'ha');
flip('email', false); is('security', 'ha', '');                // a way that is off is not chosen
flip('email', true); is('security', 'email', 'ha');

assert.deepStrictEqual(_mnCells('digest'), {ha: '', email: 'main'});    // one way always, e-mail first
_mnRouteClick('digest', 'ha'); is('digest', 'ha', '');
assert.deepStrictEqual(_mnCells('digest'), {ha: 'main', email: ''});

load([], {});                                                  // a new user
flip('email', true); assert.deepStrictEqual(_mnRoutes, {});
load(['email'], {});
flip('ha', true); is('security', 'email', 'ha');               // the second way is a backup, not a second copy
console.log('OK');
