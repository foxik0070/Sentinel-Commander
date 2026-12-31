// Clicks in the table "Which way it goes" (My notifications).
const assert = require('assert');
const src = require('fs').readFileSync(process.argv[2], 'utf8');
const part = src.slice(src.indexOf('const _MN_WAYS'), src.indexOf('function _myNotifySummary()'));
const none = {ha: false, email: false, app: false, webhook: false, ntfy: false, teams_me: false}, checked = {...none};
globalThis.window = globalThis;
globalThis.document = {getElementById: id => ({checked: checked[id.slice(3, -3)]}), querySelector: () => null};
globalThis._myNotifySummary = () => {};
globalThis.t = k => k;
(0, eval)(part.replace(/^const /gm, 'var '));
const load = (on, routes, ways) => {
    Object.assign(checked, none); on.forEach(w => { checked[w] = true; });
    Object.assign(window, {_mnWays: ways || ['ha', 'email'], _mnWaysOn: on, _mnRoutes: routes, _mnRoutesOff: null, _mnKat: {security: 'on', infra: 'off'}});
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

const three = ['ha', 'email', 'app'];                          // the application joins ways that were there before it
load(['ha', 'email'], {}, three);
flip('app', true); assert.deepStrictEqual(_mnRoutes, {});
assert.deepStrictEqual(_mnCells('security'), {ha: 'main', email: 'main', app: ''});
_mnRouteClick('security', 'app'); is('security', 'app', 'ha');
load(['ha', 'email'], {}, three);                              // switched off by its administrator: the rest works as before
flip('email', false); flip('email', true); assert.deepStrictEqual(_mnRoutes, {});
load(['app'], {}, three); assert.deepStrictEqual(_mnCells('security'), {app: 'main'}); assert(!_mnBothWays('security'));
assert.deepStrictEqual(_mnCells('digest'), {app: 'main'});
load(['ha'], {}, three); flip('app', true); is('security', 'ha', 'app');
load(['ha', 'email', 'app'], {security: {main: 'ha', backup: 'email'}}, three);
_mnRouteClick('security', 'app'); is('security', 'ha', 'app');
_mnRouteClick('security', 'app'); is('security', 'app', 'ha');
flip('app', false); is('security', 'ha', ''); flip('app', true); is('security', 'app', 'ha');

const six = ['ha', 'email', 'app', 'webhook', 'ntfy', 'teams_me'];
load(['ha', 'email'], {}, six); flip('ntfy', true);            // the old two go on, a younger way gets only what is chosen
assert.deepStrictEqual(_mnCells('security'), {ha: 'main', email: 'main', ntfy: ''}); assert(_mnBothWays('security'));
load(['webhook', 'ntfy'], {}, six); assert.deepStrictEqual(_mnCells('security'), {webhook: 'main', ntfy: ''});
assert.deepStrictEqual(_mnCells('digest'), {webhook: 'main', ntfy: ''}); assert(!_mnBothWays('security'));
load(['ntfy'], {}, six); flip('teams_me', true); is('security', 'ntfy', 'teams_me');
_mnRouteClick('digest', 'teams_me'); is('digest', 'teams_me', '');
flip('teams_me', false); is('security', 'ntfy', ''); is('digest', 'ntfy', '');
console.log('OK');
