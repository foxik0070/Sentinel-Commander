// The traps of Alert in detail: the window of script-traps.js fed through this server (routes/alert_app.py),
// which decides whether the account is given what the attackers typed.
function openTraps() {
    TrapsView.open({
        lang: () => currentLang,
        load: async (view, params) => {
            let r, data;
            try {
                r = await fetch('/api/alert/traps/' + view + '?' + new URLSearchParams(params));
                data = await r.json();
            } catch (e) {
                throw Object.assign(new Error('network'), { code: r && r.status === 401 ? 'unauthorized' : 'other' });
            }
            if (!r.ok) throw Object.assign(new Error(r.status), { code: r.status === 401 ? 'unauthorized' : data.code });
            return data.data;
        },
    });
}
document.addEventListener('sentinel:lang', () => TrapsView.redraw());
