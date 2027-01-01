"""Intake of reports from sentinel-overwatch reporters.

Overwatch sends two things: an INVENTORY (nodes and their states, who is
logged in) and FINDINGS (faults). The inventory goes to its own table so it is
visible even when nothing is wrong; findings are created as issues via
`save_problem`, so channel assignment, ignoring and repeat damping apply to them.

Overwatch changes nothing on the machines and this endpoint sends nothing
back — it is a one-way intake.
"""
from datetime import datetime, timezone

from flask import g, Blueprint, jsonify, request

import hmac
import re
import secrets

from .. import cluster_summary, config, privilege, scope_policy, state, state_overwatch, utils
from ..auth import get_real_ip, int_param, requires_auth

# Cap per report. A cluster can have hundreds of nodes, but not tens of thousands.
MAX_NODES = 5000
MAX_FINDINGS = 200
SEVERITIES = ('info', 'warning', 'critical')


def _clean_text(value, limit):
    return str(value or '').strip()[:limit]


def _safe_part(value, limit=64):
    """Part of an issue key. The pipe separates the parts, so it must not appear in them."""
    t = _clean_text(value, limit)
    return t.replace('|', '_').replace('\n', ' ')


_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$")


def _valid_host(h):
    return bool(h and _HOST.match(h))


def _scoped():
    from .. import scope_policy
    a = scope_policy.current()
    return a is not None and a.scope is not None


def _pending_refresh(new=""):
    try:
        from .. import selfcheck
        selfcheck.refresh_pending(new)
    except Exception as e:                                   # noqa: BLE001
        utils.log_message('[overwatch] pending finding: %s' % e)


def _visible_clusters():
    """Clusters a user with a machine scope may see: named by a `cluster:` pattern or reported by a machine they may see."""
    from .. import scope_policy
    names = {c['cluster'] for c in state_overwatch.summary()['clustery']}
    vis = {c for c in names if scope_policy.allow_row(c, c)}
    vis |= {r['cluster'] for r in state_overwatch.reporters() if r.get('cluster') and scope_policy.allow_row(r['host'], r['cluster'])}
    return vis


MAX_UNAUTHENTICATED_BODY = 64 * 1024


def store_inventory(host, inventory):
    """Node inventory that came inside the reporter's ordinary report (authenticated there, signed or not).
    -> {'written': n}, or {'error': ...} when this machine may not say it."""
    if not isinstance(inventory, dict) or not isinstance(inventory.get('uzly'), list):
        return {'error': 'overwatch_inventory must be an object with a list of nodes (uzly)'}
    if state.agent_category(host) != 'overwatch':
        return {'error': 'not registered as an Overwatch reporter'}
    cluster = _safe_part(inventory.get('cluster'), 64) or host
    if not state_overwatch.may_report(host, cluster):
        utils.log_message('[overwatch] %s reports cluster %s, which belongs to another reporter — rejected' % (host, cluster))
        return {'error': 'the cluster belongs to another reporter'}
    return {'written': state_overwatch.save_nodes(cluster, [n for n in inventory['uzly'][:MAX_NODES] if isinstance(n, dict)],
                                                  reported_by=host)}


def create_blueprint(service):
    bp = Blueprint('overwatch', __name__)

    @bp.route('/api/overwatch/ingest', methods=['POST'])
    def overwatch_ingest():
        if not utils.security.check_rate_limit(get_real_ip(), 'ingest'):
            return jsonify({'status': 'error', 'error': 'rate limit exceeded'}), 429
        # Before the body (up to 16 MB) is read: a token of no machine gets nothing. A reporter that cannot set
        # headers sends it in the body, which then has to be small.
        header = request.headers.get('X-Overwatch-Token') or ''
        if header:
            shared_token = str(getattr(config, 'AUTO_REGISTER_TOKEN', '') or '')
            readable = (bool(shared_token) and hmac.compare_digest(header.encode("utf-8", "replace"), shared_token.encode("utf-8", "replace"))) \
                or state.token_known(header)
        else:
            readable = request.content_length is not None and request.content_length <= MAX_UNAUTHENTICATED_BODY
        if not readable:
            utils.log_message('[overwatch] unauthorized report from %s' % get_real_ip())
            return jsonify({'status': 'unauthorized'}), 401
        body = utils.request_json(request, force=True)
        if not isinstance(body, dict):
            return jsonify({'status': 'error', 'error': 'expected a JSON object'}), 400

        host = _safe_part(body.get('host'), 128)
        if not host:
            return jsonify({'status': 'error', 'error': 'missing host'}), 400

        # The token is verified against the agents table so revocation lives in
        # one place. The header takes precedence; the body is accepted for
        # reporters that cannot set headers.
        token = request.headers.get('X-Overwatch-Token') or body.get('token') or ''
        # Auto-registration with the shared token (auto_register_token), same
        # as for agents: a NEW host registers and gets its own token
        # (issued_token in the response); for an already registered host the
        # shared token is valid only while it waits for approval and has not reported
        # with its own — otherwise anyone with it could impersonate an existing reporter.
        issued = None
        shared = str(getattr(config, 'AUTO_REGISTER_TOKEN', '') or '')
        if token and shared and hmac.compare_digest(str(token).encode("utf-8", "replace"), shared.encode("utf-8", "replace")):
            if not _valid_host(host):
                return jsonify({'status': 'unauthorized'}), 401
            row = state.agent_token_row(host)
            if row is None:
                issued = secrets.token_hex(32)
                state.register_new_agent(host, issued, category='overwatch', approved=False)
                _pending_refresh(host)
                utils.log_message('[overwatch] %s auto-registered, waiting for approval' % host)
            elif row[1] or state.is_agent_approved(host):
                utils.log_message('[overwatch] shared token for %s, which is approved or already has its own '
                                  '— rejected' % host)
                return jsonify({'status': 'unauthorized'}), 401
            else:
                # Waiting for approval, own token not used yet: a fresh one is issued instead of
                # handing out the stored one (whoever has the shared token would get
                # it silently). A reporter that already had the old one gets 401 and
                # registers again — visible, not silent.
                issued = secrets.token_hex(32)
                state.register_new_agent(host, issued, category='overwatch')
                utils.log_message('[overwatch] %s: new token issued (shared token, own not used yet)' % host)
        elif not token or not state.verify_agent_token(host, token):
            utils.log_message('[overwatch] unauthorized report from %s' % host)
            return jsonify({'status': 'unauthorized'}), 401
        else:
            state.mark_token_issued(host)

        if not state.is_agent_approved(host):
            state.note_waiting_agent(host)
            # Same as for agents: it gets its own token, nothing it sends is stored until a person approves it.
            return jsonify({'status': 'pending_approval', **({'issued_token': issued} if issued else {})})

        # A valid token is not enough: any agent has one, and a report can close findings of a real reporter.
        if state.agent_category(host) != 'overwatch':
            utils.log_message('[overwatch] %s is not registered as a reporter — rejected' % host)
            return jsonify({'status': 'forbidden', 'error': 'not registered as an Overwatch reporter'}), 403

        cluster = _safe_part(body.get('cluster'), 64)
        if not state_overwatch.may_report(host, cluster or host):
            utils.log_message('[overwatch] %s reports cluster %s, which belongs to another reporter — rejected. When it is '
                              'meant so, delete one of them in the list of agents.' % (host, cluster))
            return jsonify({'status': 'forbidden', 'error': 'the cluster belongs to another reporter'}), 403
        pass_name = _clean_text(body.get('pas'), 16) or 'rychly'

        nodes = body.get('uzly')
        if nodes is not None and not isinstance(nodes, list):
            return jsonify({'status': 'error', 'error': 'uzly must be a list'}), 400
        findings = body.get('nalezy')
        if findings is not None and not isinstance(findings, list):
            return jsonify({'status': 'error', 'error': 'nalezy must be a list'}), 400

        # 1) Node inventory
        written = 0
        if nodes:
            if not cluster:
                return jsonify({'status': 'error',
                                'error': 'nodes without a cluster cannot be stored'}), 400
            written = state_overwatch.save_nodes(cluster, nodes[:MAX_NODES],
                                                reported_by=host)

        # 2) Findings as issues
        now = datetime.now(timezone.utc).isoformat()
        current = set()
        created = 0
        for n in (findings or [])[:MAX_FINDINGS]:
            if not isinstance(n, dict):
                continue
            finding_key = _safe_part(n.get('klic'), 160)
            if not finding_key:
                continue
            severity = _clean_text(n.get('zavaznost'), 16)
            if severity not in SEVERITIES:
                severity = 'warning'
            message = _clean_text(n.get('zprava'), 2000)

            issue_key = 'OVERWATCH|%s|%s' % (cluster or host, finding_key)
            current.add(issue_key)

            # The first part of the key is the area, used as plugin_name — the
            # channel is assigned by it (utils.channel_for_plugin).
            area = finding_key.split(':')[0] or 'overwatch'
            channel = utils.channel_for_plugin('overwatch_%s' % area)

            state.save_problem(issue_key, {
                'status': 'active',
                'channel_type': channel,
                'host': host,
                'last_line': message,
                'plugin_name': 'overwatch_%s' % area,
                'db_severity': severity,
                'last_seen': now,
                'missing_count': 0,
            })
            created += 1

        # 3) What stopped being reported is resolved — but only in the areas
        #    this report evaluated. Otherwise a fast pass would close the
        #    findings of a slow one just because it did not mention them.
        areas = body.get('oblasti')
        closed = 0
        if isinstance(areas, list) and areas:
            cleaned = [_safe_part(o, 64) for o in areas if o]
            for key in state_overwatch.active_finding_keys(cluster or host, cleaned):
                if key not in current:
                    state.resolve_problem(key, reason='overwatch_recovered')
                    closed += 1

        return jsonify({
            'status': 'ok',
            **({'issued_token': issued} if issued else {}),
            'uzlu': written,
            'nalezu': created,
            'uzavreno': closed,
            'pas': pass_name,
        })

    @bp.route('/api/v1/clusters/summary', methods=['GET'])
    @bp.route('/api/v1/clusters/<cluster>/summary', methods=['GET'])
    @requires_auth
    def cluster_summary_v1(cluster=None):
        """Scheduler nodes, login/management hosts and their findings per cluster (read-only, for reporting tools)."""
        # users and keys with a machine scope do not get here (scope_policy): a filtered list would read as "all is well"
        out = cluster_summary.build(_safe_part(cluster, 64) if cluster is not None else None,
                                    ignored=set(getattr(service, 'ignored_issues', None) or ()),
                                    see_root=not scope_policy.root_hidden(),
                                    lang=request.args.get('lang') or 'cs')
        if out is None:
            return jsonify({'error': 'Not found'}), 404
        return jsonify(out)

    # --- Reads for the UI -----------------------------------------------
    # The inventory is an infrastructure overview, not security data, so any
    # logged-in user may read it, including viewers.

    @bp.route('/api/overwatch/summary', methods=['GET'])
    @requires_auth
    def overwatch_summary():
        out = state_overwatch.summary()
        if _scoped():
            vis = _visible_clusters()
            out['clustery'] = [c for c in out['clustery'] if c['cluster'] in vis]
            out['uzlu'] = sum(c['uzlu'] for c in out['clustery'])
            out['vadnych'] = sum(c['vadnych'] for c in out['clustery'])
        return jsonify(out)

    @bp.route('/api/overwatch/reporters', methods=['GET'])
    @requires_auth
    def overwatch_reporters():
        rows = state_overwatch.reporters()
        if _scoped():
            from .. import scope_policy
            rows = [r for r in rows if scope_policy.allow_row(r['host'], r.get('cluster'))]
        return jsonify({'reporters': rows})

    @bp.route('/api/overwatch/detail', methods=['GET'])
    @requires_auth
    def overwatch_detail():
        host = _safe_part(request.args.get('host'), 128)
        if not host:
            return jsonify({'error': 'missing host'}), 400
        lang = 'en' if (request.args.get('lang') or 'cs') == 'en' else 'cs'
        if _scoped():
            from .. import scope_policy
            rep = next((r for r in state_overwatch.reporters() if r['host'].lower() == host.lower()), None)
            if not rep or not scope_policy.allow_row(rep['host'], rep.get('cluster')):
                return jsonify({'error': 'Not found'}), 404
        out = state_overwatch.detail(host, getattr(g, 'user_role', ''), lang)
        if out.get('agent'):
            row = next((a for a in state.get_all_agents() if str(a.get('hostname', '')).lower() == host.lower()), {})
            out['agent'] = dict(out['agent'], privilege=privilege.shown(row.get('privilege')))
        return jsonify(out)

    @bp.route('/api/overwatch/nodes', methods=['GET'])
    @requires_auth
    def overwatch_nodes():
        cluster = _safe_part(request.args.get('cluster'), 64)
        jen_vadne = request.args.get('jen_vadne') in ('1', 'true', 'yes')
        limit = int_param(request.args.get('limit'), 2000, 1, 20000)
        nodes = state_overwatch.nodes(cluster=cluster, faulty_only=jen_vadne, limit=limit)
        if _scoped():
            vis = _visible_clusters()
            nodes = [n for n in nodes if n['cluster'] in vis]
        if _scoped() and cluster and cluster not in _visible_clusters():
            cluster = ''                         # do not echo a cluster the user may not see
        return jsonify({'count': len(nodes), 'nodes': nodes,
                        'cluster': cluster, 'jen_vadne': jen_vadne})

    return bp
