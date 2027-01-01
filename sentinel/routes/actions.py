import logging
import json
import os
import re
import signal
import subprocess
import threading
from flask import Blueprint, request, jsonify, g, Response
from ..auth import actor, requires_auth, int_param
from .. import state, config, actions, scope_policy
from .errors import api_failure

logger = logging.getLogger("sentinel.chat")

# 282: Validate hostname/IP before the SSH call — prevents injection via the host parameter
_HOST_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,253}$')


def _allowlist_forbidden():
    """A rule in the allowlist lets a command run as root on the hosts, so only a
    superadmin may change it (an admin could otherwise allow himself anything)."""
    from flask import jsonify
    from ..ai_runtime import request_lang
    msg = ("Only a superadmin may change the allowed commands."
           if request_lang() == "en" else "Povolené příkazy smí měnit jen superadmin.")
    return jsonify({"status": "error", "reply": msg}), 403

def _valid_host(host: str) -> bool:
    return bool(host) and bool(_HOST_RE.fullmatch(host))


def _without_root(rows):
    """Proposals made for a ROOT finding carry its text and command: not for those who may not read that channel."""
    if not scope_policy.root_hidden():
        return rows
    return [r for r in rows if not scope_policy.is_root({"key": r.get("problem_key") or ""})]


def create_blueprint(service):
    bp = Blueprint('actions', __name__)

    @bp.route('/api/v1/actions', methods=['GET'])
    @requires_auth
    def api_v1_actions_list():
        """List AI-proposed actions. Defaults to pending+dry_run (the review queue).

        Query params:
          status — filter by status (default 'pending'; pass 'all' to skip)
          mode   — filter by mode   (default 'dry_run';  pass 'all' to skip)
        """
        status = request.args.get('status', 'pending')
        mode = request.args.get('mode', 'dry_run')
        actions_list = state.list_actions(
            status=None if status == 'all' else status,
            mode=None if mode == 'all' else mode,
        )
        actions_list = _without_root(actions_list)
        for a in actions_list:                   # with infrastructure_mapping it is not the node itself
            a["target"] = actions._resolve_ssh_target(a.get("cluster"), a.get("node"))[0]
        return jsonify({"status": "ok", "actions": actions_list})

    @bp.route('/api/v1/actions/<int:aid>/audit', methods=['GET'])
    @requires_auth
    def api_v1_action_audit(aid):
        action = state.get_action(aid)
        if action and not _without_root([action]):
            return jsonify({"error": "Forbidden"}), 403
        return jsonify({"status": "ok", "audit": state.get_action_audit(aid)})

    @bp.route('/api/actions/audit_log', methods=['GET'])
    @requires_auth
    def api_actions_audit_log():
        """Overall action audit log (all records, newest first)."""
        limit = int_param(request.args.get('limit', 200), 200, 1, 500)
        try:
            conn = state._get_conn()
            conn.row_factory = state.sqlite3.Row
            rows = conn.execute("""
                SELECT aa.id, aa.action_id, aa.event, aa.actor, aa.at, aa.risk_score,
                       a.command, a.node, a.cluster, a.status as action_status, a.problem_key
                FROM action_audit aa
                LEFT JOIN actions a ON a.id = aa.action_id
                ORDER BY aa.at DESC LIMIT ?
            """, (limit,)).fetchall()
            conn.close()
            return jsonify({"status": "ok", "audit": _without_root([dict(r) for r in rows])})
        except Exception as e:
            logger.error(f"audit_log error: {e}")
            return api_failure(e, "message", status="error")

    @bp.route('/api/v1/actions/<int:aid>/review', methods=['POST'])
    @requires_auth
    def api_v1_action_review(aid):
        """Mark a dry-run action as human-reviewed (no execution)."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "reply": "⛔ Admin only."}), 403
        ok = state.mark_action_reviewed(aid, actor())
        if ok:
            service.log_event("action_review", f"Action {aid} marked reviewed", user=actor())
            return jsonify({"status": "ok"})
        return jsonify({"status": "error", "reply": "Action not pending or not found."}), 404

    @bp.route('/api/v1/actions/<int:aid>/delete', methods=['POST'])
    @requires_auth
    def api_v1_action_delete(aid):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "reply": "⛔ Admin only."}), 403
        ok = state.delete_action(aid)
        if ok:
            service.log_event("action_delete", f"Proposal {aid} deleted", user=actor())
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/v1/actions/<int:aid>/execute', methods=['POST'])
    @requires_auth
    def api_v1_action_execute(aid):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "reply": "⛔ Admin only."}), 403
        action = state.get_action(aid)
        if not action:
            return jsonify({"status": "error", "reply": "Action not found."}), 404
        shown = (request.get_json(silent=True) or {}).get('command')     # optional: what the person approved
        if not state.claim_action(aid, actor(), shown):
            now = state.get_action(aid) or {}
            if shown is not None and str(shown).split() != str(now.get('command')).split():
                text = "The command of this proposal has changed since it was shown. Look at it again."
            else:
                text = "Action is not open (already executed, rejected, running or older than a day)."
            return jsonify({"status": "error", "reply": text, "output": text}), 409
        state.approve_action_mode(aid)  # lift dry_run guard before executing
        try:
            ok, out = actions.run_ssh_command_real(action['cluster'], action['command'], action_id=aid)
        except Exception as e:                      # never left 'executing'
            ok, out = False, f"{type(e).__name__}: {e}"
        if ok and actions.is_simulated(out):
            state.update_action_status(aid, "simulated", output=out, executed_by=actor())
            state.log_action_event(aid, "simulated", actor=actor())
            service.log_event("action_execute", f"Action {aid} on {action['node']} simulated, nothing ran: {action['command']}",
                              user=actor())
            return jsonify({"status": "ok", "simulated": True, "output": out})
        if ok:
            state.update_action_status(aid, "executed", output=out, executed_by=actor())
            state.log_action_event(aid, "executed", actor=actor())
            service.log_event("action_execute", f"Action {aid} on {action['node']} executed: {action['command']}", user=actor())
            return jsonify({"status": "ok", "output": out})
        state.update_action_status(aid, actions.action_status(ok, out), output=out, executed_by=actor())
        service.log_event("action_execute", f"Action {aid} on {action['node']} did not succeed: {action['command']}", user=actor())
        return jsonify({"status": "error", "output": out})

    @bp.route('/api/v1/actions/<int:aid>/update-command', methods=['POST'])
    @requires_auth
    def api_v1_action_update_cmd(aid):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error"}), 403
        data = request.get_json(silent=True) or {}
        new_cmd = (data.get('command') or '').strip()
        if not new_cmd:
            return jsonify({"status": "error", "reply": "Command required."}), 400
        ok = state.update_action_command(aid, new_cmd, updated_by=actor())
        if ok:
            service.log_event("action_edit", f"Command of proposal {aid} changed to: {new_cmd}", user=actor())
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/v1/allowed-commands', methods=['GET'])
    @requires_auth
    def api_v1_allowed_cmds_list():
        return jsonify({"status": "ok", "rules": state.list_allowed_commands()})

    @bp.route('/api/v1/allowed-commands', methods=['POST'])
    @requires_auth
    def api_v1_allowed_cmds_add():
        if g.user_role != 'superadmin':
            return _allowlist_forbidden()
        data = request.get_json(silent=True) or {}
        pattern = (data.get('pattern') or '').strip()
        if not pattern:
            return jsonify({"status": "error", "reply": "Pattern required."}), 400
        rid = state.add_allowed_command(
            pattern=pattern,
            description=data.get('description', ''),
            auto_execute=bool(data.get('auto_execute', False)),
            risk_max=int(data.get('risk_max') or 30),
            note=data.get('note', ''),
        )
        service.log_event("allowed_cmd_add", f"Rule {rid} added: {pattern} (auto_execute={bool(data.get('auto_execute', False))})", user=actor())
        return jsonify({"status": "ok", "id": rid})

    @bp.route('/api/v1/allowed-commands/<int:rid>', methods=['PUT'])
    @requires_auth
    def api_v1_allowed_cmds_update(rid):
        if g.user_role != 'superadmin':
            return _allowlist_forbidden()
        data = request.get_json(silent=True) or {}
        ok = state.update_allowed_command(rid, **{
            k: v for k, v in data.items()
            if k in ('pattern', 'description', 'auto_execute', 'risk_max', 'note')
        })
        if ok:
            changed = ", ".join(f"{k}={data[k]}" for k in ('pattern', 'auto_execute', 'risk_max') if k in data)
            service.log_event("allowed_cmd_update", f"Rule {rid} changed: {changed}", user=actor())
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/v1/allowed-commands/<int:rid>', methods=['DELETE'])
    @requires_auth
    def api_v1_allowed_cmds_del(rid):
        if g.user_role != 'superadmin':
            return _allowlist_forbidden()
        pattern = next((r['pattern'] for r in state.list_allowed_commands() if r['id'] == rid), '')
        ok = state.delete_allowed_command(rid)
        if ok:
            service.log_event("allowed_cmd_delete", f"Rule {rid} deleted: {pattern}", user=actor())
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/ssh/execute', methods=['POST'])
    @requires_auth
    def api_ssh_execute():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden — admin and superadmin only"}), 403
        d = request.json or {}
        host = (d.get('host') or '').strip()
        command = (d.get('command') or '').strip()
        if not host or not command:
            return jsonify({"error": "host and command are required"}), 400
        if not _valid_host(host):
            return jsonify({"error": "Invalid hostname format"}), 400
        # 045: Multi-command support — split by ';', check each sub-command
        from sentinel import safety as _safety
        sub_cmds = [c.strip() for c in command.split(';') if c.strip()]
        if not sub_cmds:
            return jsonify({"error": "Empty command"}), 400
        for sc in sub_cmds:
            if _safety.is_blocked(sc):
                return jsonify({"error": f"Command blocked by the safety classifier: {sc}"}), 403
            if not state.check_command_allowed(sc):
                return jsonify({"error": f"Command is not in the allowlist: {sc}"}), 403
        try:
            from sentinel import actions as _actions
            # one by one: the check inside refuses a whole line with ';' even when every part is allowed
            results = [_actions.run_ssh_command_real(host, sc) for sc in sub_cmds]
            ok = all(r[0] for r in results)
            output = "\n".join(r[1] for r in results)
            state.log_ssh_execute(host, command, actor(), ok, output)
            logger.info(f"[ssh_execute] {actor()} → {host}: {command} → {'OK' if ok else 'FAIL'}")
            return jsonify({"status": "ok" if ok else "error", "output": output, "host": host, "command": command})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/v1/allowed-commands/export', methods=['GET'])
    @requires_auth
    def api_allowed_cmds_export():
        """048: Download allowed-commands as a JSON file."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error"}), 403
        rules = state.list_allowed_commands()
        # Strip auto-generated fields
        export = [{"pattern": r["pattern"], "description": r.get("description", ""),
                   "auto_execute": r.get("auto_execute", False),
                   "risk_max": r.get("risk_max", 30), "note": r.get("note", "")}
                  for r in rules]
        return Response(json.dumps(export, indent=2, ensure_ascii=False),
                        mimetype='application/json',
                        headers={'Content-Disposition': 'attachment; filename=allowed_commands.json'})

    @bp.route('/api/v1/allowed-commands/import', methods=['POST'])
    @requires_auth
    def api_allowed_cmds_import():
        """048: Upload allowed-commands from JSON. Mode: merge (default) or replace."""
        if g.user_role != 'superadmin':
            return _allowlist_forbidden()
        mode = request.args.get('mode', 'merge')
        try:
            rules = request.get_json(silent=True) or []
            if not isinstance(rules, list):
                return jsonify({"status": "error", "message": "Expected a JSON array"}), 400
            if mode == 'replace':
                # Delete the existing ones and import the new ones
                existing = state.list_allowed_commands()
                for r in existing:
                    state.delete_allowed_command(r['id'])
            added = 0
            for r in rules:
                pattern = str(r.get('pattern', '')).strip()
                if not pattern:
                    continue
                state.add_allowed_command(
                    pattern=pattern,
                    description=str(r.get('description', ''))[:200],
                    auto_execute=bool(r.get('auto_execute', False)),
                    risk_max=int(r.get('risk_max', 30)),
                    note=str(r.get('note', ''))[:200],
                )
                added += 1
            service.log_event("allowed_cmds_import", f"Imported {added} rules (mode={mode})", user=actor())
            return jsonify({"status": "ok", "imported": added, "mode": mode})
        except Exception as e:
            return api_failure(e, "message", status="error")

    @bp.route('/api/ssh/stream', methods=['POST'])
    @requires_auth
    def api_ssh_stream():
        """SSE streaming SSH execute — output arrives continuously instead of one blocking wait."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden — admin and superadmin only"}), 403
        d = request.json or {}
        host = (d.get('host') or '').strip()
        command = (d.get('command') or '').strip()
        if not host or not command:
            return jsonify({"error": "host and command are required"}), 400
        if not _valid_host(host):
            return jsonify({"error": "Invalid hostname format"}), 400

        from sentinel import safety as _safety
        for sc in [c.strip() for c in command.split(';') if c.strip()]:
            if _safety.is_blocked(sc):
                return jsonify({"error": f"Command blocked: {sc}"}), 403
            if not state.check_command_allowed(sc):
                return jsonify({"error": f"Command is not in the allowlist: {sc}"}), 403

        from sentinel import actions as _actions
        target, _reason = _actions._resolve_ssh_target(host)          # as /api/ssh/execute does
        if target is None:
            return jsonify({"error": f"'{host}' is a group, not a machine"}), 400
        # `g` is bound to the request context, but the generator runs only after the
        # view returns — touching g.username inside raises RuntimeError and cuts
        # the SSE connection in the middle of the command output.
        _exec_user = actor()
        if getattr(config, "ARGS", {}).get("DEBUG_MODE"):
            return Response(f"data: {json.dumps({'line': f'[DRY RUN] {command}', 'type': 'cmd', 'done': True})}\n\n",
                            mimetype='text/event-stream')

        def _generate():
            ssh_user = getattr(config, 'SSH_USER', 'root')
            ssh_key = getattr(config, 'SSH_KEY_PATH', '')
            jump = getattr(config, 'SSH_JUMP_HOST', '')

            from ..ssh_utils import build_ssh_cmd, ssh_env
            ssh_cmd = build_ssh_cmd(target, command, user=ssh_user, key=ssh_key, jump=jump)

            rc = proc = timer = None

            def _stop():
                try:
                    os.killpg(proc.pid, signal.SIGKILL)       # with the ssh of a jump host, which holds the pipe too
                except OSError:
                    pass

            _actions._audit_run(target, command, "started", _exec_user)
            try:
                yield f"data: {json.dumps({'line': f'$ {command}', 'type': 'cmd'})}\n\n"
                proc = subprocess.Popen(ssh_cmd, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, env=ssh_env(),
                                        start_new_session=True)
                timer = threading.Timer(_actions.LONG_TIMEOUT, _stop)
                timer.daemon = True
                timer.start()
                for line in proc.stdout:
                    yield f"data: {json.dumps({'line': line.rstrip(), 'type': 'out'})}\n\n"
                proc.wait()
                rc = proc.returncode
                yield f"data: {json.dumps({'done': True, 'rc': rc})}\n\n"
            except Exception as e:
                yield f"data: {json.dumps({'line': str(e), 'type': 'err', 'done': True})}\n\n"
            finally:                            # also when the window was closed before the end
                if timer:
                    timer.cancel()
                if proc and proc.poll() is None:
                    _stop()
                    proc.wait()
                state.log_ssh_execute(host, command, _exec_user, rc == 0,
                                      f"stream (rc={rc})" if rc is not None else "stream (closed before the end, result unknown)")

        return Response(_generate(), mimetype='text/event-stream',
                        headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})

    @bp.route('/api/ssh/batch', methods=['POST'])
    @requires_auth
    def api_ssh_batch():
        """145: Runs an SSH command in parallel on multiple hosts. Returns per-host results."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden — admin and superadmin only"}), 403
        d = request.json or {}
        raw, command = d.get('hosts') or [], d.get('command') or ''
        if not isinstance(raw, list) or not all(isinstance(h, str) for h in raw) or not isinstance(command, str):
            return jsonify({"error": "hosts[] and command must be text"}), 400
        hosts   = [h.strip() for h in raw if h.strip()]
        command = command.strip()
        if not hosts or not command:
            return jsonify({"error": "hosts[] and command are required"}), 400
        if len(hosts) > 50:
            return jsonify({"error": "Max 50 hosts at once"}), 400
        bad = [h for h in hosts if not _valid_host(h)]
        if bad:
            return jsonify({"error": f"Invalid hostname format: {', '.join(bad[:5])}"}), 400

        from sentinel import safety as _safety
        parts = [c.strip() for c in command.split(';') if c.strip()]
        if not parts:
            return jsonify({"error": "Empty command"}), 400
        for sc in parts:
            if _safety.is_blocked(sc):
                return jsonify({"error": f"Command blocked: {sc}"}), 403
            if not state.check_command_allowed(sc):
                return jsonify({"error": f"Command is not in the allowlist: {sc}"}), 403

        from concurrent.futures import ThreadPoolExecutor, as_completed
        from sentinel import actions as _actions

        _exec_user = actor()                  # `g` does not exist in the threads below

        def _run_one(host):
            # 297: Per-host timeout 15s in batch (the default 30s is too long with 50 hosts)
            # one by one, as for a single machine: the check inside refuses a whole line with ';'
            done = [_actions.run_ssh_command_real(host, part, timeout=15, actor=_exec_user) for part in parts]
            ok, out = all(r[0] for r in done), "\n".join(str(r[1]) for r in done)
            state.log_ssh_execute(host, command, _exec_user, ok, out)
            return {"host": host, "ok": ok, "output": out}

        results = []
        with ThreadPoolExecutor(max_workers=min(len(hosts), 10)) as pool:
            futures = {pool.submit(_run_one, h): h for h in hosts}
            for fut in as_completed(futures):
                try:
                    results.append(fut.result())
                except Exception as e:
                    results.append({"host": futures[fut], "ok": False, "output": str(e)})

        service.log_event("batch_ssh", f"cmd={command} hosts={','.join(hosts)}", user=actor())
        return jsonify({"status": "ok", "results": results, "command": command})

    return bp
