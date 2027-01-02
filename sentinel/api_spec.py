"""The public part of the API: everything under /api/v1.

Bodies, answers and errors of these paths are described here and merged into /api/openapi.json. The paths and the
fields described are a promise to the application, the console and integrations (docs/api.md): a field is added
freely, a path or a field is removed only after it was listed as deprecated.
"""

PUBLIC_PREFIX = "/api/v1/"

# "METHOD path" -> the version it was deprecated in. Marked `deprecated` in the spec and kept working.
DEPRECATED = {}

_STR, _INT, _BOOL, _OBJ = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}, {"type": "object"}


def _obj(required=(), **props):
    out = {"type": "object", "properties": props}
    if required:
        out["required"] = list(required)
    return out


def _arr(items):
    return {"type": "array", "items": items}


def _typed(names, schema):
    return {n: schema for n in names.split()}


ERRORS = {
    400: "The request is not valid",
    401: "No or wrong credentials",
    403: "The account, key or machine may not do this",
    404: "Not found",
    409: "The state changed in the meantime",
    413: "The body is too large",
    429: "Too many requests",
    503: "Not stored, send it again",
}

_ERROR = _obj(status=_STR, message=_STR, reply=_STR, error=_STR)
_STATUS = _obj(status={"type": "string", "enum": ["ok", "error"]})

_ISSUE = _obj(**_typed("key status text detector severity db_severity dbSeverity acknowledged_by assigned_to cleared_at "
                       "snoozed_until first_seen firstSeen last_seen lastSeen host cluster channel_type channelType "
                       "seznam plugin_name pluginName log_file logFile last_line lastLine", _STR),
              **_typed("occurrence_count occurrenceCount missing_count missingCount", _INT), ignored=_BOOL, view=_OBJ)
_COUNTS = _obj(**_typed("total critical high medium low info unknown", _INT))
_MACHINES = _obj(**_typed("total online offline waiting", _INT))
_EVENT = _obj(plugin=_STR, check_name=_STR, status=_STR, message=_STR, target=_STR, severity=_STR, event_ids=_arr(_STR))
_RULE = _obj(["pattern"], pattern=_STR, description=_STR, auto_execute=_BOOL, risk_max=_INT, note=_STR)
_SAVED_RULE = _obj(id=_INT, **_RULE["properties"])
_LANG = ("lang", {"type": "string", "enum": ["cs", "en"]}, "Language of the texts")

# (method, path) -> summary, query [(name, schema, description)], body, ok, errors
OPERATIONS = {
    ("get", "/api/v1/status"): dict(
        summary="Numbers only: open findings by severity and machines by state",
        ok=_obj(findings=_COUNTS, machines=_MACHINES, version=_STR, time=_STR), errors=(401, 403, 429)),
    ("get", "/api/v1/issues"): dict(
        summary="Open findings",
        query=[("include_ignored", _STR, "1: also findings the user hid, marked `ignored`"), _LANG],
        ok=_obj(status=_STR, issues=_arr(_ISSUE)), errors=(401, 403, 429)),
    ("get", "/api/v1/clusters/summary"): dict(
        summary="Scheduler nodes, login and management hosts and their findings per cluster", query=[_LANG],
        ok=_obj(generated=_STR, clusters=_arr(_obj(cluster=_STR, slurm=_OBJ, hosts=_arr(_OBJ)))), errors=(401, 403, 404, 429)),
    ("get", "/api/v1/clusters/{cluster}/summary"): dict(
        summary="The same for one cluster", query=[_LANG],
        ok=_obj(generated=_STR, clusters=_arr(_obj(cluster=_STR, slurm=_OBJ, hosts=_arr(_OBJ)))), errors=(401, 403, 404, 429)),
    ("post", "/api/v1/agent/ingest"): dict(
        summary="Report of one machine (the agent): token as Bearer or a signed request, may be gzip",
        body=_obj(["hostname"], hostname=_STR, kind=_STR, events=_arr(_EVENT), partial=_BOOL, agent_version=_STR,
                  os_name=_STR, os_id=_STR, metrics=_OBJ, coverage=_OBJ, privilege=_OBJ),
        ok=_obj(status={"type": "string", "enum": ["success", "pending_approval"]}, processed=_INT, message=_STR, issued_token=_STR),
        errors=(400, 401, 413, 429, 503)),
    ("post", "/api/v1/ingest/bulk"): dict(
        summary="Events of several machines in one request (at most 100), each with its own token",
        body=_obj(["alerts"], alerts=_arr(_obj(["hostname", "token"], hostname=_STR, token=_STR, events=_arr(_EVENT)))),
        ok=_obj(status=_STR, count=_INT, results=_arr(_obj(hostname=_STR, status=_STR, processed=_INT, message=_STR))),
        errors=(400, 413, 429)),
    ("get", "/api/v1/actions"): dict(
        summary="Proposed actions",
        query=[("status", _STR, "default `pending`, `all` for every one"), ("mode", _STR, "default `dry_run`, `all` for every one")],
        ok=_obj(status=_STR, actions=_arr(_OBJ)), errors=(401, 403, 429)),
    ("get", "/api/v1/actions/{aid}/audit"): dict(
        summary="History of one action", ok=_obj(status=_STR, audit=_arr(_OBJ)), errors=(401, 403, 429)),
    ("post", "/api/v1/actions/{aid}/review"): dict(
        summary="Mark a proposal as seen, nothing runs (admin)", ok=_STATUS, errors=(401, 403, 404, 429)),
    ("post", "/api/v1/actions/{aid}/delete"): dict(
        summary="Delete a proposal (admin)", ok=_STATUS, errors=(401, 403, 429)),
    ("post", "/api/v1/actions/{aid}/execute"): dict(
        summary="Run an approved proposal (admin)", body=_obj(command=_STR),
        ok=_obj(status=_STR, output=_STR, simulated=_BOOL), errors=(401, 403, 404, 409, 429)),
    ("post", "/api/v1/actions/{aid}/update-command"): dict(
        summary="Change the command of a proposal (admin)", body=_obj(["command"], command=_STR), ok=_STATUS,
        errors=(400, 401, 403, 429)),
    ("get", "/api/v1/allowed-commands"): dict(
        summary="Rules of allowed commands", ok=_obj(status=_STR, rules=_arr(_SAVED_RULE)), errors=(401, 403, 429)),
    ("post", "/api/v1/allowed-commands"): dict(
        summary="Add a rule (superadmin)", body=_RULE, ok=_obj(status=_STR, id=_INT), errors=(400, 401, 403, 429)),
    ("put", "/api/v1/allowed-commands/{rid}"): dict(
        summary="Change a rule (superadmin)", body=_obj(**_RULE["properties"]), ok=_STATUS, errors=(401, 403, 429)),
    ("delete", "/api/v1/allowed-commands/{rid}"): dict(
        summary="Delete a rule (superadmin)", ok=_STATUS, errors=(401, 403, 429)),
    ("get", "/api/v1/allowed-commands/export"): dict(
        summary="The rules as a file (admin)", ok=_arr(_RULE), errors=(401, 403, 429)),
    ("post", "/api/v1/allowed-commands/import"): dict(
        summary="Load rules from a file (superadmin)",
        query=[("mode", {"type": "string", "enum": ["merge", "replace"]}, "default `merge`")],
        body=_arr(_RULE), ok=_obj(status=_STR, imported=_INT, mode=_STR), errors=(400, 401, 403, 429)),
}


def _json(schema):
    return {"content": {"application/json": {"schema": schema}}}


def describe(method, path, op):
    """Completes one operation of the generated spec; paths outside the public part stay as they are."""
    if not path.startswith(PUBLIC_PREFIX):
        return op
    op["x-sentinel-public"] = True
    since = DEPRECATED.get(f"{method.upper()} {path}")
    if since:
        op["deprecated"] = True
        op["description"] = f"Deprecated since {since}."
    spec = OPERATIONS.get((method, path))
    if not spec:
        return op
    op["summary"] = spec["summary"]
    op["responses"] = {"200": dict(description="OK", **_json(spec["ok"]))}
    for code in spec["errors"]:
        op["responses"][str(code)] = dict(description=ERRORS[code], **_json(_ERROR))
    for name, schema, text in spec.get("query", ()):
        op.setdefault("parameters", []).append({"name": name, "in": "query", "schema": schema, "description": text})
    if "body" in spec:
        op["requestBody"] = dict(required=True, **_json(spec["body"]))
    return op
