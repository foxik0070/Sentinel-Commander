"""Self-check of the installation: settings that leave the instance open although nothing is "broken".

Each problem is its own finding `SENTINEL|insecure_install|<id>` (infra, with its own text and a concrete fix in
finding_text), opened when the problem is there and resolved when it is gone. It runs at start and every hour.
"""
import os
import stat

from . import config

KEY = "SENTINEL|insecure_install"
SEVERITY = {
    "weak_secret_key": "high",
    "initial_password": "medium",
    "plaintext_password": "low",
    "plain_http": "medium",
    "config_readable": "high",
    "secret_files": "high",
    "data_dir_open": "medium",
    "db_readable": "high",
    "ssh_key_open": "high",
    "ldap_plain": "medium",
}
_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _mode(path):
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return None


def _secret_files():
    """Files with secrets that must not be readable by anyone but their owner."""
    names = ("client_api_key", "secret_key", config.INITIAL_PASSWORD_FILE)
    out = []
    for d in {config.DATA_DIR, "/var/lib/sentinel-commander"}:
        for n in names:
            p = os.path.join(d, n)
            m = _mode(p)
            if m is not None and m & 0o077:
                out.append(f"{p} ({m:04o})")
    return sorted(out)


def _open_to_all(paths):
    """Of these files those every user of the machine can read: readable itself, in a directory they can enter."""
    out = []
    for p in paths:
        m, d = _mode(p), _mode(os.path.dirname(p) or ".")
        if m is not None and m & 0o004 and d is not None and d & 0o001:
            out.append(f"{p} ({m:04o})")
    return sorted(out)


def _databases_and_backups():
    from . import backup, state_base
    main = state_base._db_file()
    paths = []
    for d in {os.path.dirname(main) or ".", str(backup._cfg().get("dir") or os.path.join(os.path.dirname(main), "backups"))}:
        try:                                            # nothing is made here, unlike backup.directory()
            paths += [os.path.join(d, n) for n in os.listdir(d)
                      if n.endswith((".db", ".db-wal", ".db-journal")) or backup.NAME_RE.match(n)]
        except OSError:
            pass
    return paths


def check():
    """The problems found now: {id: detail}. Pure reading, changes nothing."""
    found = {}
    if getattr(config, "INITIAL_PASSWORD_ACTIVE", False):
        found["initial_password"] = os.path.join(config.DATA_DIR, config.INITIAL_PASSWORD_FILE)

    if getattr(config, "REFUSED_SECRET_KEY", ""):
        found["weak_secret_key"] = config.SECRET_KEY_FILE

    pw = str(config.WEB_PASS or "")
    if pw and not pw.startswith(("$2a$", "$2b$", "$2y$")) and "initial_password" not in found:
        found["plaintext_password"] = config.WEB_USER

    host = str(config.WEB_HOST if not isinstance(config.WEB_HOST, (list, tuple)) else (config.WEB_HOST or [""])[0])
    behind_proxy = any(p not in _LOOPBACK for p in (config.TRUSTED_PROXIES or []))
    if host not in _LOOPBACK and not config.HTTPS_ENABLED and not behind_proxy:
        found["plain_http"] = f"{host}:{config.WEB_PORT}"

    cfg = str(config.CONFIG_PATH)
    m = _mode(cfg)
    if m is not None and m & 0o004:
        found["config_readable"] = f"{cfg} ({m:04o})"

    bad = _secret_files()
    if bad:
        found["secret_files"] = ", ".join(bad)

    m = _mode(config.DATA_DIR)
    if m is not None and m & 0o005:
        found["data_dir_open"] = f"{config.DATA_DIR} ({m:04o})"

    bad = _open_to_all(_databases_and_backups())
    if bad:
        found["db_readable"] = ", ".join(bad[:6])

    key = str(getattr(config, "SSH_KEY_PATH", "") or "")
    m = _mode(key)
    if m is not None and m & 0o077:
        found["ssh_key_open"] = f"{key} ({m:04o})"

    if config.LDAP_ENABLED and not config.LDAP_USE_SSL and not str(config.LDAP_HOST).lower().startswith("ldaps://"):
        found["ldap_plain"] = str(config.LDAP_HOST)
    return found


def report():
    """Opens the findings for what is wrong and resolves the others. Returns what was found."""
    from . import selfcheck, state
    found = check()
    for cid, severity in SEVERITY.items():
        key = f"{KEY}|{cid}"
        if cid in found:
            kept, cap = selfcheck.low_cap(key, severity)
            state.save_problem(key, {
                "status": "active", "channel_type": "infra", "plugin_name": "sentinel_self_check",
                "host": "sentinel",
                # matched by finding_text: keep the beginning of the text as it is
                "last_line": f"Insecure installation [{cid}]: {found[cid]}", **cap,
            })
            state.set_issue_severity(key, kept)
        else:
            state.resolve_problem(key, reason="fixed")
    return found
