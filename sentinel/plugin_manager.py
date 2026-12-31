import functools
import hashlib
import importlib.util
import fnmatch
import re
import os
import sys
import time
from . import config, utils

"""
Sentinel Plugin Manager v2026.05.001
Handles dynamic imports from absolute paths and line dispatching to agnostic plugins.
"""

active_plugins = []

SELF_CHECK_KEY = "SENTINEL|detectors_missing"
STALE_INPUT_KEY = "SENTINEL|stale_input"
BAD_OK_KEY = "SENTINEL|bad_ok_match"


def _report_load_result():
    """Opens an issue when a detector required by the config did not load.

    Without this, Sentinel happily reported OK after the detector files were deleted:
    the config wanted 12 detectors, 0 loaded, only one log line for each —
    and since nobody dispatched to them, their issues were cleaned up as
    resolved within an hour. It looked as if the infrastructure was fine.
    """
    expected = {d.get("plugin") for d in (config.DETECTORS or [])
                if d.get("enabled", True) and d.get("plugin") and d.get("match_pattern")}
    loaded = {inst.name for _, inst in active_plugins}
    missing = sorted(expected - loaded)

    try:
        from . import state
        if missing:
            state.save_problem(SELF_CHECK_KEY, {
                'status': 'active',
                'channel_type': 'infra',
                'plugin_name': 'sentinel_self_check',
                'host': 'sentinel',
                # Message text is matched by finding_text — keep as is.
                'last_line': (f"Nenačetlo se {len(missing)} z {len(expected)} detektorů "
                              f"z config.yaml: {', '.join(missing)}. "
                              f"Logy, které mají na starost, nikdo nezpracovává."),
            })
            state.set_issue_severity(SELF_CHECK_KEY, 'critical')
        else:
            state.resolve_problem(SELF_CHECK_KEY, reason='detectors_loaded')
    except Exception as e:
        # The self-check must not break startup, but must not fail silently either
        utils.log_message(f"[!] PluginManager: self-check failed: {e}")

    if missing:
        utils.log_message(f"[!] PluginManager: CRITICAL — not loaded {len(missing)}/{len(expected)} "
                          f"detectors: {', '.join(missing)}")


# Only the end of a log is searched for a success line, and only the start of a
# line: ok_match is run by Python's backtracking engine, which has no time limit.
_OK_TAIL_BYTES = 256 * 1024
_OK_LINE_CHARS = 2000


def _repeats_nested(tree, inside=False) -> bool:
    """True for a repetition inside a repetition, the shape that backtracks exponentially."""
    for item in tree:
        if isinstance(item, tuple) and len(item) == 2 and str(item[0]).endswith("_REPEAT"):
            _low, high, sub = item[1]
            many = high > 10
            if (many and inside) or _repeats_nested(sub, inside or many):
                return True
        elif isinstance(item, (tuple, list)) or type(item).__name__ == "SubPattern":
            if _repeats_nested(item, inside):
                return True
    return False


@functools.lru_cache(maxsize=64)
def _compile_ok(pattern: str):
    try:
        rx = re.compile(pattern)
        try:
            from re import _parser          # Python 3.11+
        except ImportError:
            import sre_parse as _parser
        if _repeats_nested(_parser.parse(pattern)):
            raise ValueError("nested repetition could hang on a long line")
        return rx
    except Exception as e:
        utils.log_message(f"[!] pattern {pattern!r} ignored: {e}")
        return None


def _ok_regex(det):
    """The detector's ok_match, or None (not set or unusable: file age alone is checked)."""
    pattern = det.get("ok_match")
    return _compile_ok(pattern) if isinstance(pattern, str) and pattern else None


def _checked_detectors():
    """(config entry, threshold in hours, threshold set on the detector) of loaded, checked detectors."""
    default = float(getattr(config, "INPUT_STALE_HOURS", 24) or 0)
    loaded = {inst.name for _, inst in active_plugins}
    for d in config.DETECTORS or []:
        name, pattern = d.get("plugin"), d.get("match_pattern")
        if not name or not pattern or name not in loaded or not d.get("enabled", True):
            continue
        explicit = d.get("stale_hours") is not None
        try:
            threshold = float(d["stale_hours"]) if explicit else default
        except (TypeError, ValueError):
            threshold, explicit = default, False
        if threshold > 0:
            yield d, threshold, explicit


def _ok_setting(det, rx, fname: str) -> str:
    digest = hashlib.sha1(rx.pattern.encode("utf-8", "replace")).hexdigest()[:8]
    return f"stale_ok|{det['plugin']}|{det['match_pattern']}|{digest}|{fname}"


def _last_ok(setting: str) -> float:
    from . import state
    try:
        return float(state.get_setting(setting, 0) or 0)
    except (TypeError, ValueError):
        return 0.0


def _has_ok(rx, lines) -> bool:
    return any(rx.search(line[:_OK_LINE_CHARS].rstrip("\r\n")) for line in reversed(lines))


def _store_ok(setting: str, ts: float):
    from . import state
    if ts > _last_ok(setting) + 60:          # a busy log must not write the database on every line
        state.set_setting(setting, str(ts))


def record_ok(file_path: str, lines: list, mtime: float = None):
    """Remembers when a success line (ok_match) last arrived, by the file's time of change."""
    fname = os.path.basename(file_path)
    for d, _threshold, _explicit in _checked_detectors():
        rx = _ok_regex(d)
        if rx and fnmatch.fnmatch(fname, d["match_pattern"]) and _has_ok(rx, lines):
            _store_ok(_ok_setting(d, rx, fname), mtime or os.path.getmtime(file_path))


def _file_last_ok(det, rx, fname: str, mtime: float) -> float:
    """Time of the last success in one file, 0 = none known.

    Normally recorded as lines arrive (record_ok). The file itself is read only when
    nothing is recorded yet, or when it is a snapshot: its content is the current
    state and a rewrite of the same length is not necessarily dispatched.
    """
    from . import watcher
    setting = _ok_setting(det, rx, fname)
    last = _last_ok(setting)
    path = os.path.join(config.LOG_DIR, fname)
    if mtime > last and (not last or watcher.is_snapshot_file(path)):
        try:
            with open(path, "rb") as f:
                f.seek(max(0, os.fstat(f.fileno()).st_size - _OK_TAIL_BYTES))
                lines = f.read(_OK_TAIL_BYTES).decode("utf-8", "replace").split("\n")
        except OSError:
            return last
        if _has_ok(rx, lines):
            _store_ok(setting, mtime)
            return mtime
    return last


def _finding_id(det, names):
    """(key suffix, name in the message) of a detector; the pattern tells two entries of one plugin apart."""
    name, pattern = det["plugin"], det["match_pattern"]
    return (f"{name}|{pattern}", f"{name} / {pattern}") if names.count(name) > 1 else (name, name)


def stale_detectors(now=None, explicit_only=False):
    """Loaded detectors whose input stopped coming: {finding key: message}, None = cannot tell.

    The load check (above) cannot tell that a detector stopped receiving data — after
    collection was switched off, six detectors read the same files for two days and
    Sentinel reported OK. A detector without a single file is reported only when it
    has its own stale_hours (a source that writes only on an event has not written
    anything yet). With ok_match the input is fresh only if a success line arrived.
    explicit_only: judge just the detectors that have their own stale_hours.
    """
    now = now or time.time()
    try:
        files = os.listdir(config.LOG_DIR)
    except OSError:
        return None
    checked = list(_checked_detectors())
    names = [d["plugin"] for d, _, _ in checked]
    out = {}
    for d, threshold, explicit in checked:
        if explicit_only and not explicit:
            continue
        name, pattern, rx = d["plugin"], d["match_pattern"], _ok_regex(d)
        suffix, label = _finding_id(d, names)
        key = f"{STALE_INPUT_KEY}|{suffix}"
        mtimes = {}
        for f in files:
            if fnmatch.fnmatch(f, pattern):
                try:
                    mtimes[f] = os.path.getmtime(os.path.join(config.LOG_DIR, f))
                except OSError:
                    pass
        # Message texts are matched by finding_text — keep as they are.
        if not mtimes:
            if explicit:
                out[key] = f"Zdroj {label}: zadny vstupni soubor {pattern}. Zdroj dat nic nezapsal."
            continue
        if d.get("stale_per_file"):
            groups = [(f"{STALE_INPUT_KEY}|{name}|{f}", f"{name} / {f}", [f]) for f in sorted(mtimes)]
        else:
            groups = [(key, label, list(mtimes))]
        for g_key, g_label, members in groups:
            newest = max(mtimes[f] for f in members)
            last = max(_file_last_ok(d, rx, f, mtimes[f]) for f in members) if rx else None
            if now - newest > threshold * 3600:
                out[g_key] = (f"Zdroj {g_label}: zadna nova data {int((now - newest) // 3600)} h. "
                              "Vstupni log se nemeni — zdroj dat nejspis prestal zapisovat.")
            elif rx and now - last > threshold * 3600:
                since = f"{int((now - last) // 3600)} h" if last else "zatim"
                out[g_key] = (f"Zdroj {g_label}: {since} zadny uspesny zaznam. "
                              "Sber nejspis konci chybou.")
    return out


def rejected_ok_matches():
    """{finding key: message} of checked detectors whose ok_match cannot be used."""
    checked = [d for d, _threshold, _explicit in _checked_detectors()]
    names = [d["plugin"] for d in checked]
    out = {}
    for d in checked:
        if d.get("ok_match") not in (None, "") and not _ok_regex(d):
            suffix, label = _finding_id(d, names)
            # Message text is matched by finding_text — keep as is.
            out[f"{BAD_OK_KEY}|{suffix}"] = (f"Detektor {label}: ok_match nelze pouzit. "
                                             "Hlida se jen stari vstupniho souboru.")
    return out


def _open_keys(prefix):
    from .state_base import _get_conn, prefix_range
    conn = _get_conn()
    try:
        return [r[0] for r in conn.execute("SELECT key FROM problems WHERE key = ? OR (key >= ? AND key < ?)",
                                           (prefix, *prefix_range(prefix + "|")))]
    finally:
        conn.close()


def report_stale_inputs():
    """Opens / resolves SENTINEL|stale_input|<detector> findings according to stale_detectors(), and
    SENTINEL|bad_ok_match|<detector> for success lines that cannot be used."""
    from . import state
    stale = stale_detectors()
    if stale is None:
        return {}
    # Up to 2026.12.178 there was one finding for all detectors; it is closed here.
    # Someone who ignored it does not want the default check; a stale_hours set on a detector still applies.
    if state.is_ignored(STALE_INPUT_KEY):
        stale = stale_detectors(explicit_only=True) or {}
    for key in _open_keys(STALE_INPUT_KEY):
        if key not in stale:
            state.resolve_problem(key, reason="inputs_split" if key == STALE_INPUT_KEY else "inputs_fresh")
    bad = rejected_ok_matches()
    for key in _open_keys(BAD_OK_KEY):
        if key not in bad:
            state.resolve_problem(key, reason="config_fixed")
    for key, message in {**stale, **bad}.items():
        state.save_problem(key, {
            'status': 'active',
            'channel_type': 'infra',
            'plugin_name': 'sentinel_self_check',
            'host': 'sentinel',
            'last_line': message,
        })
        state.set_issue_severity(key, 'medium')
    return stale


def _plugin_dirs():
    """Detector directories, in search order.

    Only the basics stay in Sentinel; other detector packages install into their
    own directories.
    That is why `plugin_dir` in config.yaml may also be a list. A single string
    behaves as before.
    """
    raw = getattr(config, "PLUGIN_DIR", None) or os.path.join(config.SCRIPT_DIR, "plugins")
    dirs = [raw] if isinstance(raw, str) else list(raw)
    return [d for d in dirs if d]


def _find_plugin(p_name, dirs):
    """First directory containing the detector. Order decides on a name clash."""
    for d in dirs:
        path = os.path.join(d, f"{p_name}.py")
        if os.path.exists(path):
            return path
    return None


def load_plugins():
    """Initializes plugins based on config.DETECTORS and config.PLUGIN_DIR."""
    active_plugins.clear()

    if not config.DETECTORS:
        utils.log_message("PluginManager: No detectors defined in config.yaml.")
        return

    # Make sure the project root (/opt/sentinel-commander) is on sys.path
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if project_root not in sys.path:
        sys.path.insert(0, project_root)

    plugin_dirs = _plugin_dirs()

    for det_conf in config.DETECTORS:
        if not det_conf.get("enabled", True):
            continue

        p_name = det_conf.get("plugin")
        pattern = det_conf.get("match_pattern")
        
        if not p_name or not pattern:
            continue

        plugin_path = _find_plugin(p_name, plugin_dirs)

        if not plugin_path:
            utils.log_message(f"[!] PluginManager: Plugin '{p_name}.py' not found in: "
                              f"{', '.join(plugin_dirs)}")
            continue

        try:
            # ---> KEY FIX: simulate an official package
            # Make Python believe the plugin is part of "sentinel.plugins"
            full_module_name = f"sentinel.plugins.{p_name}"

            spec = importlib.util.spec_from_file_location(full_module_name, plugin_path)
            module = importlib.util.module_from_spec(spec)

            # Register in the global module dict – THIS IS WHAT MAKES RELATIVE IMPORTS WORK (from . import base)
            sys.modules[full_module_name] = module

            spec.loader.exec_module(module)

            # 334: check declared dependencies — a plugin may have
            # REQUIREMENTS = ["psutil", ...]; a missing module = the plugin is not loaded,
            # with a clear message instead of an ImportError somewhere at runtime
            missing = [req for req in getattr(module, 'REQUIREMENTS', [])
                       if importlib.util.find_spec(str(req)) is None]
            if missing:
                utils.log_message(
                    f"[!] PluginManager: '{p_name}' requires missing modules: "
                    f"{', '.join(missing)} — pip install {' '.join(missing)}; plugin skipped"
                )
                continue

            plugin_class = getattr(module, "Detector")
            instance = plugin_class(name=p_name, config_params=det_conf.get("params", {}))
            
            regex = re.compile(fnmatch.translate(pattern))
            active_plugins.append((regex, instance))
            
            utils.log_message(f"PluginManager: Loaded '{p_name}' for '{pattern}'")
            
        except AttributeError as e:
             utils.log_message(f"[!] PluginManager: Plugin '{p_name}' is missing 'Detector' class: {e}")
        except Exception as e:
            utils.log_message(f"[!] PluginManager: Error loading '{p_name}': {e}")

    _report_load_result()

# ── Custom patterns (Pattern Editor) ───────────────────────────────────────
# An enabled pattern is matched against the log lines its detector reads (the
# plugin field), and on a match opens a finding in the configured channel. Patterns
# used to be only stored and no detection used them.
_CUSTOM_TTL_S = 30
_custom_cache = {"ts": 0.0, "items": []}
_CUSTOM_CHANNELS = ("agent", "security", "infra", "root")


def invalidate_custom_patterns():
    _custom_cache["ts"] = 0.0


def _custom_patterns():
    import time as _t
    if _t.time() - _custom_cache["ts"] < _CUSTOM_TTL_S:
        return _custom_cache["items"]
    items = []
    try:
        from . import state as _state
        for p in _state.get_custom_patterns():
            if not p.get("enabled"):
                continue
            try:
                items.append((p, re.compile(p.get("pattern") or "")))
            except re.error:
                continue
    except Exception as e:
        utils.log_message(f"[!] Failed to load custom patterns: {e}")
    _custom_cache.update(ts=_t.time(), items=items)
    return items


def _apply_custom_patterns(plugin_name: str, lines: list, file_path: str):
    patterns = [(p, rx) for p, rx in _custom_patterns()
             if str(p.get("plugin", "")).lower() == str(plugin_name).lower()]
    if not patterns:
        return
    from datetime import datetime, timezone
    from . import api as _api
    for p, rx in patterns:
        match = None
        if not _compile_ok(rx.pattern):          # one saved before nested repetition was refused
            continue
        for line in lines:
            if rx.search(line[:_OK_LINE_CHARS]):
                match = line.rstrip()
        if match is None:
            continue
        channel = p.get("channel") if p.get("channel") in _CUSTOM_CHANNELS else "agent"
        _api.report_problem(f"PATTERN|{p['id']}|{os.path.basename(file_path)}", {
            "status": "active",
            "message": f"{p.get('name')}: {match[:300]}",
            "last_line": match[:1000],
            "channel_type": channel,
            "severity": "WARNING",
            "host": "",
            "log_file": file_path,
            "plugin_name": "custom_pattern",
            "last_seen": datetime.now(timezone.utc).isoformat(),
        })


# A detector that fails on every input reads its log and finds nothing in it, which looks exactly like "all is well".
FAILING_KEY = "SENTINEL|detector_failing"
FAILS_IN_A_ROW = 3
_fails = {}                       # detector -> [failures in a row, time of the last report]; missing = not judged yet


def _note_result(name, error=None):
    known = name in _fails
    entry = _fails.setdefault(name, [0, 0.0])
    before, entry[0] = entry[0], entry[0] + 1 if error else 0
    if not error and known and not before:
        return
    from . import state
    key = f"{FAILING_KEY}|{name}"
    if error:
        if entry[0] < FAILS_IN_A_ROW or 0 <= time.time() - entry[1] < 3600:
            return
        entry[1] = time.time()
        state.save_problem(key, {
            'status': 'active', 'channel_type': 'infra', 'plugin_name': 'sentinel_self_check', 'host': 'sentinel',
            'severity': 'high',
            # Message text is matched by finding_text — keep as is.
            'last_line': f"Detektor {name}: zpracovani {FAILS_IN_A_ROW}x po sobe skoncilo chybou ({type(error).__name__}: "
                         f"{str(error)[:200]}). Jeho log nikdo nevyhodnocuje.",
        })
        state.set_issue_severity(key, 'high')
    elif state.get_problem(key):
        entry[1] = 0.0
        state.resolve_problem(key, reason='detector_works')


def dispatch(file_path: str, lines: list, mtime: float = None):
    """Dispatches lines to all plugins matching the file pattern.

    mtime: when the lines were written, if not the time of change of file_path (rotated logs).
    """
    fname = os.path.basename(file_path)
    try:
        record_ok(file_path, lines, mtime)
    except Exception as e:
        utils.log_message(f"[!] ok_match check of {fname} failed: {e}")
    handled = False
    for regex, plugin in active_plugins:
        if regex.match(fname):
            handled = True
            try:
                plugin.process(lines, file_path)
                failure = None
            except Exception as e:
                failure = e
                utils.log_message(f"[!] Runtime error in plugin {plugin.name}: {e}")
            try:
                _note_result(plugin.name, failure)
            except Exception as e:
                utils.log_message(f"[!] Result of plugin {plugin.name} not recorded: {e}")
            try:
                _apply_custom_patterns(plugin.name, lines, file_path)
            except Exception as e:
                utils.log_message(f"[!] Custom pattern for {plugin.name} failed: {e}")

    # 466: a file no plugin watches — a missing alert is invisible,
    # so at least keep a sample of lines that look like a problem.
    # It must not break or slow down the watcher, hence its own try and a cheap test.
    if not handled:
        try:
            from . import unmatched
            unmatched.record(file_path, lines)
        except Exception as e:
            utils.log_message(f"[466] sampling of unmatched lines failed: {e}")
