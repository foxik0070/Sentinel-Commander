"""Every finding text the server writes itself has a Czech and an English form (S-043).

A new literal `last_line` fails here until finding_text knows it. Texts that come from outside (syslog, webhooks,
detector plugins, the agent) and findings rendered from code and params are not covered by this scan.
"""
import ast
import glob
import os

from sentinel import finding_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# samples (expressions of an f-string read "7") whose language comes from elsewhere
ELSEWHERE = (
    "[7] 7: 7",                                            # syslog: the sender's own words
    "7 (7x událostí) Poslední: 7", "7 7",                  # detector plugins: the log line
    "IDS: 7 — 77 (%d×)",                                   # rule name and addresses
    "Insecure installation [7]: 7", "Sentinel health [7]: 7",      # translated by the id of the check (other tests)
    "SSH update check does not run on 7:",                 # finding with code ssh_host_key
    "Telemetry anomálie 7:",                               # code telemetry_anomaly
    "Agent na 7 ",                                         # code agent_offline
    "7. Odkud: 7",                                         # the description is a variable, see below
)


def _sample(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(p.value if isinstance(p, ast.Constant) else "7" for p in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
        return node.left.value.replace("%s", "7")
    return None


def _written():
    for path in glob.glob(os.path.join(ROOT, "sentinel", "**", "*.py"), recursive=True):
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
            values = {}
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    values.setdefault(n.targets[0].id, []).append(n.value)
            for n in (n for n in ast.walk(fn) if isinstance(n, ast.Dict)):
                for k, v in zip(n.keys, n.values):
                    if isinstance(k, ast.Constant) and k.value == "last_line":
                        for c in values.get(v.id, []) if isinstance(v, ast.Name) else [v]:
                            if _sample(c):
                                yield os.path.basename(path), c.lineno, _sample(c)


def test_every_text_the_server_writes_has_both_languages():
    found = list(_written())
    assert len(found) > 10
    missing = [f for f in found if not f[2].startswith(ELSEWHERE)
               and finding_text.text(f[2], "cs") == finding_text.text(f[2], "en")]
    assert not missing


def test_watched_access_in_both_languages():
    from sentinel import api_guard
    for description in api_guard.DESCRIPTIONS.values():
        msg = f"{description}. Odkud: 192.0.2.7"
        cs, en = finding_text.text(msg, "cs"), finding_text.text(msg, "en")
        assert cs != en and "From: 192.0.2.7" in en, msg


def test_detector_names_have_both_languages():
    assert all(len(v) == 2 and all(v) for v in finding_text.DETECTOR_NAMES.values())
