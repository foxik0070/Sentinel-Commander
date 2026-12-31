"""The package installs requirements.txt into its own venv, so an import that is not declared there
works on a developer machine and fails on an installed one (two-factor login did)."""
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# import name -> distribution, where the two differ
DISTRIBUTION = {"dns": "dnspython", "nacl": "pynacl", "paho": "paho-mqtt", "yaml": "pyyaml"}
# not listed on purpose: they come with a listed package, or the feature is installed by hand
NOT_LISTED = {"jsonschema": "comes with chromadb", "urllib3": "comes with requests",
              "werkzeug": "comes with flask", "hypercorn": "HTTP/2, installed by hand"}


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _imports():
    local = {p.stem for p in (ROOT / "sentinel").rglob("*.py")} | {"sentinel"}
    found = set()
    for path in (ROOT / "sentinel").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and not node.level:
                found.add(node.module.split(".")[0])
    return found - set(sys.stdlib_module_names) - local


def _declared():
    lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    return {_norm(re.match(r"[A-Za-z0-9._-]+", line).group()) for line in lines if line[:1].isalnum()}


def test_every_third_party_import_is_declared():
    declared = _declared()
    missing = sorted(m for m in _imports() - set(NOT_LISTED) if _norm(DISTRIBUTION.get(m, m)) not in declared)
    assert not missing, f"imported but not in requirements.txt: {missing}"


def test_qr_code_can_be_drawn():
    """qrcode needs Pillow for the PNG; it is only installed with the extra."""
    assert re.search(r"^qrcode\[pil\]", (ROOT / "requirements.txt").read_text(encoding="utf-8"), re.M)
