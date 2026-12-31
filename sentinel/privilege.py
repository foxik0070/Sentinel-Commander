"""Privilege level of a component, shown next to its version.

Every component measures the rights it really runs with and reports them; nothing is derived from a version number.
The reported value comes from another machine, so only the three known words are accepted. A component that reports
nothing (an older release) is shown as 'unknown'.
"""
import os
import subprocess

LEVELS = ('root', 'limited', 'none')
_server = None


def clean(value):
    return value if isinstance(value, str) and value in LEVELS else None


def shown(value):
    return clean(value) or 'unknown'


def _has_capabilities(status_path='/proc/self/status'):
    try:
        with open(status_path) as f:
            return next((int(line.split()[1], 16) for line in f if line.startswith('CapEff:')), 0) != 0
    except (OSError, ValueError, IndexError):
        return False


def _has_sudo():
    """True when the sudo rule for restarting the service is there and usable (it is not under NoNewPrivileges)."""
    try:
        return subprocess.run(['sudo', '-n', '-l', '/usr/bin/systemctl', 'restart', 'sentinel-commander'], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def server():
    """This process. Measured once: neither the user nor the sandbox changes while it runs."""
    global _server
    if getattr(os, 'geteuid', lambda: 1)() == 0:
        return 'root'
    if _server is None:
        _server = 'limited' if _has_capabilities() or _has_sudo() else 'none'
    return _server
