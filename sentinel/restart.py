"""Restart of the service requested from the UI.

The packaged unit restarts itself by ending: systemd starts it again (Restart=). That needs no sudo, which cannot be used
under NoNewPrivileges. The sudo rule stays for installations where systemd would not start the process again. Whatever
cannot work is reported to the caller instead of being started and forgotten.
"""
import os
import signal
import subprocess
import threading

_exit_code = None


def _own_unit(cgroup_path='/proc/self/cgroup'):
    try:
        with open(cgroup_path) as f:
            for line in f:
                name = line.strip().rsplit('/', 1)[-1]
                if name.endswith('.service'):
                    return name
    except OSError:
        pass
    return None


def _restart_policy():
    """Restart= of our own unit when this process is its main process, otherwise None."""
    unit = _own_unit()
    if not unit:
        return None
    try:
        out = subprocess.run(['systemctl', 'show', unit, '-p', 'MainPID', '-p', 'Restart'], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=10).stdout.decode('utf-8', 'replace')
    except (OSError, subprocess.SubprocessError):
        return None
    values = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
    return values.get('Restart') if values.get('MainPID') == str(os.getpid()) else None


def exit_code():
    """Exit status main() ends with: None for an ordinary stop."""
    return _exit_code


def request(delay=1.0):
    """(started?, why not). Returns before the service goes down, so the answer reaches the browser."""
    global _exit_code
    policy = _restart_policy()
    if policy in ('always', 'on-failure'):
        _exit_code = 0 if policy == 'always' else 75
        timer = threading.Timer(delay, os.kill, (os.getpid(), signal.SIGTERM))    # the normal shutdown path
        timer.daemon = True
        timer.start()
        return True, ''
    try:
        done = subprocess.run(['sudo', '-n', '/usr/bin/systemctl', 'restart', 'sentinel-commander'], stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    if done.returncode == 0:
        return True, ''
    return False, done.stderr.decode('utf-8', 'replace').strip()[:300] or 'exit status %d' % done.returncode
