"""What to record when the web server stops answering the watchdog: thread stacks and the state of its port."""
import collections
import ipaddress
import socket
import struct
import time

from . import utils

MIN_INTERVAL = 600  # seconds between two records

_last = None


def _address(hex_ip):
    raw = b"".join(struct.pack("=I", int(hex_ip[i:i + 8], 16)) for i in range(0, len(hex_ip), 8))
    ip = ipaddress.ip_address(socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw))
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def port_state(port, tables=("/proc/net/tcp", "/proc/net/tcp6")):
    """(accept queue length or None when nothing listens, Counter of connected peer addresses)."""
    queue, peers = None, collections.Counter()
    for table in tables:
        try:
            with open(table) as f:
                lines = f.readlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            local_port = int(fields[1].rsplit(":", 1)[1], 16)
            if local_port != port:
                continue
            if fields[3] == "0A":  # LISTEN: rx_queue is the number of connections waiting for accept()
                queue = (queue or 0) + int(fields[4].split(":")[1], 16)
            elif fields[3] == "01":  # ESTABLISHED
                peers[_address(fields[2].rsplit(":", 1)[0])] += 1
    return queue, peers


def on_web_failure(port, dump_stacks):
    """Called at every failed web check; records at most once per MIN_INTERVAL."""
    global _last
    now = time.monotonic()
    if _last is not None and now - _last < MIN_INTERVAL:
        return
    _last = now
    try:
        queue, peers = port_state(port)
        listed = ", ".join("%s x%d" % p for p in peers.most_common(20)) or "none"
        utils.log_message("Watchdog Diag: port %d accept queue: %s; connections: %d (%s)"
                          % (port, "not listening" if queue is None else queue, sum(peers.values()), listed))
    except Exception as e:
        utils.log_message("Watchdog Diag: port state not read: %s" % e)
    try:
        dump_stacks()
    except Exception as e:
        utils.log_message("Watchdog Diag: thread dump failed: %s" % e)
