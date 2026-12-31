"""Who may send to the unauthenticated UDP receivers (syslog, SNMP traps), and how fast.

Optional keys of `syslog_receiver` / `snmp_trap`:
  allowed_sources: ["192.0.2.0/24"]   # empty or missing = any address, as before
  rate_limit_per_minute: 600          # per source address; 0 = no limit
"""
import ipaddress
import logging
import time

logger = logging.getLogger("sentinel.receiver")

DEFAULT_PER_MINUTE = 600
_MAX_SOURCES = 4096


class Guard:
    def __init__(self, cfg):
        nets = cfg.get("allowed_sources") or []
        self.restricted = bool(nets)
        self.nets = []
        for n in [nets] if isinstance(nets, str) else nets:
            try:
                self.nets.append(ipaddress.ip_network(str(n), strict=False))
            except ValueError:
                logger.error("allowed_sources: not a network: %s", n)
        try:
            self.limit = int(cfg.get("rate_limit_per_minute", DEFAULT_PER_MINUTE) or 0)
        except (TypeError, ValueError):
            logger.error("rate_limit_per_minute is not a number, using %d", DEFAULT_PER_MINUTE)
            self.limit = DEFAULT_PER_MINUTE
        self._window = {}                    # source -> [start of the minute, count]

    def listed(self, source):
        """The address may send at all."""
        if not self.restricted:
            return True
        try:
            addr = ipaddress.ip_address(source)
        except ValueError:
            return False
        return any(addr in n for n in self.nets)

    def allow(self, source, now=None):
        """May send, and is within its budget for this minute; counts the message."""
        if not self.listed(source):
            return False
        if not self.limit:
            return True
        now = time.monotonic() if now is None else now
        w = self._window.get(source)
        if w is None or now - w[0] >= 60:
            if len(self._window) >= _MAX_SOURCES:
                self._window.clear()
            w = self._window[source] = [now, 0]
        w[1] += 1
        if w[1] == self.limit + 1:
            logger.warning("%s sends more than %d messages a minute, the rest is dropped", source, self.limit)
        return w[1] <= self.limit
