"""
Deterministic command guardrails for AI-proposed actions.

classify(command) returns (risk_score, reasons) where:
  risk_score: 0 (safe) .. 100 (catastrophic)
  reasons:    list[str] explaining each rule that fired

This module is intentionally side-effect-free and has no project imports
so it can be tested standalone and embedded into any execution path.

Scoring is additive and capped at 100. Even a single CRITICAL rule lifts
the score above the "block real execution" threshold; in the current
dry-run-only phase the score is informational and the action is always
forced to mode='dry_run' upstream.
"""

import re
import shlex

THRESHOLD_BLOCK = 70   # >=: never auto-execute, even after human approve
THRESHOLD_REVIEW = 30  # >=: highlight in UI for extra scrutiny

# (severity, compiled_regex, human_readable_reason)
# Severities: CRITICAL=80, HIGH=50, MEDIUM=25, LOW=10
_CRITICAL = 80
_HIGH = 50
_MEDIUM = 25
_LOW = 10

# Files whose content is a secret: reading them changes nothing, but it is not a harmless look either.
_SECRET_FILES = re.compile(r"/etc/g?shadow\b|/etc/sudoers|/\.ssh/(?!known_hosts|authorized_keys)|\bid_(rsa|dsa|ecdsa|ed25519)\b"
                           r"|\.(key|pem|kdbx?)\b|/proc/[^/\s]+/environ\b", re.IGNORECASE)

_RULES = [
    # --- catastrophic data loss ---
    (_CRITICAL, re.compile(r"\bfind\s+(-[HLP]\s+)*/+\s[^|;&]*(-delete\b|-(exec|ok)(dir)?\s+(\S*/)?(rm|shred)\b)"),
        "find that deletes from the root of the disk"),
    (_CRITICAL, re.compile(r"\b(mkfs|mkfs\.[a-z0-9]+)\b"),
        "filesystem format"),
    (_CRITICAL, re.compile(r"\bdd\b[^|]*\bof=/dev/(sd|nvme|hd|vd|mmcblk)"),
        "dd to raw block device"),
    (_CRITICAL, re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
        "fork bomb"),
    (_CRITICAL, re.compile(r">\s*/dev/(sd|nvme|hd|vd|mmcblk)"),
        "redirect to raw block device"),
    (_CRITICAL, re.compile(r"\bshred\b\s+.*(/dev/|--remove)"),
        "shred on device or removing files"),
    (_CRITICAL, re.compile(r"\bwipefs\b"),
        "wipefs filesystem signatures"),

    # --- privilege / account ---
    (_HIGH, re.compile(r"\bpasswd\b\s+\S+"),
        "password change"),
    (_HIGH, re.compile(r"\buserdel\b|\bdeluser\b"),
        "user deletion"),
    (_HIGH, re.compile(r"\bchown\s+-R\b.*\s/(\s|$)"),
        "recursive chown of root"),
    (_HIGH, re.compile(r"\bchmod\s+-R\s+777\b"),
        "recursive chmod 777"),
    (_HIGH, re.compile(r"\b(visudo|sudoers)\b"),
        "sudoers modification"),

    # --- network / firewall lockout ---
    (_HIGH, re.compile(r"\biptables\s+-F\b|\biptables\s+--flush\b"),
        "iptables flush (firewall lockout risk)"),
    (_HIGH, re.compile(r"\bufw\s+(disable|reset)\b"),
        "ufw disable/reset"),
    (_HIGH, re.compile(r"\bip\s+link\s+set\s+\S+\s+down\b"),
        "bring interface down"),
    (_HIGH, re.compile(r"\bsystemctl\s+(stop|disable|mask)\s+(sshd|ssh)\b"),
        "stop/disable SSH"),

    # --- power / reboot ---
    (_HIGH, re.compile(r"\b(reboot|halt|poweroff|shutdown)\b"),
        "host power state change"),
    (_HIGH, re.compile(r"\binit\s+0\b|\binit\s+6\b"),
        "init runlevel halt/reboot"),

    (_HIGH, re.compile(r"\bipmitool\b.*\bpower\s+(off|cycle|reset|soft|on|diag)\b"),
        "host power state change (BMC)"),
    (_HIGH, re.compile(r"\bfind\b[^|;&]*\s-(delete|exec|execdir|ok|okdir)\b"),
        "find that deletes files or runs a command"),
    (_MEDIUM, _SECRET_FILES,
        "file with passwords or keys"),

    # --- remote code execution patterns ---
    (_CRITICAL, re.compile(r"\bcurl\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b"),
        "curl | sh remote execution"),
    (_CRITICAL, re.compile(r"\bwget\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b"),
        "wget | sh remote execution"),
    (_HIGH, re.compile(r"\beval\b\s*[\"']?\$"),
        "eval of variable content"),

    # --- destructive package / kernel ---
    (_HIGH, re.compile(r"\b(apt(-get)?|yum|dnf)\s+(remove|purge|autoremove)\s+(-y\s+)?(linux-image|kernel|systemd|sshd?)"),
        "removal of critical package"),
    (_MEDIUM, re.compile(r"\b(apt(-get)?|yum|dnf)\s+(install|upgrade|dist-upgrade)\b"),
        "package installation/upgrade"),
    (_MEDIUM, re.compile(r"/usr/local/sbin/sentinel-update\b"), "upgrade of all packages"),

    # --- SQL danger (in case command embeds SQL) ---
    (_HIGH, re.compile(r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b", re.IGNORECASE),
        "SQL DROP statement"),
    (_HIGH, re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
        "SQL TRUNCATE statement"),

    # --- generic recursive deletion ---
    (_MEDIUM, re.compile(r"\brm\s+(-[a-zA-Z]*[rRfF][a-zA-Z]*\s+)+\S"),
        "recursive/force rm"),

    # --- writes to sensitive paths via redirection ---
    (_HIGH, re.compile(r">\s*/etc/(passwd|shadow|sudoers|fstab|hosts)\b"),
        "redirect into critical /etc file"),
    (_MEDIUM, re.compile(r">\s*/(etc|boot|sys|proc)/"),
        "redirect into system path"),

    # --- shell heredoc/chaining hides intent ---
    (_LOW, re.compile(r"(&&|\|\||;|\n)\s*\S"),
        "chained commands"),
    (_LOW, re.compile(r"\$\(|\`"),
        "command substitution"),
]

# Allowlist of read-only diagnostic binaries. If the *entire* command is one
# of these (or a pipe-chain made only of these), the score is clamped to 0.
_READONLY_BINS = {
    "ls", "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep",
    "awk", "sed", "cut", "sort", "uniq", "wc", "tr", "find", "stat", "file",
    "ps", "top", "htop", "free", "df", "du", "uptime", "uname", "hostname",
    "id", "who", "w", "last", "lastlog",
    "ss", "netstat", "ip", "route", "ping", "traceroute", "dig", "host", "nslookup",
    "systemctl", "journalctl", "dmesg", "loginctl", "machinectl",
    "lsblk", "lscpu", "lsmem", "lsmod", "lspci", "lsusb", "lsof",
    "date", "echo", "printf", "true", "false", "yes",
    "ipmitool", "smartctl", "sensors",
}

# systemctl/journalctl subcommands that are read-only
_READONLY_SUBCOMMANDS = {
    "systemctl": {"status", "is-active", "is-enabled", "is-failed",
                  "list-units", "list-unit-files", "show", "cat"},
    "loginctl": {"list-sessions", "session-status", "show-session", "list-users", "user-status", "show-user",
                 "list-seats", "seat-status", "show-seat"},
    "machinectl": {"list", "status", "show", "list-images", "image-status", "show-image"},
    "ip": {"addr", "a", "address", "route", "r", "link", "l", "neigh", "n", "rule"},
}

_PROGRAM_DIRS = {"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"}


def _opts(args, short="", long=()):
    """True when an argument is one of these options (a letter in a cluster, a long one also abbreviated)."""
    for t in args:
        if t.startswith("--") and len(t) > 2:
            name = t[2:].split("=", 1)[0]
            if any(o.startswith(name) or name.startswith(o) for o in long):
                return True
        elif t.startswith("-") and set(t[1:]) & set(short):
            return True
    return False


_SED_ADDR = r"(?:\d+|\$|/[^/]*/)"
_SED_PRINT = re.compile(r"(?:%s(?:,%s)?)?\s*(?:[pdq=]|s([/|#,])(?:(?!\1).)*\1(?:(?!\1).)*\1[gpI\d]*)" % (_SED_ADDR, _SED_ADDR))


def _sed_reads(args):
    scripts, files = [], []
    it = iter(args)
    for t in it:
        if t in ("-e", "--expression"):
            scripts.append(next(it, ""))
        elif t.startswith("-") and t not in ("-n", "-E", "-r", "-nE", "-nr", "-En", "-rn", "--quiet", "--silent"):
            return False
        elif not t.startswith("-"):
            files.append(t)
    if not scripts:
        scripts = files[:1]
    return bool(scripts) and all(_SED_PRINT.fullmatch(x) for x in scripts)


def _date_reads(args):
    it = iter(args)
    for t in it:
        if t in ("-d", "--date", "-r", "--reference"):
            next(it, "")
        elif not (t.startswith(("+", "--date=", "--iso-8601", "--rfc", "--reference=", "-I")) or t in ("-u", "-R", "--utc")):
            return False                                 # -s, --set and a bare MMDDhhmm set the clock
    return True


_IPMI_READS = re.compile(r"(sdr|sensor|sel|fru|user|channel)( (list|elist|info|get|print|type)\b.*)?|(chassis|power|chassis power) status"
                         r"|mc info|bmc info|lan print( \d+)?|dcmi power reading")


def _ipmi_reads(args):
    rest = list(args)
    while len(rest) > 1 and rest[0] in ("-I", "-H", "-U", "-L"):
        rest = rest[2:]
    return bool(_IPMI_READS.fullmatch(" ".join(rest)))


def _smart_reads(args):
    it = iter(args)
    for t in it:
        if t in ("-l", "-d", "-n"):
            next(it, "")
        elif t.startswith("-") and not (re.fullmatch(r"-[aAxiHcj]+", t) or t.startswith(
                ("--all", "--xall", "--info", "--health", "--attributes", "--capabilities", "--json", "--scan"))):
            return False
    return True


# Programs of the list above that can also change something or run something else: what still counts as reading.
_ONLY_READS = {
    "find": lambda a: not any(t.startswith(("-delete", "-exec", "-ok", "-fprint", "-fls")) for t in a),
    "awk": lambda a: not any(re.search(r"system|getline|\||>|^-[^FvW]|^--(?!version)|^@", t) for t in a),
    "sed": _sed_reads,
    "date": _date_reads,
    "ipmitool": _ipmi_reads,
    "smartctl": _smart_reads,
    "hostname": lambda a: all(re.fullmatch(r"-[fsdiIAy]|--(fqdn|short|domain|ip-address|all-ip-addresses)", t) for t in a),
    "ip": lambda a: not any(t == "-b" or t.startswith("-ba") for t in a) and not {"set", "add", "del", "delete", "change", "replace", "append",
                                                             "flush", "save", "restore"} & set(a),
    "route": lambda a: all(t.startswith("-") for t in a),
    "journalctl": lambda a: not _opts(a, "", ("vacuum", "rotate", "flush", "relinquish-var", "setup-keys", "sync",
                                              "update-catalog", "cursor-file")),
    "systemctl": lambda a: not _opts(a, "HM", ("host", "machine")),
    "dmesg": lambda a: not _opts(a, "CcDEn", ("clear", "read-clear", "console")),
    "ss": lambda a: not _opts(a, "KD", ("kill", "diag")),
    "sort": lambda a: not _opts(a, "oT", ("output", "compress-program", "temporary-directory")),
    "uniq": lambda a: len([t for t in a if not t.startswith("-")]) <= 1,
    "file": lambda a: not _opts(a, "C", ("compile",)),
    "sensors": lambda a: not _opts(a, "s", ("set",)),
    "lastlog": lambda a: not _opts(a, "SC", ("clear", "set")),
    "less": lambda a: not any(t.startswith("+") for t in a),
    "more": lambda a: not any(t.startswith("+") for t in a),
}


def _strip_sudo(tokens):
    """Drop leading sudo/env-prefixes so we can inspect the real command."""
    out = list(tokens)
    while out and out[0] in {"sudo", "doas"}:
        out.pop(0)
        # -n, -E, -H take no value; with any other option (-u user, -e file, -s) the next word is not the command
        while out and out[0] in {"-n", "-E", "-H", "-nE", "-nH"}:
            out.pop(0)
        if out and out[0].startswith("-"):
            return []
    return out


def _is_readonly_invocation(tokens):
    """True iff a single argv looks like a read-only diagnostic call."""
    tokens = _strip_sudo(tokens)
    if not tokens:
        return False
    folder, _, bin_name = tokens[0].rpartition("/")
    if bin_name not in _READONLY_BINS or (folder and folder not in _PROGRAM_DIRS):
        return False
    if any(_SECRET_FILES.search(t) for t in tokens[1:]):
        return False
    only_reads = _ONLY_READS.get(bin_name)
    if only_reads and not only_reads(tokens[1:]):
        return False
    sub_allow = _READONLY_SUBCOMMANDS.get(bin_name)
    if sub_allow is None:
        return True
    # systemctl/ip: check the first non-flag token
    for t in tokens[1:]:
        if t.startswith("-"):
            continue
        return t in sub_allow
    # No subcommand given — bare invocation is read-only enough
    return True


def _segments(command):
    """The commands of a line (split at ; & && | || and line ends) as argument lists; None when it cannot be read."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    out = [[]]
    try:
        for tok in lex:
            if tok and not tok.strip(";&|\n"):
                out.append([])
            else:
                out[-1].append(tok)
    except ValueError:
        return None
    return [s for s in out if s]


def _looks_readonly(command):
    """True iff every command on the line is a read-only call, with no redirections or substitutions."""
    if not command or not isinstance(command, str):
        return False
    if any(ch in command for ch in (">", "<", "`")):
        return False
    if "$(" in command:
        return False
    segments = _segments(command)
    return bool(segments) and all(_is_readonly_invocation(seg) for seg in segments)


def _misused(command):
    """Diagnostic programs of the line used for something else than reading (find -delete, date -s, awk system())."""
    out = []
    for seg in _segments(command) or []:
        seg = _strip_sudo(seg)
        name = seg[0].rsplit("/", 1)[-1] if seg else ""
        if name in _ONLY_READS and not _ONLY_READS[name](seg[1:]) and name not in out:
            out.append(name)
    return out


_EVERYTHING = re.compile(r"/[./]*\*?|\.[./]*\*?|\*|(~|\$HOME)/*\*?")


def _plain(cmd):
    """The line as the shell reads it in the end: without quotes and backslashes, what runs inside `$( )`, backticks and
    `<( )` as a command of its own, the long options of rm as letters. Only to look for danger, never to call it harmless."""
    s = re.sub(r"\\\n|['\"\\]", "", cmd)
    s = re.sub(r"\$\{(IFS|HOME)\}", r"$\1", s).replace("$IFS", " ")
    s = re.sub(r"[$<>]\(|[()`]", " ; ", s)
    return re.sub(r"(?<=\s)--(r|f)(ecursive|orce)\b", r"-\1", s)


def _deletes_everything(plain):
    for part in re.split(r"[;&|\n]", plain):
        words = part.split()
        at = next((i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == "rm"), None)
        if at is None:
            continue
        args = words[at + 1:]
        if any(re.match(r"-[a-zA-Z]*[rRfF]", w) for w in args) and any(_EVERYTHING.fullmatch(w) for w in args):
            return True
    return False


def classify(command):
    """Score a command for execution risk.

    Returns (risk_score:int, reasons:list[str]).
    risk_score is clamped to [0, 100].
    """
    if not command or not isinstance(command, str):
        return 100, ["empty or non-string command"]

    cmd = command.strip()
    if not cmd:
        return 100, ["empty command"]

    if _looks_readonly(cmd):
        return 0, []

    score = 0
    reasons = []
    plain = _plain(cmd)
    if _deletes_everything(plain):
        score += _CRITICAL
        reasons.append("rm -rf against root/home/wildcard")
    for severity, rx, reason in _RULES:
        if rx.search(cmd) or (severity > _LOW and rx.search(plain)):
            score += severity
            reasons.append(reason)
    if not score:                                    # no rule names it, but it is not the harmless look it seems to be
        for name in _misused(cmd):
            score += _MEDIUM
            reasons.append(f"{name} used for more than reading")

    if score > 100:
        score = 100
    return score, reasons


# The only upgrade a machine lets Sentinel run as root. apt and dnf themselves would open a root shell there (a question of
# dpkg about a changed file), so the documented sudo rules have no line for them. The script knows both.
UPDATE_CMD = "/usr/local/sbin/sentinel-update"
_UPGRADE_VERBS = {"apt": {"upgrade", "dist-upgrade", "full-upgrade"}, "dnf": {"upgrade", "update"}}
_REFRESH_VERBS = {"apt": {"update"}, "dnf": {"makecache", "check-update"}}
_UPGRADE_OPTIONS = {"-y", "-q", "-qq", "-yq", "-qy", "-yqq", "--yes", "--assume-yes", "--assumeyes", "--quiet", "--refresh",
                    "--with-new-pkgs", "--security", "--best", "--nobest", "--allowerasing"}


def _upgrade_part(part):
    """'upgrade' or 'refresh' for one part of such a line, None for anything else: a package named, a dry run, an unknown option."""
    words = [w for w in part.split() if not re.fullmatch(r"DEBIAN_FRONTEND=\w+", w)]
    if words[:1] == ["sudo"]:
        words = words[2:] if words[1:2] == ["-n"] else words[1:]
    tool = {"apt": "apt", "apt-get": "apt", "dnf": "dnf", "yum": "dnf"}.get(words[0].rsplit("/", 1)[-1]) if words else None
    if not tool:
        return None
    rest, skip = [], False
    for w in words[1:]:
        if skip or w == "-o" or w.startswith("-oDpkg::"):
            skip = w == "-o"
        elif w not in _UPGRADE_OPTIONS:
            rest.append(w)
    if len(rest) != 1:
        return None
    return "upgrade" if rest[0] in _UPGRADE_VERBS[tool] else "refresh" if rest[0] in _REFRESH_VERBS[tool] else None


def upgrade_command(command):
    """`command`, or the script of Sentinel when the command does nothing but upgrade all packages."""
    parts = [_upgrade_part(p) for p in re.split(r"&&|;", str(command or "").strip().rstrip(";"))]
    return UPDATE_CMD if all(parts) and "upgrade" in parts else command


def is_blocked(command):
    """Convenience: True if command must never auto-execute."""
    score, _ = classify(command)
    return score >= THRESHOLD_BLOCK


# Mapping: (regex, builder, description)
# builder(match) -> str  (the read-only preview command)
_SIM_RULES = [
    (re.compile(r"\bsystemctl\s+(?:start|restart|reload|try-restart|stop|disable|enable|mask|unmask)\s+(\S+)"),
        lambda m: f"systemctl status {m.group(1)}; journalctl -u {m.group(1)} -n 50 --no-pager",
        "Service control → show unit status + last 50 journal lines"),

    (re.compile(r"\bkill(?:all)?\b[^|;&]*?\s(-\d+|-[A-Z]+)?\s*(\d+|\S+)\s*$"),
        lambda m: f"ps -p {m.group(2)} -o pid,user,etime,cmd 2>/dev/null || pgrep -af {m.group(2)}",
        "Process kill → show target process details"),

    (re.compile(r"\biptables\s+-(?:A|I|D|R)\s+(\S+)"),
        lambda m: f"iptables -L {m.group(1)} -n --line-numbers",
        "iptables write → list current rules in chain"),
    (re.compile(r"\biptables\s+-F\b|\biptables\s+--flush\b"),
        lambda m: "iptables -L -n --line-numbers",
        "iptables flush → list current rules"),

    (re.compile(r"\bufw\s+(?:enable|disable|reset|allow|deny|reject|delete)\b"),
        lambda m: "ufw status verbose",
        "ufw write → show current status"),

    (re.compile(r"\b(?:rm|unlink)\s+(?:--?[a-zA-Z-]+\s+)*(\S.*)$"),
        lambda m: f"ls -la {m.group(1)} 2>/dev/null | head -n 20; file {m.group(1)} 2>/dev/null | head -n 20",
        "File deletion → list target(s) + identify file type"),

    (re.compile(r"\bmount\s+(\S+)\s+(\S+)"),
        lambda m: f"findmnt {m.group(2)} 2>/dev/null; lsblk -f {m.group(1)} 2>/dev/null",
        "Mount → inspect current mount + device fs info"),
    (re.compile(r"\bumount\s+(\S+)"),
        lambda m: f"findmnt {m.group(1)} 2>/dev/null; lsof +D {m.group(1)} 2>/dev/null | head -n 20",
        "Umount → show mount + open file handles on it"),

    (re.compile(r"\b(?:reboot|halt|poweroff|shutdown)\b"),
        lambda m: "uptime; who; runlevel; systemctl list-units --state=failed --no-pager",
        "Power state change → show uptime, sessions, failed units"),

    (re.compile(r"/usr/local/sbin/sentinel-update\b"),
        lambda m: "apt list --upgradable 2>/dev/null || dnf -q check-update",
        "Upgrade of all packages → list what waits"),
    (re.compile(r"\b(?:apt(?:-get)?|yum|dnf)\s+(?:install|upgrade|dist-upgrade|remove|purge|autoremove)\s+(?:-y\s+)?(\S+)"),
        lambda m: f"dpkg -l {m.group(1)} 2>/dev/null || rpm -qi {m.group(1)} 2>/dev/null",
        "Package change → show current package metadata"),

    (re.compile(r"\b(?:passwd|chpasswd)\b\s+(\S+)"),
        lambda m: f"id {m.group(1)} 2>/dev/null; passwd -S {m.group(1)} 2>/dev/null",
        "Password change → show account status"),
    (re.compile(r"\b(?:userdel|deluser)\b\s+(\S+)"),
        lambda m: f"id {m.group(1)} 2>/dev/null; last -n 5 {m.group(1)} 2>/dev/null",
        "User deletion → show id + last logins"),

    (re.compile(r"\bip\s+link\s+set\s+(\S+)\s+(?:up|down)\b"),
        lambda m: f"ip -d link show {m.group(1)}; ip -s link show {m.group(1)}",
        "Interface state change → show link details + counters"),
]


def simulate(command):
    """Return (preview_command:str|None, description:str) for a write-mode command.

    preview_command is a string the operator can run to inspect *current* state
    that the proposed command would change. Returns (None, description) if no
    safe preview can be inferred.
    """
    if not command or not isinstance(command, str):
        return None, "empty or non-string command — nothing to simulate"
    cmd = command.strip()
    if not cmd:
        return None, "empty command"
    if _looks_readonly(cmd):
        return cmd, "command is already read-only — would run as-is"
    for rx, build, desc in _SIM_RULES:
        m = rx.search(cmd)
        if m:
            if any(set(str(x)) & set(";&|<>`$()\n") for x in m.groups() if x):
                continue                                 # the rest of the line would run together with the preview
            try:
                preview = build(m)
            except Exception:
                continue
            return preview, desc
    return None, "no deterministic read-only preview available for this command"
