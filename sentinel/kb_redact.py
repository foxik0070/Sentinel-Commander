"""Hides passwords and keys in documents before they get into the knowledge base: every signed-in user can search it and
its text goes to the AI backend. No imports from Sentinel: build_kb.py also runs without its environment."""
import os
import re
import threading

_PIECE, _CACHE = 1 << 16, 4 << 20
HIDDEN = "***hidden***"
# Every pattern starts only where a word starts, has a limited prefix and takes the whole value at once: the time grows
# with the length of the document, not with its square.
_VALUE = re.compile(
    r"(?i)(?<![\w.-])([\w.-]{0,60}?(?:pass(?:word|wd|phrase)?|pwd|psk|heslo|secret|token|(?:api|access|secret|private|signing|encryption)[_-]?key|credentials?)"
    r"\d{0,3}(?:_(?:prod|production|dev|devel|test|stage|staging|old|new|root|admin))?"
    r"[\"'`*]{0,3}[ \t]{0,20}(:=|=|:)[*`]{0,3}[ \t]{0,20}[\"'`]?)([^\s\"'`,;<>|]{6,})")
# NAME=value is hidden anywhere, NAME: value only at the end of a line or of a list item: a sentence keeps its words
_END = re.compile(r"[\"'`]?[ \t]{0,20}(?:[,;}\]#(\\\r\n]|\Z)")
_BEARER = re.compile(r"(?i)\b(authorization[\"']?[ \t]{0,20}:[ \t]{0,20}[\"']?(?:bearer|basic|token)[ \t]{1,20})()([^\s\"'`<>]{8,})")
_URL = re.compile(r"(?i)(?<![\w+.-])([a-z][a-z0-9+.-]{1,30}://[^\s/:@]{1,200}:)()([^\s/@]{3,500})(?=@)")
_PEM = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----)(.*?)(-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)
_OPTION = re.compile(r"(?i)(?<![\w-])(--(?:password|token|secret)[ \t]{1,20}[\"']?)()([^\s\"'`]{6,})")
_KNOWN = re.compile(r"\b()()((?:gh[pousr]_|github_pat_|glpat-|xox[abp]-|AKIA)[\w-]{16,200})")
# A reference to a value, a placeholder or a path is no secret and tells the reader where to look
_REFERENCE = re.compile(r"(?i)^(?:\$(?!\w{1,8}\$)|[%{(\[/~*]|https?:|file:|x{3,}|\.{3}|env\b|vault\b|lookup\b|example|changeme|your[_-]|true$|false$)|\w+\(")


def _hide(m):
    if _REFERENCE.search(m.group(3)) or m.group(2) == ":" and not _END.match(m.string, m.end()):
        return m.group(0)
    return m.group(1) + HIDDEN


def redact(text):
    """The text without secrets, with the same number of lines."""
    text = _PEM.sub(lambda m: m.group(1) + " " + HIDDEN + "\n" * m.group(2).count("\n") + " " + m.group(3), text)
    # In pieces that end with a line (no pattern crosses one): a single pass over a large document would hold up the
    # other threads of the server.
    out, start = [], 0
    while start < len(text):
        end = text.find("\n", start + _PIECE) + 1 or len(text)
        piece, start = text[start:end], end
        for pattern in (_BEARER, _URL, _VALUE, _OPTION, _KNOWN):
            piece = pattern.sub(_hide, piece)
        out.append(piece)
    return "".join(out)


_cache = {}                 # path -> (mtime, size, redacted text); what is searched again is not redacted again
_cache_lock = threading.Lock()


def redacted_file(path):
    """The document without secrets. Up to _CACHE characters of recently read ones stay in memory."""
    with open(path, "r", errors="ignore") as f:
        st = os.fstat(f.fileno())
        stamp = (st.st_mtime_ns, st.st_size)
        with _cache_lock:
            held = _cache.pop(path, None)
            if held and held[:2] == stamp:
                _cache[path] = held                # the last one used is dropped last
                return held[2]
        text = redact(f.read())
    with _cache_lock:
        _cache[path] = stamp + (text,)
        while sum(len(x[2]) for x in _cache.values()) > _CACHE:
            del _cache[next(iter(_cache))]
    return text
