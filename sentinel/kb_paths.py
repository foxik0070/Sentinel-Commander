"""Where the knowledge base lives. In a package installation the service may not write next to the program: what it creates
itself goes to the data directory, what a person or a timer put next to the program is still read."""
import os

from . import config

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOADS = "learning_knowledge_base"


def _writable(path):
    return os.access(path if os.path.exists(path) else os.path.dirname(path) or ".", os.W_OK)


def upload_dir():
    beside = os.path.join(BASE, UPLOADS)
    return beside if os.path.isdir(beside) and _writable(beside) else os.path.join(config.DATA_DIR, UPLOADS)


def source_dirs():
    """[(label, directory)] of the documents. Only what is labelled "uploads" can be deleted in the UI."""
    beside = os.path.join(BASE, UPLOADS)
    return [("docs", os.path.join(BASE, "docs")), ("admindocs", os.path.join(BASE, "admindocs")),
            ("uploads" if _writable(beside) else UPLOADS, beside), ("uploads", os.path.join(config.DATA_DIR, UPLOADS))]


def _own_file():
    return os.path.join(config.DATA_DIR, "knowledge_base.txt")


def files():
    """The built knowledge bases there are: the configured one and the one the service built itself. Both are read."""
    paths = [str(config.KB_FILE_PATH or ""), _own_file()]
    return [p for n, p in enumerate(paths) if p and p not in paths[:n] and os.path.isfile(p)]


def rebuild():
    """(file, directories) for a build started in the UI. A knowledge base that somebody else puts next to the program
    stays the source of its documents; the service then adds only what was uploaded to it."""
    dirs = [d for _, d in source_dirs()]
    configured = str(config.KB_FILE_PATH or "")
    if configured and _writable(configured):
        return configured, dirs
    return _own_file(), dirs[-1:] if configured and os.path.isfile(configured) else dirs
