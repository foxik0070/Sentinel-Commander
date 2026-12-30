"""Backups from the command line, with the service stopped or on a machine that has none yet:

    python -m sentinel --new-backup-key [--key-file FILE]
    python -m sentinel --check-backup FILE [--identity KEYFILE]
    python -m sentinel --restore-backup FILE [--identity KEYFILE] [--replace] [--databases-only]
"""
import argparse
import os
import re
import sys

WHY = {"denied": "the service may not read it", "absent": "the configuration names it, but it is not there", "large": "it is too large",
       "link": "it is a link", "private_key": "it holds a private key of backups, which does not belong on the server",
       "plain": "only an encrypted backup carries it", "old_copy": "an old copy", "rebuilt": "it is built again by itself",
       "agent": "it belongs to the agent"}


def _parser():
    p = argparse.ArgumentParser(prog="python -m sentinel", description="Backups of Sentinel Commander")
    what = p.add_mutually_exclusive_group(required=True)
    what.add_argument("--restore-backup", metavar="FILE", help="restore from this backup; the service must be stopped")
    what.add_argument("--check-backup", metavar="FILE", help="check this backup and change nothing")
    what.add_argument("--new-backup-key", action="store_true", help="make a key pair; the public key goes to config.yaml, the private one only to you")
    p.add_argument("--identity", metavar="KEYFILE", help="the file with the private key (AGE-SECRET-KEY-1...)")
    p.add_argument("--replace", action="store_true", help="overwrite an existing installation; the replaced files stay as *.pre-restore")
    p.add_argument("--databases-only", action="store_true", help="leave the configuration and the keys of this machine as they are")
    p.add_argument("--key-file", metavar="FILE", help="write the private key into this new file instead of showing it")
    p.add_argument("--print-only", action="store_true", help="do not touch config.yaml, only show the line for it")
    return p


def main(argv=None):
    args = _parser().parse_args(argv)
    from . import age_file, backup, backup_archive
    try:
        if args.new_backup_key:
            return _new_key(args)
        keys = ()
        if args.identity:
            with open(args.identity) as f:
                keys = age_file.identities(f.read(1 << 20))
        if args.check_backup:
            return _show_check(backup.verify(args.check_backup, keys))
        return _show_restore(backup.restore_all(args.restore_backup, keys, args.replace, args.databases_only), args.databases_only)
    except (OSError, EOFError, ValueError, backup_archive.BackupError) as e:
        print("failed:", e, file=sys.stderr)
        return 1


def _list(title, rows):
    if rows:
        print(title)
        for r in rows:
            print("  %s (%s)" % (r.get("path"), " ".join(x for x in (WHY.get(r.get("why"), r.get("why")), r.get("detail")) if x)))


def _show_check(r):
    for f in r["files"]:
        print("%-8s %s" % ("ok" if f["ok"] else "BAD", f["name"] + ("" if f["ok"] else ": " + f["detail"])))
    if r.get("error"):
        print("BAD     ", r["error"])
    if "contents" in r["not_verified"]:
        print("Not checked without the private key: that the key opens it, and the files inside (add --identity KEYFILE).")
    if "changes" in r["not_verified"]:
        print("Not checked: whether the file has changed since it was made (FILE.json is not next to it).")
    _list("Not in the backup:", r.get("missing"))
    print("The backup is good." if r["ok"] and not r["not_verified"] else "Nothing wrong was found." if r["ok"] else "The backup CANNOT be used.")
    return 0 if r["ok"] else 1


def _show_restore(r, databases_only):
    for p in r["restored"]:
        print("restored", p)
    if r["kept"]:
        print("The replaced files stay beside them as *%s." % r["kept"])
    if not databases_only:
        if r["aside"]:
            print("These lay outside the directories of Sentinel. Look at them and copy by hand what you need:")
            for p in r["aside"]:
                print(" ", p)
        _list("Not restored, because it was not in the backup:", r["missing"])
        _list("Left out on purpose:", r["left_out"])
        if r["notes"]:
            print("These had an access list (ACL), which is not restored; installing the package again sets those it needs:")
            for n in r["notes"]:
                print(" ", n["path"])
    print("Done. Start the service, sign in and delete the file with the private key from this machine.")
    return 0


def _new_key(args):
    from . import age_file, config
    if args.key_file:
        target = os.path.realpath(args.key_file)
        for d in (os.path.dirname(str(config.CONFIG_PATH)), config.DATA_DIR, "/var/lib/sentinel-commander", "/opt/sentinel-commander"):
            if target.startswith(os.path.realpath(d) + os.sep):
                raise ValueError("the private key does not belong into %s: choose a directory of your own" % d)
    elif not sys.stdout.isatty():
        raise ValueError("the private key would end in a file or a log: run this in a terminal, or add --key-file FILE")
    private, public = age_file.new_identity()
    text = "# private key of the backups of Sentinel\n# public key: %s\n%s\n" % (public, private)
    if args.key_file:
        with open(os.open(args.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as f:
            f.write(text)
        print("The private key is in %s. Move it to your vault and delete it here: Sentinel does not need it." % args.key_file)
    else:
        print("Private key, shown only now. Put it into your vault; without it no backup can be opened:\n\n%s" % text)
    print("Public key:  %s\nFingerprint: %s\n" % (public, age_file.fingerprint(public)))
    path = str(config.CONFIG_PATH)
    if args.print_only or not os.path.isfile(path) or not _store(path, public):
        print("Put this into config.yaml of the server:\n\nbackup:\n  public_key: %s" % public)
    else:
        print("The public key is in %s. When a tool such as Ansible writes that file, add backup.public_key there too." % path)
    return 0


def with_key(text, public):
    """The text of config.yaml with backup.public_key set and everything else as it was, None when it cannot be done safely."""
    import yaml
    try:
        want = yaml.safe_load(text) or {}
        section = want.get("backup")
        if section is not None and not isinstance(section, dict):
            return None
        want["backup"] = {**(section or {}), "public_key": public}
        lines = text.splitlines()
        at = next((i for i, x in enumerate(lines) if re.match(r"backup:\s*(#.*)?$", x)), None)
        if at is None:
            new = lines + ["", "backup:", "  public_key: " + public]
        else:
            end = next((i for i in range(at + 1, len(lines)) if re.match(r"[^\s#]", lines[i])), len(lines))
            old = next((i for i in range(at + 1, end) if re.match(r"\s+public_key:", lines[i])), None)
            indent = next((re.match(r"\s+", x)[0] for x in lines[at + 1:end] if re.match(r"\s+[^\s#]", x)), "  ")
            line = indent + "public_key: " + public
            new = lines[:old] + [line] + lines[old + 1:] if old is not None else lines[:at + 1] + [line] + lines[at + 1:]
        got = "\n".join(new) + "\n"
        return got if yaml.safe_load(got) == want else None
    except (yaml.YAMLError, AttributeError):
        return None


def _store(path, public):
    try:
        with open(path, "r+") as f:                     # in place: owner, mode and access list stay
            new = with_key(f.read(), public)
            if new is None:
                return False
            f.seek(0)
            f.write(new)
            f.truncate()
        return True
    except OSError as e:
        print("%s cannot be written: %s" % (path, e.strerror))
        return False
