"""Encrypted backups: the format of age, damage of every kind, no plain archive by mistake, what is missing, the whole restore."""
import base64
import errno
import io
import os
import shutil
import sqlite3
import subprocess
from unittest import mock

import pytest

from sentinel import age_file, approval_signing, backup, backup_archive, backup_cli, config, ssh_utils, state

# made by the tool age 1.0.0 for an invented key
KEY = "AGE-SECRET-KEY-~1RRP4XKUG42QG0GCK86N0V8Y5QX6TWGZC37RZWQS2YEPEYE0K7E2S0R7W95".replace("~", "")
FROM_TOOL = ("YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBkTWpwczlMVXVOTGFXU1gzMGNRK0hJVm9vczRkSEtQNDUreDlrUXJZMkhvCmpzL3dsMEZnMVp2ZVRM"
             "YnZMRDNVQmRjMjNLTXNFWnROQXhibjFQd3ZHTjAKLS0tIEhtQjQzV0h6ZHlaeEs4VDVsUlYzTlBWeVg3dGxaelEwdERiWFpUM2MrZzgKNIrhFbk35MqWbRdZ"
             "nuCPKaSclg5SZyurPNmChIFBXTyOCScMRtJOjbllUi0=")
SIZE = age_file.CHUNK + age_file.TAG


def seal(data, public):
    out = io.BytesIO()
    w = age_file.Writer(out, age_file.recipient(public))
    w.write(data)
    w.close()
    return out.getvalue()


def opened(blob, private):
    return age_file.Reader(io.BytesIO(blob), age_file.identities(private)).read()


# ── the format ──────────────────────────────────────────────────────────
def test_a_file_made_by_the_tool_is_read():
    assert opened(base64.b64decode(FROM_TOOL), "# a comment\n" + KEY + "\n") == b"example only"


@pytest.mark.skipif(not shutil.which("age"), reason="the tool age is not installed")
def test_the_tool_reads_ours(tmp_path):
    private, public = age_file.new_identity()
    (tmp_path / "k").write_text(private + "\n")
    data = os.urandom(200000)
    (tmp_path / "f").write_bytes(seal(data, public))
    assert subprocess.run(["age", "-d", "-i", str(tmp_path / "k"), str(tmp_path / "f")], capture_output=True).stdout == data


@pytest.mark.parametrize("size", [0, 1, age_file.CHUNK - 1, age_file.CHUNK, age_file.CHUNK + 1, 3 * age_file.CHUNK])
def test_every_size_comes_back(size):
    private, public = age_file.new_identity()
    data = os.urandom(size)
    assert opened(seal(data, public), private) == data


def test_damage_of_every_kind_is_refused():
    private, public = age_file.new_identity()
    blob = seal(os.urandom(4 * age_file.CHUNK + 100), public)
    start = len(blob) - 4 * SIZE - 100 - age_file.TAG
    head, parts = blob[:start], [blob[start + i * SIZE:start + (i + 1) * SIZE] for i in range(5)]
    whole = opened(blob, private)
    assert len(whole) == 4 * age_file.CHUNK + 100
    flipped = bytearray(blob)
    flipped[start + SIZE + 5] ^= 1
    header = bytearray(blob)
    header[60] = header[60] ^ 1
    for name, bad in {"tampered": bytes(flipped), "header": bytes(header), "swapped": head + b"".join([parts[1], parts[0], *parts[2:]]),
                      "left out": head + b"".join([parts[0], *parts[2:]]), "cut at a chunk": head + b"".join(parts[:4]),
                      "cut inside": blob[:-7], "added": blob + b"x", "doubled": blob + parts[4], "only the header": blob[:start]}.items():
        with pytest.raises(age_file.AgeError):
            opened(bad, private)
            pytest.fail(name)


def test_wrong_key_and_wrong_words():
    private, public = age_file.new_identity()
    with pytest.raises(age_file.AgeError) as e:
        opened(seal(b"x", public), age_file.new_identity()[0])
    assert e.value.code == "wrong_key"
    assert opened(seal(b"x", public), age_file.new_identity()[0] + "\n" + private) == b"x"        # the old and the new key in one file
    for text, code in ((private, "private_key"), (public[:-1] + ("q" if public[-1] != "q" else "p"), "bad_key"), ("age1", "bad_key"), (5, "bad_key")):
        with pytest.raises(age_file.AgeError) as e:
            age_file.recipient(text)
        assert e.value.code == code and str(text) not in str(e.value).replace("(age1...)", "")
    assert len(age_file.fingerprint(public)) == 16


# ── a machine with a whole installation ─────────────────────────────────
@pytest.fixture
def site(tmp_path, monkeypatch):
    private, public = age_file.new_identity()

    def use(name):
        root = tmp_path / name
        db, data, etc, conf = (root / x for x in ("db", "data", "etc", "conf"))
        monkeypatch.setattr(state, "DB_FILE", str(db / "sentinel_state.db"))
        monkeypatch.setattr(config, "DATA_DIR", str(data))
        monkeypatch.setattr(config, "CONFIG_PATH", etc / "config.yaml")
        monkeypatch.setattr(config, "SECRET_KEY_FILE", str(db / "secret_key"))
        monkeypatch.setattr(config, "SSH_KEY_BESIDE", str(conf / ".id_ed25519"))
        monkeypatch.setattr(config, "SSH_KEY_PATH", str(conf / ".id_ed25519"))
        monkeypatch.setattr(config, "HTTPS_KEY_FILE", str(tmp_path / "elsewhere" / "web.key"))
        monkeypatch.setattr(config, "HTTPS_CERT_FILE", "")
        monkeypatch.setattr(config, "LDAP_CA_CERT", "")
        monkeypatch.setattr(config, "DUTY", {}, raising=False)
        monkeypatch.setattr(ssh_utils, "KNOWN_HOSTS_PATH", str(db / "known_hosts"))
        monkeypatch.setattr(backup, "DROP_INS", str(tmp_path / "none"))
        return db, data, etc, conf

    db, data, etc, conf = use("old")
    for d in (db, data, etc / "tls", conf, tmp_path / "elsewhere"):
        d.mkdir(parents=True)
    for path, text, mode in ((etc / "config.yaml", "instance_name: lab\n", 0o640), (etc / "ai-gateway.yaml", "token: a~b\n", 0o640),
                             (etc / "tls" / "sentinel.key", "tls~key", 0o640), (etc / "config.yaml.bak", "old", 0o600),
                             (db / "secret_key", "s~" * 20, 0o600), (db / "known_hosts", "h", 0o600), (db / "agent_token", "t~t", 0o600),
                             (data / approval_signing.PRIVATE, "sign~key", 0o600), (conf / ".id_ed25519", "ssh~key", 0o600),
                             (tmp_path / "elsewhere" / "web.key", "web~key", 0o600)):
        path.write_text(text)
        path.chmod(mode)
    (etc / "linked").symlink_to(tmp_path / "elsewhere")
    c = sqlite3.connect(state.DB_FILE)
    c.execute("CREATE TABLE problems (key TEXT, v TEXT)")
    c.executemany("INSERT INTO problems VALUES (?, ?)", [("HOST|%d" % i, os.urandom(200).hex()) for i in range(2000)])
    c.commit()
    c.close()
    monkeypatch.setattr(config, "BACKUP", {"dir": str(tmp_path / "backups"), "keep": 3, "public_key": public})
    backup.LAST_ERROR.update(code="", text="")
    s = mock.Mock(private=private, public=public, use=use, keys=age_file.identities(private), tmp=tmp_path, etc=etc, db=db, data=data)
    s.made = lambda: backup.path_of(backup.create())
    return s


def rows():
    c = sqlite3.connect(state.DB_FILE)
    try:
        return c.execute("SELECT * FROM problems ORDER BY key").fetchall()
    finally:
        c.close()


def left(site):
    return sorted(os.listdir(site.tmp / "backups")), [n for n in os.listdir(site.db) if n.startswith("tmp")]


def test_the_archive_is_encrypted_and_names_its_key(site):
    path = site.made()
    assert age_file.fingerprint(site.public) in os.path.basename(path) and path.endswith(".tar.gz.age")
    assert os.stat(path).st_mode & 0o777 == 0o600
    blob = open(path, "rb").read() + open(path + ".json", "rb").read()
    assert b"HOST|" not in blob and b"tls~key" not in blob and site.private.encode() not in blob
    row = backup.listing()[0]
    assert row["encrypted"] and row["key"] == age_file.fingerprint(site.public)
    assert backup.encryption() == {"on": True, "key": row["key"], "error": ""}
    assert left(site) == ([os.path.basename(path), os.path.basename(path) + ".json"], [])


def test_what_is_in_it_and_what_is_not(site):
    (site.etc / "big.bin").write_bytes(b"0" * 100)
    (site.etc / "key.txt").write_text(site.private)
    with mock.patch.object(backup_archive, "MAX_FILE", 99):
        path = site.made()
    m = backup_archive.manifest_of(path, site.keys)
    assert {"config.yaml", "secret_key", "known_hosts", "etc/ai-gateway.yaml", "etc/tls/sentinel.key", "conf/.id_ed25519",
            "outside" + str(site.tmp / "elsewhere" / "web.key"), approval_signing.PRIVATE, "sentinel_state.db"} == set(m["files"])
    assert {os.path.basename(x["path"]): x["why"] for x in m["missing"]} == {"linked": "link", "big.bin": "large", "key.txt": "private_key"}
    assert {os.path.basename(x["path"]): x["why"] for x in m["left_out"]} == {"config.yaml.bak": "old_copy", "agent_token": "agent"}
    assert backup.contents(os.path.basename(path))["missing"] == m["missing"]


@pytest.mark.skipif(os.geteuid() == 0 and not shutil.which("setpriv"), reason="root reads everything")
def test_a_file_the_service_may_not_read_is_named(site):
    real = os.open

    def refuse(path, *a, **kw):
        if str(path).endswith("ai-gateway.yaml"):
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return real(path, *a, **kw)
    with mock.patch.object(backup_archive.os, "open", refuse):
        site.made()
    assert {"path": str(site.etc / "ai-gateway.yaml"), "why": "denied"} in backup.contents(backup.listing()[0]["name"])["missing"]


def test_a_plain_archive_leaves_the_other_keys_out_and_says_so(site, monkeypatch):
    monkeypatch.setattr(config, "BACKUP", {"dir": str(site.tmp / "backups")})
    path = site.made()
    assert path.endswith("0.tar.gz") or path.endswith(".tar.gz")
    assert set(backup_archive.manifest_of(path)["files"]) == {"config.yaml", "secret_key", "known_hosts", approval_signing.PRIVATE, "sentinel_state.db"}
    why = {x["path"]: x["why"] for x in backup.contents(os.path.basename(path))["missing"]}
    assert why[str(site.etc / "tls" / "sentinel.key")] == "plain"
    assert backup.verify(path)["ok"]


@pytest.mark.parametrize("wrong", ["age1nonsense", "PRIVATE", 7, ["x"]])
def test_a_wrong_key_never_makes_a_plain_archive(site, monkeypatch, wrong):
    wrong = site.private if wrong == "PRIVATE" else wrong
    monkeypatch.setitem(config.BACKUP, "public_key", wrong)
    with pytest.raises(age_file.AgeError):
        backup.create()
    assert os.listdir(site.tmp / "backups") == [] if os.path.isdir(site.tmp / "backups") else True
    assert backup.LAST_ERROR["code"] in ("bad_key", "private_key") and site.private not in str(backup.LAST_ERROR)
    assert backup.encryption()["error"] == backup.LAST_ERROR["code"]


def test_a_failure_of_the_encryption_leaves_nothing(site):
    good = site.made()
    before = left(site)
    with mock.patch.object(age_file.Writer, "_put", side_effect=RuntimeError("broken")), pytest.raises(RuntimeError):
        with mock.patch.object(backup, "datetime", mock.Mock(now=lambda: __import__("datetime").datetime(2030, 1, 1))):
            backup.create()
    assert left(site) == before and backup.verify(good)["ok"] and backup.LAST_ERROR["code"] == "other"


def test_a_disk_that_fills_up_while_writing_leaves_nothing(site):
    with mock.patch.object(backup_archive._Counted, "write", side_effect=OSError(errno.ENOSPC, "No space left on device")), pytest.raises(OSError):
        backup.create()
    assert left(site) == ([], []) and backup.LAST_ERROR["code"] == "space"


def test_plain_archives_go_only_by_the_retention(site, monkeypatch):
    d = site.tmp / "backups"
    d.mkdir()
    for i in range(1, 4):
        (d / ("sentinel_backup_2026010%d_000000.tar.gz" % i)).write_text("x")
    site.made()
    names = [r["name"] for r in backup.listing()]
    assert len(names) == 3 and names[0].endswith(".age") and names[1:] == ["sentinel_backup_20260103_000000.tar.gz", "sentinel_backup_20260102_000000.tar.gz"]
    assert backup.delete(names[0]) and not [n for n in os.listdir(d) if n.endswith(".json")]


def test_the_backups_do_not_go_into_the_next_backup(site, monkeypatch):
    monkeypatch.setitem(config.BACKUP, "dir", str(site.db / "copies"))
    site.made()
    assert not [n for n in backup_archive.manifest_of(site.made(), site.keys)["files"] if "sentinel_backup" in n]


# ── the check ───────────────────────────────────────────────────────────
def test_the_check_without_the_key_says_how_far_it_got(site):
    path = site.made()
    r = backup.verify(path)
    assert r["ok"] and r["encrypted"] and r["not_verified"] == ["contents"] and r["count"] == 9
    full = backup.verify(path, site.keys)
    assert full["ok"] and full["not_verified"] == [] and len(full["files"]) == 9
    assert not backup.verify(path, age_file.identities(KEY))["ok"]
    blob = bytearray(open(path, "rb").read())
    blob[len(blob) // 2] ^= 1
    open(path, "wb").write(bytes(blob))
    assert not backup.verify(path)["ok"] and not backup.verify(path, site.keys)["ok"]
    os.unlink(path + ".json")
    assert backup.verify(path)["not_verified"] == ["contents", "changes"]             # only the shape can be told now
    open(path, "wb").write(bytes(blob[:100]))
    assert not backup.verify(path)["ok"]


def test_a_damaged_database_is_told_when_it_goes_in(site):
    with mock.patch.object(backup_archive, "check_databases", lambda files: {"sentinel_state.db": "malformed"}):
        path = site.made()
    r = backup.verify(path)
    assert not r["ok"] and r["files"] == [{"name": "sentinel_state.db", "ok": False, "detail": "malformed"}]


# ── the restore ─────────────────────────────────────────────────────────
def test_the_whole_restore_on_an_empty_machine(site):
    want, path = rows(), site.made()
    db, data, etc, conf = site.use("new")
    r = backup.restore_all(path, site.keys)
    assert rows() == want
    assert (etc / "tls" / "sentinel.key").read_text() == "tls~key" and (etc / "ai-gateway.yaml").read_text() == "token: a~b\n"
    assert (db / "secret_key").read_text() == "s~" * 20 and (data / approval_signing.PRIVATE).read_text() == "sign~key"
    assert (conf / ".id_ed25519").read_text() == "ssh~key"
    assert (etc / "config.yaml").stat().st_mode & 0o777 == 0o640 and (db / "secret_key").stat().st_mode & 0o777 == 0o600
    beside = db / backup.BESIDE
    assert beside.stat().st_mode & 0o777 == 0o700 and len(r["aside"]) == 1
    assert (beside / str(site.tmp / "elsewhere" / "web.key")[1:]).read_text() == "web~key"
    assert [os.path.basename(x["path"]) for x in r["missing"]] == ["linked"] and not r["kept"]
    assert not [n for d in (db, data, etc) for n in os.listdir(d) if "restor" in n and n != backup.BESIDE]


def test_an_existing_installation_needs_the_switch_and_keeps_its_files(site):
    path = site.made()
    (site.etc / "config.yaml").write_text("instance_name: later\n")
    with pytest.raises(backup_archive.BackupError) as e:
        backup.restore_all(path, site.keys)
    assert e.value.code == "exists" and (site.etc / "config.yaml").read_text() == "instance_name: later\n"
    r = backup.restore_all(path, site.keys, replace=True)
    assert (site.etc / "config.yaml").read_text() == "instance_name: lab\n" and r["kept"] == ".pre-restore"
    assert (site.etc / "config.yaml.pre-restore").read_text() == "instance_name: later\n"
    assert backup.restore_all(path, site.keys, replace=True)["kept"].startswith(".pre-restore-")
    assert (site.etc / "config.yaml.pre-restore").read_text() == "instance_name: later\n"


def test_databases_only_leaves_the_configuration(site):
    want, path = rows(), site.made()
    (site.etc / "config.yaml").write_text("instance_name: later\n")
    c = sqlite3.connect(state.DB_FILE); c.execute("DELETE FROM problems"); c.commit(); c.close()
    r = backup.restore_all(path, site.keys, replace=True, databases_only=True)
    assert rows() == want and r["restored"] == [state.DB_FILE] and (site.etc / "config.yaml").read_text() == "instance_name: later\n"


def test_a_running_server_is_never_overwritten(site):
    path = site.made()
    p = subprocess.Popen(["sleep", "60"], stdin=open(state.DB_FILE, "rb"))
    try:
        with pytest.raises(backup_archive.BackupError) as e:
            backup.restore_all(path, site.keys, replace=True)
        assert e.value.code == "running"
    finally:
        p.kill()
        p.wait()


@pytest.mark.parametrize("how", ["wrong key", "no key", "tampered", "cut"])
def test_nothing_is_written_before_the_archive_is_verified(site, how):
    path = site.made()
    blob = bytearray(open(path, "rb").read())
    if how == "tampered":
        blob[-40] ^= 1
    open(path, "wb").write(bytes(blob[:-30] if how == "cut" else blob))
    db, data, etc, conf = site.use("new")
    keys = {"wrong key": age_file.identities(KEY), "no key": ()}.get(how, site.keys)
    with pytest.raises((backup_archive.BackupError, age_file.AgeError)):
        backup.restore_all(path, keys)
    assert not data.exists() and not etc.exists() and not conf.exists() and (not db.exists() or os.listdir(db) == [])


def test_a_disk_that_fills_up_during_the_restore_takes_everything_back(site):
    path = site.made()
    (site.etc / "config.yaml").write_text("instance_name: later\n")
    before = {p: p.read_bytes() for d in (site.db, site.data, site.etc) for p in d.rglob("*") if p.is_file()}
    real, calls = os.rename, []

    def full(a, b):
        calls.append(b)
        if len(calls) == 14:
            raise OSError(errno.ENOSPC, "No space left on device")
        real(a, b)
    with mock.patch.object(backup_archive.os, "rename", full), pytest.raises(OSError):
        backup.restore_all(path, site.keys, replace=True)
    assert len(calls) >= 14
    assert {p: p.read_bytes() for d in (site.db, site.data, site.etc) for p in d.rglob("*") if p.is_file()} == before
    with mock.patch.object(backup_archive.shutil, "disk_usage", return_value=mock.Mock(free=1000)), pytest.raises(backup_archive.BackupError) as e:
        backup.restore_all(path, site.keys, replace=True)
    assert e.value.code == "space"


def test_an_archive_cannot_choose_where_it_is_written(site):
    def forged(change):
        got = backup_archive.Collection(str(site.tmp))
        got.file("etc/x", str(site.etc / "config.yaml"), "etc", "x")
        change(got)
        path = str(site.tmp / "forged.age")
        backup_archive.write(path, got, backup.COMPONENT, "1", age_file.recipient(site.public))
        for _, p in got.files:
            os.unlink(p)
        return path
    for bad in ("../../x", "/etc/x", "a/../x"):
        path = forged(lambda g: g.info["etc/x"].update(path=bad))
        site.use("new")
        with pytest.raises(backup_archive.BackupError):
            backup.restore_all(path, site.keys)
        site.use("old")
    path = forged(lambda g: g.info["etc/x"].update(place="usr", mode="6777"))
    db, *_ = site.use("new")
    backup.restore_all(path, site.keys)
    assert (db / backup.BESIDE / "x").stat().st_mode & 0o7777 == 0o775                  # beside, without setuid
    path = forged(lambda g: g.info["etc/x"].update(path="sub/x"))
    _, _, etc, _ = site.use("third")
    etc.mkdir(parents=True)
    (etc / "sub").symlink_to(site.tmp / "elsewhere")
    with pytest.raises(backup_archive.BackupError):
        backup.restore_all(path, site.keys)
    assert os.listdir(site.tmp / "elsewhere") == ["web.key"]


def test_a_backup_of_another_component_is_refused(site):
    with mock.patch.object(backup, "COMPONENT", "sentinel-alert"):
        path = site.made()
    site.use("new")
    with pytest.raises(backup_archive.BackupError) as e:
        backup.restore_all(path, site.keys)
    assert e.value.code == "component"


# ── the commands ────────────────────────────────────────────────────────
def test_a_new_key_is_shown_once_and_only_the_public_one_is_stored(site, capsys):
    out = site.tmp / "vault.txt"
    (site.etc / "config.yaml").write_text("# mine\nbackup:\n  enabled: true  # daily\nweb:\n  port: 5050\n")
    assert backup_cli.main(["--new-backup-key"]) == 1                                    # not a terminal: it would end in a log
    assert backup_cli.main(["--new-backup-key", "--key-file", str(site.etc / "k")]) == 1
    capsys.readouterr()
    assert backup_cli.main(["--new-backup-key", "--key-file", str(out)]) == 0
    printed, text = capsys.readouterr().out, (site.etc / "config.yaml").read_text()
    public = age_file._encode("age", age_file._raw(age_file.identities(out.read_text())[0].public_key()))
    assert text == "# mine\nbackup:\n  public_key: %s\n  enabled: true  # daily\nweb:\n  port: 5050\n" % public
    assert "SECRET" not in printed + text and out.stat().st_mode & 0o777 == 0o600
    assert backup_cli.main(["--new-backup-key", "--key-file", str(out)]) == 1            # never over an existing file


@pytest.mark.parametrize("before, after", [
    ("a: 1\n", "a: 1\n\nbackup:\n  public_key: K\n"), ("", "\nbackup:\n  public_key: K\n"),
    ("backup:\n    keep: 2\n    public_key: old\nb: 1\n", "backup:\n    keep: 2\n    public_key: K\nb: 1\n"),
    ("backup: {keep: 2}\n", None), ("backup: 5\n", None)])
def test_the_key_is_put_into_the_configuration_without_touching_the_rest(before, after):
    assert backup_cli.with_key(before, "K") == after


def test_check_and_restore_from_the_command_line(site, capsys):
    path, key = site.made(), site.tmp / "k"
    key.write_text(site.private + "\n")
    assert backup_cli.main(["--check-backup", path]) == 0
    assert "Not checked without the private key" in capsys.readouterr().out
    assert backup_cli.main(["--check-backup", path, "--identity", str(key)]) == 0
    assert "The backup is good." in capsys.readouterr().out
    site.use("new")
    assert backup_cli.main(["--restore-backup", path]) == 1
    assert "private key is needed" in capsys.readouterr().err
    assert backup_cli.main(["--restore-backup", path, "--identity", str(key)]) == 0
    out = capsys.readouterr().out
    assert "web.key -> /" in out and "linked (it is a link)" in out and "delete the file with the private key" in out


def test_the_commands_leave_nothing_behind_on_an_empty_machine(site):
    """A database, a session secret or logs made by the command itself would stand in the way of the restored ones."""
    path = site.made()
    empty = site.tmp / "machine"
    empty.mkdir()
    code = ("import os, sys; from sentinel import backup_cli, config, state_base; "
            "config.CONFIG_PATH = __import__('pathlib').Path(sys.argv[2]) / 'etc' / 'config.yaml'; "
            "r = backup_cli.main(['--check-backup', sys.argv[1]]); "
            "from sentinel import backup; backup.places(); "
            "sys.exit(r or ('sentinel.state' in sys.modules) or ('sentinel.utils' in sys.modules))")
    env = dict(os.environ, SENTINEL_DB_DIR=str(empty), SENTINEL_OFFLINE_COMMAND="1", PYTHONPATH=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    r = subprocess.run([__import__("sys").executable, "-B", "-c", code, path, str(empty)], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert os.listdir(empty) == []
