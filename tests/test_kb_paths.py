"""A package installation: the service cannot write next to the program, only to its data directory."""
import base64
import os
import subprocess
import sys

import pytest

from sentinel import config, kb_paths, scope_policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def package(tmp_path, monkeypatch):
    base, data = tmp_path / "program", tmp_path / "data"
    base.mkdir()
    data.mkdir()
    monkeypatch.setattr(kb_paths, "BASE", str(base))
    monkeypatch.setattr(config, "DATA_DIR", str(data))
    monkeypatch.setattr(config, "KB_FILE_PATH", str(base / "knowledge_base.txt"))
    monkeypatch.setattr(kb_paths, "_writable", lambda p: not p.startswith(str(base)))     # root may write anywhere
    return base, data


def test_what_the_service_creates_goes_to_its_data(package):
    base, data = package
    (base / kb_paths.UPLOADS).mkdir()
    assert kb_paths.upload_dir() == str(data / kb_paths.UPLOADS)
    out, dirs = kb_paths.rebuild()
    assert out == str(data / "knowledge_base.txt")
    assert dirs == [str(base / d) for d in ("docs", "admindocs", kb_paths.UPLOADS)] + [str(data / kb_paths.UPLOADS)]
    # a document next to the program cannot be deleted by the service, so it is not offered for that
    assert [d for label, d in kb_paths.source_dirs() if label == "uploads"] == [str(data / kb_paths.UPLOADS)]


def test_a_knowledge_base_put_next_to_the_program_stays(package):
    """It may come from other documents or from a nightly timer: the service adds its uploads, both files are read."""
    base, data = package
    beside, own = base / "knowledge_base.txt", data / "knowledge_base.txt"
    beside.write_text("<<<SENTINEL_ENTRY>>>\nbeside: the blue valve\n")
    assert kb_paths.rebuild() == (str(own), [str(data / kb_paths.UPLOADS)])
    own.write_text("<<<SENTINEL_ENTRY>>>\nown: the red button\n")
    os.utime(beside, (100, 100))
    assert kb_paths.files() == [str(beside), str(own)]


def test_a_writable_program_directory_keeps_its_place(package, monkeypatch):
    base, _data = package
    monkeypatch.setattr(kb_paths, "_writable", lambda p: True)
    (base / kb_paths.UPLOADS).mkdir()
    assert kb_paths.upload_dir() == str(base / kb_paths.UPLOADS)
    assert kb_paths.rebuild()[0] == config.KB_FILE_PATH


@pytest.mark.parametrize("configured", [True, False])
def test_without_the_vector_index_a_new_file_is_still_loaded(package, monkeypatch, configured):
    from sentinel import rag
    base, data = package
    r = rag.RAGEngine.__new__(rag.RAGEngine)
    r.client, r.collection, r.kb_chunks, r._learned, r._idf, r.last_load_time = None, None, [], set(), {}, 0
    r.kb_file = config.KB_FILE_PATH
    if configured:
        (base / "knowledge_base.txt").write_text("<<<SENTINEL_ENTRY>>>\nthe blue valve closes the water\n")
    r.ingest_knowledge_base()
    (data / "knowledge_base.txt").write_text("<<<SENTINEL_ENTRY>>>\nthe red button restarts the pump\n")
    r.ingest_knowledge_base()
    text = "\n".join(r.kb_chunks)
    assert "red button" in text and ("blue valve" in text) is configured


def test_the_configuration_never_gets_into_the_knowledge_base(tmp_path, monkeypatch):
    import build_kb
    cfg = tmp_path / "config.yaml"
    cfg.write_text("auto_register_token: SECRETVALUE\nsmtp: {password: SECRETVALUE}\n")
    monkeypatch.setattr(build_kb, "SENTINEL_CONFIG", str(cfg))
    assert "SECRETVALUE" not in build_kb._sentinel_meta()


def test_the_key_goes_where_a_package_may_write(tmp_path, monkeypatch):
    beside = tmp_path / "conf" / "key"
    monkeypatch.setattr(config, "SSH_KEY_BESIDE", str(beside))
    monkeypatch.setattr(config, "SERVICE_HOME", str(tmp_path))
    assert config.ssh_key_path() == config.ssh_key_path(str(beside)) == str(tmp_path) + "/ssh/id_ed25519"
    beside.parent.mkdir()
    beside.write_text("k")
    assert config.ssh_key_path() == str(beside)                       # a key put there later is used after a reload
    assert config.ssh_key_path("/etc/other") == "/etc/other"


def test_the_builder_takes_the_output_and_does_not_notify(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.md").write_text("# Pump\n\nThe pump of the example is restarted by the red button.\n")
    out = tmp_path / "kb.txt"
    r = subprocess.run([sys.executable, os.path.join(ROOT, "build_kb.py"), "--auto", "--no-notify", "--no-meta",
                        "-s", str(tmp_path / "src"), "-o", str(out)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "red button" in out.read_text()


def test_the_key_of_a_finding_fits_into_a_path():
    key = "AGENT|web-1|what??? \u017elu\u0165"
    urlsafe = base64.urlsafe_b64encode(key.encode()).decode()
    assert "/" in base64.b64encode(key.encode()).decode() and "/" not in urlsafe
    assert scope_policy.decode_key(urlsafe) == key == scope_policy._plain_key(urlsafe)
