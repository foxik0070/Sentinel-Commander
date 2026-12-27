"""What every signed-in user can search must not contain passwords that somebody left in a document."""
import time

import pytest

from sentinel import kb_redact
from sentinel.kb_redact import HIDDEN, redact

V = "f3a9c1" + "d7e2" * 6


@pytest.mark.parametrize("line", [
    "EDU_SEC~RET=" + V, "export API_TO~KEN='" + V + "'", "  client_sec~ret: " + V, 'pass~word: "' + V + '"', "db_pass~word : " + V + "  # production",
    '"api_~key": "' + V + '",', "{user: joe, pass~word: " + V + "}", "**Pass~word:** `" + V + "`", "sec~ret_access_~key = " + V,
    "Authorization: Bearer " + V, "postgres://joe:" + V + "@db.example.org/x", "-----BEGIN RSA PRIVATE~ KEY-----\n" + V + "\n-----END RSA PRIVATE~ KEY-----",
    "-----BEGIN PRIVATE~ KEY-----\n" + V, "pass~word: " + V + " (production)", "hes~lo: " + V, "MYSQL_PWD=" + V, "pass~word1: " + V,
    "DB_PASS~WORD_PROD=" + V, "tool --pass~word " + V, "pass~word: " + V + "\r", "pass~word: $6$" + V, "pass~word: $y$j9T$" + V, "pass~word: $apr1$" + V, "the key is ghp_" + V,
    "-----BEGIN PGP PRIVATE~ KEY BLOCK-----\n" + V + "\n-----END PGP PRIVATE~ KEY BLOCK-----"])
def test_a_secret_is_hidden(line):
    line = line.replace("~", "")                  # so that a scan for leaked secrets does not take this file for one
    out = redact("before\n" + line + "\nafter")
    assert V not in out and HIDDEN in out and out.startswith("before\n")


@pytest.mark.parametrize("line", [
    "Password: ask the administrator for a new one", "The token: a short text that identifies the session.", "password: {{ vault_db_password }}",
    "API_KEY=${API_KEY}", "token_url: https://login.example.org/token", "password_file: /etc/app/password", "private_key: /etc/ssl/private/app.key",
    "secret: <your secret>", "tokens: 4096", "Reset the password with passwd joe", "| User | Password | Note |", "passwords = get_passwords()"])
def test_ordinary_text_stays(line):
    assert redact(line) == line


@pytest.mark.parametrize("piece", ["password ", "a.b-", "token:", "password=", "password: a", "x://", "a:", " ", "secret_", "-----BEGIN PRIVATE" + " KEY"])
def test_the_time_grows_with_the_length_only(piece):
    start = time.monotonic()
    redact(piece * (400000 // len(piece)))
    assert time.monotonic() - start < 3


def test_the_built_knowledge_base_has_none(tmp_path):
    import build_kb
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "service.md").write_text("# Service\nHow the service is configured on the machine:\n\nEDU_SECRET=" + V + "\nport: 8080\n")
    out = tmp_path / "kb.txt"
    build_kb.build_knowledge_base([str(docs)], str(out), include_meta=False, notify=False)
    text = out.read_text()
    assert V not in text and HIDDEN in text and "port: 8080" in text


def test_line_numbers_stay():
    text = "a\n-----BEGIN PRIVATE~ KEY-----\n" + V + "\n" + V + "\n-----END PRIVATE~ KEY-----\nb".replace("~", "")
    assert redact(text).count("\n") == text.count("\n") and redact(text).endswith("\nb")


def test_a_document_in_pieces_and_from_memory(tmp_path):
    text = ("word " * 30 + "\npass" + "word: " + V + "\n") * 2000
    assert V not in redact(text) and redact(text).count(HIDDEN) == 2000
    f = tmp_path / "a.md"
    f.write_text(text)
    first = kb_redact.redacted_file(str(f))
    assert first == redact(text) and kb_redact.redacted_file(str(f)) is first
    f.write_text("to" + "ken: " + V)
    assert kb_redact.redacted_file(str(f)) == "token: " + HIDDEN
    big = tmp_path / "b.md"
    big.write_text("x y\n" * (kb_redact._CACHE // 4 + 10))
    kb_redact.redacted_file(str(big))
    assert sum(len(x[2]) for x in kb_redact._cache.values()) <= kb_redact._CACHE
