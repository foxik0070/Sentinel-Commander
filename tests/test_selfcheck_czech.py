"""Findings about Sentinel itself are wholly Czech for a Czech reader: no detail of selfcheck.py keeps its English words."""
import ast
import inspect
import re
import textwrap

import pytest

from sentinel import audit, backup_archive, duty, duty_config, finding_text, notify_app, selfcheck

# {check: details as the check returns them}. A new check or a new text of a check must be added here, and to finding_text._SELF_CS.
SAMPLES = {
    "disk_low": ["3.0 GB free (3 %) on the disk of the databases"],
    "db_large": ["sentinel_state.db 5.2 GB, sentinel_state_vulns.db 4.4 GB"],
    "wal_large": ["the write-ahead log is 512 MB (it is not being checkpointed)"],
    "db_integrity": ["*** in database main ***"],                                    # words of SQLite
    "backup_old": ["scheduled backups are on, but there is no backup yet", "the newest backup is 100 h old (every 24 h is set)"],
    "backup_unverified": ["the newest backup b.tar.gz does not verify: " + x for x in (
        "unknown error", "not a Sentinel backup", "a.db (missing), b.db (checksum differs)", "CRC",
        "the file has changed since it was made", "the file is cut off", "the header is damaged", "this is not a file of age")],
    "backup_failed": ["backup.public_key holds the private key: make a new pair and take the private one off this server",
                      "backup.public_key is not a public key of age (age1...)", "the last one ended with an error: ENOSPC"],
    "backup_plain": ["no key is set, the archives can be read by whoever gets them"],
    "audit_chain": ["%s (record #%s)" % x for x in (
        ("the link to the previous record is broken (a record was removed or inserted)", 7), ("the record was changed", 7),
        ("the log is shorter than at an earlier checkpoint (records were cut off the end)", None), ("broken", 7))],
    "vuln_data_old": ["the vulnerability data have never been downloaded", "the vulnerability data are 120 h old (refresh every 24 h)",
                      "the Ubuntu vulnerability data are not current: 600 h old", "the Ubuntu vulnerability data are not current: HTTP 503"],
    "vuln_no_data": ["2 machine(s): web-1 (ubuntu 25.10), web-2 (ubuntu 25.10)"],
    "webhooks_failing": ["the last 20 outgoing webhook deliveries all failed"],
    "notify_given_up": ["3 notification(s) in the last 24 h were not delivered and are not tried again"],
    "notify_app_down": ["it " + x for x in (
        "does not answer (ConnectTimeout)", "refuses the source key", "refuses messages, the clock of this server may be wrong",
        "has an address that leads to an internal network", "has an unknown name", "does not finish its answer in 20 s", "answers HTTP 502",
        "refuses requests, there are too many of them (HTTP 429)", "sends something else than the service would",
        "cannot be used, the stored keys cannot be read (SECRET_KEY has changed)", "cannot be used, the library PyNaCl is missing")],
    "notify_app_phones": ["1 phone(s) paired with this Sentinel are missing in its database"],
    "ai_gateway_down": ["http://ai.example.org:5057 does not answer (URLError)"],
    "cert_expiring": ["the certificate file /etc/tls/a.pem cannot be read (missing, or no permission for the service user)",
                      "the web certificate expired (2026-12-01)", "the web certificate expires in 5 days (2027-01-02)"],
    "process_memory": ["the process holds 5120 MB of memory"],
    "process_threads": ["the process runs 900 threads"],
    "process_cpu": ["the process used 200 % of one core since the last check"],
    "restart_loop": ["7 starts in the last 24 hours"],
    "log_unread": ["2 log(s): a.log (PermissionError), b.log (OSError)"],
    "queue_stuck": ["3 task(s) have waited or run for more than 30 minutes"],
    "agent_pending": ["2 new machine(s) registered themselves and wait for approval: web-1, web-2", "12 more: web-3 (+11)", "web-4"],
    "fim_unreadable": ["2 watched file(s): /etc/shadow, /etc/sudoers"],
    "agents_unsigned": ["2 machine(s) report without signing their requests: web-1, web-2"],
    "admins_no_2fa": ["1 administrator account(s) sign in with a password only", "3 administrator account(s) sign in with a password only",
                      "security.require_admin_2fa_after is not a date (YYYY-MM-DD): a second factor is not required"],
    "phone_keys_unused": ["2 key(s) of phones have not been used for 30 days"],
    "api_keys_old": ["API keys without an expiry: a, b", "API keys without an expiry: a; not used for 90 days: b", "API keys not used for 90 days: b"],
    "api_key_ending": ["1 API key(s) end or ended within 14 days: a (2027-01-10)"],
    "accounts_idle": ["2 local account(s) without a sign-in for 90 days: a, b"],
    "config_not_loaded": ["/etc/sentinel/config.yaml is not accessible for this account: EACCES", "/etc/sentinel/config.yaml cannot be read: EIO"],
    "runs_as_root": ["2 component(s) run as root: Sentinel Commander, web-1"],
    "duty_config": [
        "it must hold options, not one value", "unknown option colour",
        "url must be the address of a Google table as copied from the browser (https://docs.google.com/spreadsheets/d/…)",
        "key_file must be the full path of the key file", "people: put abbreviations and logins that look like yes, no, on or off in quotes",
        "people must be a list of lines `abbreviation: login`; people: the abbreviation ABC is there twice",
        "sheet must contain the year and the month, for example %Y%m", "range must look like A4:D34 and have at most 1000 rows",
        "columns: use date, l1 and l2 with a letter of a column; columns: Z is outside the range",
        "columns must name the column with the date and at least one of l1, l2",
        "date_formats must hold the day and the month, for example %d.%m.%Y", 'hours must look like "08:00-16:00"',
        "days must be a list of mon, tue, wed, thu, fri, sat, sun", "notify must be l1 or l2 with low, medium, high or critical"],
    "duty_old": [r + d for r in duty.REASONS.values() for d in ("", " (HTTP 403)", " (too slow), 26 h", " (too long)")],
    "duty_people": ["abbreviations without a login: QQ; logins without an account: ABC + 1; disabled accounts: DEF; "
                    "on duty, but without notifications set up: JJ; on duty, but with a role that gets no notifications: KK; "
                    "rows with a name and without a date of the month (202612): 16; working days without a name (2026-12): 24, 25"],
}
ENGLISH = re.compile(r"\b(the|an|of|is|are|was|were|it|its|has|have|does|not|never|must|cannot|with|without|and|or|for|from|than|more|most|"
                     r"starts|hours|minutes|old|holds|memory|threads|waited|run|runs|task|report|reports|requests?|machines?|components?|"
                     r"free|disk of|backups?|records?|broken|missing|unknown|error|failed|expired|expires|read|refuses|answers?|"
                     r"too|slow|long|names?|accounts?|rows|working|service|table|key|used|last|check(?!-))\b(?! \w+\])", re.I)
SEVERITIES = {"low", "medium", "high", "critical"}


def czech(check, detail):
    return finding_text.text("Sentinel health [%s]: %s" % (check, detail), "cs", plugin="sentinel_self_check")


def constants(node):
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def tree(function):
    body = ast.parse(textwrap.dedent(inspect.getsource(function))).body[0]
    if ast.get_docstring(body):
        body.body = body.body[1:]
    return body


def sampled(check, constant):
    """Is a string constant of the code (with its %d, %s) in one of the samples?"""
    pattern = "".join(".*" if re.fullmatch(r"%[\d.]*[a-z]", p) else re.escape(p.replace("%%", "%")) for p in re.split(r"(%[\d.]*[dsf])", constant))
    return any(re.search(pattern, s) for s in SAMPLES[check])


@pytest.mark.parametrize("check", sorted(set(selfcheck.CHECKS) | set(SAMPLES)))
def test_no_english_words_in_a_czech_finding(check):
    assert check in selfcheck.CHECKS and SAMPLES.get(check), "a check without a sample of its texts"
    for detail in SAMPLES[check]:
        text = czech(check, detail)
        assert "Sentinel health" not in text
        assert not ENGLISH.findall(re.sub(r"python -m \S+ --\S+|\(ConnectTimeout\)|hours musí|backup\.public_key", "", text)), text


def test_every_text_of_the_checks_has_a_sample():
    for check, function in selfcheck.CHECKS.items():
        for node in ast.walk(tree(function)):
            if isinstance(node, ast.Tuple) and len(node.elts) > 1 and set(constants(node.elts[0])) & SEVERITIES:
                for c in constants(node.elts[1]):
                    assert not re.search(r"[a-z]{3}", c) or c in ("updated", "ubuntu_error", "error", "reason", "bad_id", "queue_stuck_minutes", "text") or sampled(check, c), (check, c)


def test_every_reason_made_elsewhere_has_a_sample():
    for check, function in (("audit_chain", audit.verify), ("backup_unverified", backup_archive.verify), ("duty_config", duty_config.parse),
                            ("notify_app_down", notify_app._request), ("notify_app_down", notify_app.down)):
        texts = [c for c in constants(tree(function)) if re.search(r"\w \w", c) and not re.match("SELECT|PRAGMA", c)]
        assert texts
        for c in texts:
            assert sampled(check, c), (check, c)
    calls = [n for n in ast.walk(tree(notify_app._call)) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "_failed"]
    assert calls and all(sampled("notify_app_down", c) for n in calls for a in n.args for c in constants(a))


@pytest.mark.parametrize("check, detail, expected", [
    ("restart_loop", "1 starts in the last 24 hours", ": 1 start za posledních 24 hodin."),
    ("restart_loop", "2 starts in the last 24 hours", ": 2 starty za posledních 24 hodin."),
    ("restart_loop", "7 starts in the last 24 hours", ": 7 startů za posledních 24 hodin."),
    ("queue_stuck", "1 task(s) have waited or run for more than 30 minutes", ": 1 úloha čeká nebo běží déle než 30 min."),
    ("queue_stuck", "3 task(s) have waited or run for more than 30 minutes", ": 3 úlohy čekají nebo běží déle než 30 min."),
    ("queue_stuck", "22 task(s) have waited or run for more than 30 minutes", ": 22 úloh čeká nebo běží déle než 30 min."),
    ("cert_expiring", "the web certificate expires in 0 days (2026-12-28)", "skončí za méně než den (2026-12-28)"),
    ("cert_expiring", "the web certificate expires in 1 days (2026-12-29)", "skončí za 1 den (2026-12-29)"),
    ("cert_expiring", "the web certificate expires in 4 days (2027-01-01)", "skončí za 4 dny (2027-01-01)"),
    ("cert_expiring", "the web certificate expires in 5 days (2027-01-02)", "skončí za 5 dní (2027-01-02)"),
    ("vuln_no_data", "1 machine(s): web-1 (ubuntu 25.10)", ": 1 stroj: web-1 (ubuntu 25.10)."),
    ("agents_unsigned", "5 machine(s) report without signing their requests: a, b, c, d, e", ": 5 strojů: a, b, c, d, e."),
    ("disk_low", "3.0 GB free (3 %) on the disk of the databases", ": volných 3,0 GB (3 %)."),
    # what comes from outside stays as it is
    ("config_not_loaded", "/etc/sentinel/config.yaml: ScannerError: the value is not closed", "ScannerError: the value is not closed"),
    ("backup_unverified", "the newest backup b.tar.gz does not verify: the disk is broken", ": b.tar.gz: the disk is broken."),
    ("duty_config", "unknown option the old one; unknown option x", ": neznámá volba the old one; neznámá volba x."),
])
def test_numbers_and_foreign_texts(check, detail, expected):
    assert expected in czech(check, detail)


def test_a_long_list_of_errors_is_cut_without_a_piece_of_english():
    text = "; ".join(SAMPLES["duty_config"])[:500]
    assert not text.endswith(tuple(SAMPLES["duty_config"])) and czech("duty_config", text).endswith("; ….")


def test_english_and_the_stored_message_do_not_change():
    for check, details in SAMPLES.items():
        for detail in details:
            text = finding_text.text("Sentinel health [%s]: %s" % (check, detail), "en", plugin="sentinel_self_check")
            assert not re.search("[ěščřžůňťď]", text)
    assert "7 starts in the last 24 hours" in finding_text.text("Sentinel health [restart_loop]: 7 starts in the last 24 hours", "en")
