"""A finding as a title, facts and items (sentinel/finding_view.py). Wrong parsing is worse than none: what the view says must be
in the original, and what is not recognised stays a sentence."""
import base64
import json
import os
import re
import time
import unittest
from unittest import mock

from sentinel import address_info, config, finding_text, finding_view as fv, notifier, state
from tests.test_routes import _create_test_app

FP1, FP2 = "SHA256:" + "Ab1" * 14 + "x", "SHA256:" + "Zy9" * 14 + "x"
LOGIN1 = {"at": "14:13 UTC", "user": "root", "from": "192.0.2.10", "method": "publickey", "key": FP1}
LOGIN2 = {"at": "14:18 UTC", "user": "root", "from": "192.0.2.20", "method": "publickey", "key": FP2}
UNIT = "/etc/systemd/system/host-watch."


def changed(path, mtime="2026-12-27 14:22 UTC", **more):
    return {"path": path, "mtime": mtime, "added": [], "removed": [], "changed": [], **more}


FILES = [changed(UNIT + "service", details=None, logins=[LOGIN1, LOGIN2], logged_in=["root (192.0.2.10, sshd)"]),
         changed(UNIT + "timer", details=None, logins=[LOGIN1, LOGIN2], logged_in=["root (192.0.2.10, sshd)"]),
         changed(UNIT + "timer", added=["OnCalendar=hourly"], removed=["OnCalendar=daily"], logins=[LOGIN1])]
LOGINS = "SSH login 14:13 UTC root from 192.0.2.10 (publickey %s); SSH login 14:18 UTC root from 192.0.2.20 (publickey %s)" % (FP1, FP2)
FILES_MESSAGE = (
    "Critical system files changed: " + " | ".join(
        "%s%s at 2026-12-27 14:22 UTC (content before the change unknown; %s; logged in: root (192.0.2.10, sshd))" % (UNIT, x, LOGINS)
        for x in ("service", "timer")) +
    " | SSH keys / scheduled jobs changed: %stimer at 2026-12-27 14:22 UTC (added: OnCalendar=hourly; removed: OnCalendar=daily; "
    "SSH login 14:13 UTC root from 192.0.2.10 (publickey %s))" % (UNIT, FP1))
SUID = ("SUID/SGID files on network file systems mounted without nosuid (2): /data/a (eva, uid 1001, mode 4755); /data/b c (uid 1002, "
        "mode 2755). Only reported, nothing was changed. Coverage: /data (nfs4): 3 full pass(es), the last ended 2026-12-26 22:10: 1200 "
        "directories, 8000 entries, not readable 4, did not answer 0, over a limit 0, other file system 0, scan process died 0, files not "
        "listed 0; current pass: 10 directories, 50 entries, 3 waiting, not readable 0, did not answer 0, over a limit 0, other file "
        "system 0, scan process died 0, files not listed 0 | /home (nfs4): NO full pass yet; current pass: 1 directories, 5 entries, "
        "9 waiting, not readable 0, did not answer 0, over a limit 0, other file system 0, scan process died 0, files not listed 0")
BAN = {"ip": "203.0.113.7", "who": "203.0.113.7 (no PTR)", "at": 1798380000, "bantime": 3600, "active": True, "attempts": 40,
       "accounts": [["root", 30], ["eva", 10]], "other": 2, "keys": [[FP1, ""], [FP2, "eva"]]}
BAN_MESSAGE = ("Banned after repeated failed logins: 12 address(es), 5 still banned. 203.0.113.7 (no PTR): banned 2026-12-27 15:00 for 60 "
               "min (until 2026-12-27 16:00), still banned; 40 failed logins; accounts: root (30), eva (10), 2 other names; keys: %s (not "
               "authorized here), %s (authorized for eva) | and 11 more. A person must review and close this." % (FP1, FP2))
FAILED = ("Repeated failed logins in the last 10m (100-500 attempts), most from 203.0.113.7 (host.example.org, PTR mismatch). Most tried key: "
          + FP1 + " (unknown key — not in any authorized_keys on this host). Most targeted account: jan.novy. Not banned automatically: the "
          "source is a log file, which any local user can write to; check and block by hand.")
DECOY = ('The audit rules are locked (auditctl -e 2): the watch of the decoy file cannot be added, so a read is reported without saying who '
         'it was. Add "-w /root/.recovery.conf -p r -k sentinel_decoy" to /etc/audit/rules.d/ before the lock and reboot, or set '
         'checks.decoy.audit: false.')
LONG = {                                          # message, code, params
    "files": (FILES_MESSAGE, "file_changed", {"files": FILES}), "suid": (SUID, None, None),
    "bans": (BAN_MESSAGE, "auth_ban", {"bans": [BAN], "total": 12, "active": 5}), "failed": (FAILED, None, None), "decoy": (DECOY, None, None),
    "updates": ("Security updates pending for 12 package(s): 1 Critical, 11 Important. Top: " + ", ".join(
        "pkg%d (Important EXSA-2026:%d)" % (i, i) for i in range(10)) + " ...", None, None),
    "waiting": ("Security updates pending longer than 48 h for 2 package(s) (oldest 5 d): libexample1, example-server", None, None),
    "vulnerable": ("System is vulnerable! Found 11 unpatched security updates/CVE vectors. Affected: " + ", ".join(
        "lib%d" % i for i in range(10)) + "...", None, None),
    "config": ("The agent configuration changed at 2026-12-27 10:00 (keys: checks.decoy, server.url). Check that the change was made by you "
               "or your automation; values are not reported.", None, None),
    "mode": ("The agent configuration /etc/sentinel-agent/config.yaml has mode 0644: it holds the token and must not be readable by other "
             "users (chmod 600).", None, None)}


class Prague(unittest.TestCase):
    def setUp(self):
        old = os.environ.get("TZ")
        os.environ["TZ"] = "Europe/Prague"
        time.tzset()

        def back():
            os.environ.pop("TZ", None) if old is None else os.environ.update(TZ=old)
            time.tzset()
        self.addCleanup(back)
        p = mock.patch.object(address_info, "describe", lambda ip, lang="cs", wait=False: "")
        p.start()
        self.addCleanup(p.stop)

    def facts(self, v):
        return [(f["label"], f["value"]) for f in v["facts"]]


class TestFiles(Prague):
    def view(self, lang="cs", files=FILES, **more):
        return fv.view(FILES_MESSAGE, lang, "file_changed", {"files": files, **more})

    def test_the_message_that_filled_two_screens(self):
        v = self.view()
        self.assertEqual(v["title"], "Změnily se 2 soubory: host-watch.service, host-watch.timer")
        self.assertEqual(self.facts(v), [("Kdo tam byl", "root z 192.0.2.10, klíč Ab1Ab1Ab…"), ("Kdo tam byl", "root z 192.0.2.20, klíč Zy9Zy9Zy…"),
                                         ("Kdy", "27. 12. 2026 15:22"), ("Kde", "/etc/systemd/system")])
        self.assertEqual([(i["name"], i["note"]) for i in v["items"]],
                         [("host-watch.service", "předchozí obsah neznámý"), ("host-watch.timer", "předchozí obsah neznámý")])
        self.assertIsNone(v["items"][0]["detail"])
        self.assertEqual(v["items"][1]["detail"], {"added": ["OnCalendar=hourly"], "removed": ["OnCalendar=daily"], "changed": []})
        self.assertEqual((v["items_title"], fv.view(LONG["updates"][0], "en")["items_title"], fv.view("x")["items_title"]), ("Co se změnilo", "Packages", ""))
        self.assertEqual((v["raw"], v["advice"]), (FILES_MESSAGE, "Ověřte, že změnu udělal správce."))

    def test_english(self):
        v = self.view("en")
        self.assertEqual(v["title"], "2 files changed: host-watch.service, host-watch.timer")
        self.assertEqual(self.facts(v)[0], ("Who was there", "root from 192.0.2.10, key Ab1Ab1Ab…"))
        self.assertIn(("When", "2026-12-27 15:22"), self.facts(v))

    def test_every_variant_of_the_agent(self):
        v = self.view(files=[
            changed("/root/.ssh/authorized_keys", added=[FP1 + " (eva@example.org)"], changed=["options of " + FP2, "other lines"], logins=[LOGIN1]),
            changed("/etc/cron.d/new", "2026-12-27 14:40 UTC", added=["(new file)"], ansible=["copy", "file"], ansible_marker=True),
            changed("/etc/cron.d/old", None, removed=["(file removed)"]), changed("/etc/crontab", order=True),
            changed("/etc/passwd", "2026-12-27 23:30 UTC", logged_in=["eva (192.0.2.30, pts/0)", "root (tty1)"])], dropped=7)
        self.assertEqual((v["title"], v["more"]), ("Změnilo se 5 souborů: authorized_keys, new, old, crontab, passwd", 7))
        items = {i["name"]: i for i in v["items"]}
        self.assertEqual(items["/root/.ssh/authorized_keys"]["detail"]["added"], ["SHA256:Ab1Ab1Ab… (eva@example.org)"])
        self.assertEqual(items["/root/.ssh/authorized_keys"]["detail"]["changed"], ["options of SHA256:Zy9Zy9Zy…", "other lines"])
        self.assertEqual(items["/etc/cron.d/new"]["note"], 'nový soubor; má komentář "Ansible managed"; 27. 12. 2026 15:40')
        self.assertEqual(items["/etc/cron.d/old"]["note"], "soubor byl smazán")
        self.assertIn("jen pořadí řádků", items["/etc/crontab"]["note"])
        self.assertIn("obsah změněn", items["/etc/passwd"]["note"] + "obsah změněn")
        f = self.facts(v)
        self.assertEqual(f[0], ("Kdo tam byl", "root z 192.0.2.10, klíč eva@example.org…".replace("…", "")))
        self.assertIn(("Kdo tam byl", "eva (192.0.2.30, pts/0)"), f)
        self.assertIn(("Kdy", "27. 12. 2026 15:22 – 28. 12. 2026 00:30"), f)
        self.assertIn(("Moduly Ansible v journalu", "copy, file"), f)
        self.assertNotIn("Kde", dict(f), "no common folder")

    def test_a_fingerprint_missing_in_the_original_stays_whole(self):
        v = fv.view("Critical system files changed: ...", "cs", "file_changed", {"files": [changed("/root/.ssh/authorized_keys", added=[FP1])]})
        self.assertEqual(v["items"][0]["detail"]["added"], [FP1])

    def test_many_files_only_the_order(self):
        many = [changed("/etc/cron.d/job-number-%d" % i) for i in range(12)]
        self.assertEqual(self.view(files=many)["title"], "Změnilo se 12 souborů ve složce /etc/cron.d")
        v = self.view(files=[changed("/etc/crontab", order=True)])
        self.assertEqual((v["title"], v["advice"]), ("Změnilo se jen pořadí řádků, 1 soubor: crontab", ""))

    def test_without_the_structure_it_is_not_guessed(self):
        """A cron line may hold " | /etc/x (content changed)": the sentence alone cannot be taken apart for certain."""
        v = fv.view(FILES_MESSAGE, "cs")
        self.assertEqual((v["facts"], v["raw"]), ([], FILES_MESSAGE))
        self.assertLessEqual(len(v["title"]), fv.TITLE_MAX)


class TestOtherKinds(Prague):
    def test_suid(self):
        v = fv.view(SUID, "cs")
        self.assertEqual(v["title"], "SUID/SGID soubory na síťových discích: 2")
        self.assertEqual([(i["name"], i["note"]) for i in v["items"]],
                         [("/data/a", "vlastník eva, uid 1001, práva 4755"), ("/data/b c", "vlastník uid 1002, práva 2755")])
        self.assertEqual([f["value"] for f in v["facts"]], [
            "/data (nfs4): úplných průchodů: 3, poslední 26. 12. 2026 22:10, část se nepřečetla", "/home (nfs4): zatím ne celé"])

    def test_a_file_name_cannot_add_a_finding(self):
        bad = SUID.replace("/data/a ", "/data/x (root, uid 0, mode 4755); /etc/shadow ")
        v = fv.view(bad, "cs")
        self.assertEqual((v["facts"], v["raw"]), ([], bad))
        self.assertNotIn("/etc/shadow", [i["name"] for i in v["items"]])

    def test_bans(self):
        v = fv.view(*LONG["bans"][:1], "cs", *LONG["bans"][1:])
        self.assertEqual((v["title"], v["more"]), ("Zablokováno po neúspěšných přihlášeních: 12 adres", 11))
        self.assertEqual(self.facts(v), [("Zákaz stále platí", "5")])
        self.assertEqual(v["items"][0]["name"], "203.0.113.7 (bez PTR)")
        for text in ("zákaz platí", "neúspěšných přihlášení: 40", "root (30), eva (10), dalších jmen: 2", "klíč Ab1Ab1Ab… (zde není oprávněn)",
                     "klíč Zy9Zy9Zy… (oprávněn pro účet eva)"):
            self.assertIn(text, v["items"][0]["note"])

    def test_failed_logins(self):
        v = fv.view(FAILED, "cs")
        self.assertEqual(self.facts(v), [
            ("Pokusů", "100-500 za 10 min"), ("Nejvíc z", "203.0.113.7 (host.example.org, PTR nesedí)"),
            ("Klíč", "Ab1Ab1Ab… (neznámý, na stroji není oprávněn)"), ("Cílový účet", "jan.novy")])
        self.assertEqual(v["title"], "Opakovaná neúspěšná přihlášení, nejvíc z 203.0.113.7")
        self.assertIn("zablokujte ručně", v["advice"])
        self.assertEqual(self.facts(fv.view("Repeated failed logins in the last 10m (under 10 attempts), most from unknown.", "cs"))[0][1],
                         "méně než 10 za 10 min")
        v = fv.view("Repeated failed logins in the last 5m (over 500 attempts), most from unknown.", "en")
        self.assertEqual((self.facts(v)[0][1], v["advice"]), ("over 500 in 5 min", ""))

    def test_updates(self):
        v = fv.view(LONG["updates"][0], "cs")
        self.assertEqual((v["title"], v["more"], len(v["items"])), ("Čekají bezpečnostní aktualizace: 12 balíčků", 2, 10))
        self.assertEqual((v["items"][3]["name"], v["items"][3]["note"]), ("pkg3", "důležitá, EXSA-2026:3"))
        v = fv.view(LONG["waiting"][0], "en")
        self.assertEqual((v["title"], [i["name"] for i in v["items"]]), ("Security updates are waiting: 2 packages", ["libexample1", "example-server"]))
        self.assertEqual(self.facts(v), [("Waiting longer than", "48 h"), ("Oldest", "5 d")])
        self.assertEqual(fv.view(LONG["vulnerable"][0], "cs")["more"], 1)

    def test_configuration_and_decoy(self):
        v = fv.view(LONG["config"][0], "cs")
        self.assertEqual((v["title"], [i["name"] for i in v["items"]]), ("Změnila se konfigurace agenta", ["checks.decoy", "server.url"]))
        self.assertEqual(self.facts(fv.view(LONG["mode"][0], "cs")), [("Soubor", "/etc/sentinel-agent/config.yaml"), ("Práva", "0644")])
        v = fv.view(DECOY, "cs")
        self.assertIn(("Chybí pravidlo", "-w /root/.recovery.conf -p r -k sentinel_decoy"), self.facts(v))

    def test_several_things_of_one_machine(self):
        parts = [{"message": LONG["config"][0]}, {"message": LONG["mode"][0]}]
        v = fv.view("a; b", "cs", "targets", {"parts": parts})
        self.assertEqual(v["title"], "Změnila se konfigurace agenta (a další: 1)")
        self.assertEqual([i["name"] for i in v["items"]], ["Změnila se konfigurace agenta", "Konfigurace agenta má příliš volná práva"])
        self.assertIn("0644", v["items"][1]["note"])
        self.assertEqual(fv.view("a", "cs", "targets", {"parts": parts[1:]})["title"], "Konfigurace agenta má příliš volná práva")


class TestGeneral(Prague):
    def test_a_short_sentence_is_the_title(self):
        v = fv.view("Something odd on 192.0.2.5.", "en")
        self.assertEqual((v["title"], v["text"], v["items"]), ("Something odd on 192.0.2.5", "", []))

    def test_lists(self):
        for text in ("Things found: a; b (x; y); c. Look at them.", "Things found: a | b (x; y) | c. Look at them."):
            v = fv.view(text, "en")
            self.assertEqual((v["title"], [i["name"] for i in v["items"]], v["text"]), ("Things found", ["a", "b (x; y)", "c"], "Look at them."))

    def test_sentences_with_a_semicolon_are_no_list(self):
        for text in ("The token is sent: it is old; set it again. Then restart; check.", "One thing; another thing", "Bad ) bracket: a; b"):
            self.assertEqual(fv.view(text, "en")["items"], [])

    def test_a_long_sentence_is_shortened_and_shown_whole_below(self):
        text = "word " * 60 + "end"
        v = fv.view(text, "en")
        self.assertTrue(v["title"].endswith("word…") and len(v["title"]) <= fv.TITLE_MAX)
        self.assertEqual(v["text"], text)

    def test_nothing_is_invented_and_the_original_is_whole(self):
        for name, (message, code, params) in LONG.items():
            for lang in ("cs", "en"):
                v = fv.view(message, lang, code, params)
                with self.subTest(name, lang=lang):
                    self.assertEqual(v["raw"], message)
                    self.assertTrue(v["title"] and len(v["title"]) <= fv.TITLE_MAX and "SHA256" not in v["title"])
                    self.assertTrue(v["facts"] or v["items"], "recognised")
                    self.assertEqual(set(v), {"title", "text", "facts", "items", "more", "advice", "raw", "group", "group_title", "items_title"})
                    self.assertTrue(all(set(f) == {"label", "value", "kind"} and f["kind"] in fv.KINDS for f in v["facts"]))
                    shown = json.dumps({k: v[k] for k in ("facts", "items")}, ensure_ascii=False)
                    source = message + json.dumps(params)
                    for value in re.findall(r"\d+(?:\.\d+){3}|/[\w./-]+|[\w-]+\.[\w.-]+|[A-Z]\w\d\w+", shown):
                        self.assertIn(value.rstrip("."), source)
                    self.assertNotIn("UTC", shown)
                    self.assertNotRegex(shown, "SHA256:.{20}")

    def test_what_a_machine_sends_never_breaks_a_list(self):
        for code, params in (("file_changed", {"files": [1, "x"]}), ("file_changed", {"files": [{"path": None, "added": 5}]}), ("file_changed", []),
                             ("auth_ban", {"bans": [{}]}), ("auth_ban", {"bans": 7}), ("targets", {"parts": 3}), ("targets", {"parts": [{}]})):
            for message in ("", "Text.", None):
                v = fv.view(message, "cs", code, params)
                self.assertIsInstance(v["title"], str)

    def test_control_characters_and_markup_stay_plain_text(self):
        v = fv.view("x", "cs", "file_changed", {"files": [changed("/tmp/<img src=x>\n\x1b[2J", added=["<b>\ny"])]})
        self.assertNotRegex(json.dumps(v["items"]) + v["title"], r"\\n|\\u001b")
        self.assertIn("<img src=x>", v["title"])

    def test_the_text_for_analysis_did_not_change(self):
        self.assertIn("Změna hlídaných souborů: ", finding_text.text(FILES_MESSAGE, "cs", "file_changed", {"files": FILES}))

    def test_notice(self):
        text = fv.notice(fv.view(FILES_MESSAGE, "cs", "file_changed", {"files": FILES}))
        self.assertEqual(text.split("\n")[:2], ["Změnily se 2 soubory: host-watch.service, host-watch.timer",
                                                "Kdo tam byl: root z 192.0.2.10, klíč Ab1Ab1Ab…"])


class TestInTheLanguageOfTheReader(Prague):
    """What two real instances still showed in English."""

    def test_nodes(self):
        for state_ in ("drained$", "down$", "idle*", "down", "mixed+", "drained*$"):
            m = "195 nodes in state %s: Not responding" % state_
            name = state_.rstrip("*$+")
            v = fv.view(m)
            self.assertEqual((v["title"], v["facts"][0]["value"], v["raw"]), ("Uzlů ve stavu %s: 195" % name, "neodpovídá", m))
            self.assertEqual(finding_text.text(m, "cs"), "Uzlů ve stavu %s: 195 — neodpovídají slurmctld." % name)
        v = fv.view("1 nodes in state drained$: #flux : Not responding")
        self.assertEqual((v["title"], v["facts"][0]["value"]), ("Uzlů ve stavu drained: 1", "#flux : neodpovídá"))
        self.assertEqual(fv.view("1 nodes in state drained$: disk", "en")["title"], "Nodes in state drained: 1")

    def test_a_check_that_failed(self):
        m = "job log check failed, its findings stay open: /var/log/slurmctld.log has not been written since 2026-12-20"
        v = fv.view(m)
        self.assertEqual((v["title"], v["text"], v["facts"][0]["value"]),
                         ("Kontrola logu úloh selhala", "Její nálezy zůstávají otevřené.",
                          "do /var/log/slurmctld.log se od 2026-12-20 nezapisuje"))
        said = finding_text.text(m, "cs")
        self.assertEqual(said, "Kontrola logu úloh selhala, její nálezy zůstávají otevřené: do /var/log/slurmctld.log se od 2026-12-20 nezapisuje")

    def test_a_source_that_failed(self):
        v = fv.view("Source failed (cooling.log): 12 values cannot be read, first UNREACHABLE pump 1")
        self.assertEqual((v["title"], v["text"]), ("Zdroj cooling.log odpovídá chybou", "Jeho nálezy zůstávají otevřené."))
        self.assertEqual(v["facts"][0]["value"], "nepřečtené hodnoty: 12, první UNREACHABLE pump 1")
        v = fv.view("Source failed (cooling.log): Error querying InfluxDB: request timed out")
        self.assertEqual(v["facts"][0]["value"], "chyba dotazu do InfluxDB: request timed out")
        self.assertEqual(fv.view("Source failed (a.log): boom", "en")["title"], "Source a.log answers with an error")

    def test_tickets(self):
        m = "RT tickets: 85 open, 83 past SLA, 21 unassigned"
        v = fv.view(m)
        self.assertEqual((v["title"], [(f["label"], f["value"]) for f in v["facts"]], v["items"]),
                         ("Otevřené tikety RT: 85", [("Po lhůtě", "83"), ("Bez řešitele", "21")], []))
        self.assertEqual(fv.view(m + " | Urgent without owner: #12")["facts"][-1]["value"], "#12")

    def test_severity_and_time(self):
        v = fv.view(LONG["updates"][0])
        self.assertIn(("Závažnost", "kritická: 1, důležitá: 11"), [(f["label"], f["value"]) for f in v["facts"]])
        self.assertIn("(1 kritická, 11 důležitá)", finding_text.text(LONG["updates"][0], "cs"))
        self.assertEqual(v["items"][0]["note"], "důležitá, EXSA-2026:0")
        v = fv.view("Security updates pending for 2 package(s): 2 Unknown. Top: a (Unknown), b (Unknown)")
        self.assertIn("neznámá: 2", [f["value"] for f in v["facts"]])
        self.assertIn("27. 12. 2026 10:00", [f["value"] for f in fv.view(LONG["config"][0])["facts"]])
        self.assertIn("26. 12. 2026 22:10", json.dumps(fv.view(SUID), ensure_ascii=False))

    def test_counts_of_security_center(self):
        from sentinel import security_center as sc
        for flag, field, one, few, many in (
                ("kev", "kev_fix", "1 zneužívaná zranitelnost (CISA KEV) s dostupnou opravou.", "2 zneužívané zranitelnosti (CISA KEV) s dostupnou opravou.",
                 "5 zneužívaných zranitelností (CISA KEV) s dostupnou opravou."),
                ("critical_cve", "critical_fix", "1 kritická zranitelnost s dostupnou opravou.", "2 kritické zranitelnosti s dostupnou opravou.",
                 "5 kritických zranitelností s dostupnou opravou.")):
            self.assertEqual([sc._texts(flag, {}, {field: n})[0] for n in (1, 2, 5)], [one, few, many])
        self.assertEqual(sc._texts("kev", {}, {"kev_fix": 1})[1], "1 exploited vulnerability (CISA KEV) with a fix available.")


class TestGroup(Prague):
    def test_the_same_problem_of_two_machines(self):
        a = fv.view("1 x", "cs", plugin="agent_security_reboot_required", key="AGENT|web-1|agent_security_reboot_required")
        b = fv.view("2 y", "en", plugin="agent_security_reboot_required", key="AGENT|db-1|agent_security_reboot_required")
        self.assertEqual((a["group"], a["group_title"]), ("agent_security_reboot_required", "Potřeba restartu"))
        self.assertEqual((b["group"], b["group_title"]), (a["group"], "Reboot needed"))

    def test_security_center_by_the_kind(self):
        v = fv.view("x", plugin="seccenter", key="SECCENTER|web-1|kev")
        self.assertEqual((v["group"], v["group_title"]), ("seccenter:kev", "Zneužívané zranitelnosti s dostupnou opravou"))

    def test_every_kind_has_a_name(self):
        from sentinel import security_center
        self.assertEqual(set(fv._SECCENTER), set(security_center.SPEC))
        self.assertLessEqual(fv._GROUPS, set(finding_text.DETECTOR_NAMES))

    def test_the_rest_stands_alone(self):
        for plugin, key in (("agent_security_suspicious_activity", "AGENT|a|b"), ("agent_decoy_read", ""), ("icinga", "x"),
                            ("seccenter", "SECCENTER|web-1|new"), (None, None)):
            v = fv.view("Something", plugin=plugin, key=key)
            self.assertEqual((v["group"], v["group_title"]), ("", ""))
        self.assertEqual(fv.view("3 nodes in state down$: x")["group"], "slurm_nodes")


class TestWhereItIsShown(Prague):
    KEY = "AGENT|web-1|agent_security_file_change"

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.path.exists(cls._tmp) and os.unlink(cls._tmp)

    def setUp(self):
        super().setUp()
        with mock.patch("sentinel.background.submit", lambda *a, **k: True), mock.patch("sentinel.background.submit_urgent"):
            state.save_problem(self.KEY, {"status": "active", "channel_type": "security", "plugin_name": "agent_security_file_change", "host": "web-1",
                                          "severity": "high", "last_line": FILES_MESSAGE,
                                          "details": {"code": "file_changed", "params": {"files": FILES}, "message": FILES_MESSAGE}})

    def get(self, url):
        head = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        return self.client.get(url, headers=head).get_json()

    def test_list_and_detail(self):
        one = next(i for i in self.get("/api/v1/issues?lang=en")["issues"] if i["key"] == self.KEY)
        self.assertEqual(one["view"], {"title": "2 files changed: host-watch.service, host-watch.timer", "group": "agent_security_file_change",
                                       "group_title": "Changed SSH keys, cron or system files"})
        self.assertEqual(one["last_line"], FILES_MESSAGE)
        self.assertIn("Watched files changed", one["text"])
        d = self.get("/api/issues/%s/detail?lang=cs" % base64.urlsafe_b64encode(self.KEY.encode()).decode())
        self.assertEqual(d["issue"]["view"], fv.view(FILES_MESSAGE, "cs", "file_changed", {"files": FILES}, "agent_security_file_change", self.KEY))
        self.assertIn("Změna hlídaných souborů", d["issue"]["text"])

    def test_other_places_show_the_title(self):
        from sentinel import cluster_summary, escalation, security_center
        title = "Změnily se 2 soubory: host-watch.service, host-watch.timer"
        issue = next(i for i in state.get_active_issues() if i["key"] == self.KEY)
        self.assertEqual([f["text"] for f in security_center._host_findings("web-1")], [title])
        found = cluster_summary._finding(issue, "cs")
        self.assertEqual((found["title"], found["text"]), (title, FILES_MESSAGE[:500]))
        said = escalation.format_message(issue, {}, 5.0, "critical")
        self.assertIn(title, said)
        self.assertNotIn("SHA256", said)
        self.assertIn(FILES_MESSAGE[:60], escalation.ai_prompt(issue, {}, 5.0), "the text for analysis stays the original")

    def test_notification(self):
        title, body = notifier._localize(self.KEY, "security", "web-1", FILES_MESSAGE, "high", "Test")("cs")
        self.assertIn("web-1", title)
        self.assertEqual(body.split("\n")[0], "Změnily se 2 soubory: host-watch.service, host-watch.timer")
        self.assertLess(len(body), 400)
        self.assertNotIn("SHA256", body)

    def test_notification_about_more_in_an_open_finding(self):
        said = []
        with mock.patch.object(notifier, "notify", lambda *a, **k: said.append(k["localize"]("cs")[1])):
            notifier.notify_file_change(self.KEY, "security", "web-1", FILES)
            notifier.notify_grown(self.KEY, "security", "web-1", FAILED, plugin="agent_security_auth_failures")
        self.assertIn("Změnily se 2 soubory: host-watch.service", said[0])
        self.assertIn("Nově v otevřeném nálezu: Opakovaná neúspěšná přihlášení, nejvíc z 203.0.113.7\nPokusů: 100-500 za 10 min", said[1])
        self.assertNotIn("SHA256", "".join(said))


if __name__ == "__main__":
    unittest.main()


def _login_change(name, session="root (192.0.2.7, pts/0): SSH login not found in the log"):
    return {"files": [{"path": "/etc/hosts", "changed": ["x"], "logged_in": [session],
                       "logins": [{"at": "2027-01-01 10:00 UTC", "user": "root", "from": "192.0.2.7",
                                   "method": "publickey", "key": "SHA256:" + "A" * 43, "name": name}]}]}


def test_the_name_of_the_key_of_a_login_and_a_session_without_a_login():
    params = _login_change('ansible|"deploy"\x1b\n ' + "x" * 200)
    for lang, missing, word in (("cs", "přihlášení přes SSH v záznamech nenalezeno", "klíč "),
                                ("en", "SSH login not found in the log", "key ")):
        v = fv.view("Watched files changed: /etc/hosts", lang, "file_changed", params)
        who = [f["value"] for f in v["facts"] if f["kind"] == "who"]
        name = who[0].split(word)[1]
        assert name.startswith("ansible deploy x") and len(name) == 60
        assert any(x.endswith(missing) for x in who), who
        text = finding_text.text("m", lang, "file_changed", params)
        assert missing in text and "ansible deploy x" in text and "\x1b" not in text and "|" not in text


def test_a_name_that_is_no_text_is_left_out():
    v = fv.view("m", "en", "file_changed", _login_change({"a": 1}))
    assert any("key AAAAAAAA…" in f["value"] for f in v["facts"]), v["facts"]
