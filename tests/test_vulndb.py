"""Vulnerability data import and matching, on synthetic advisories (no real packages, hosts or advisories)."""
import datetime
import io
import gzip
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import state, vulndb  # noqa: E402


def rec(id_, eco, pkg, events, summary="Important: example security update", cves=("CVE-2099-0001",)):
    return {"id": id_, "summary": summary, "published": "2099-01-01T00:00:00Z", "aliases": list(cves),
            "affected": [{"package": {"name": pkg, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


def ubu(id_, eco, pkg, cve="CVE-2099-0001"):
    r = rec(id_, eco, pkg, [{"introduced": "0"}, {"fixed": "2"}], summary="", cves=(cve,))
    r["affected"][0]["versions"] = ["1"]
    return r


def ago(hours):
    return (datetime.datetime.utcnow() - datetime.timedelta(hours=hours)).isoformat(timespec="seconds") + "Z"


def make_zip(path, records):
    with zipfile.ZipFile(path, "w") as z:
        for r in records:
            z.writestr(r["id"] + ".json", json.dumps(r))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._db = state.DB_FILE
        state.DB_FILE = os.path.join(self.tmp, "s.db")

    def tearDown(self):
        state.DB_FILE = self._db

    def load(self, records, prefix):
        z = os.path.join(self.tmp, "x.zip")
        make_zip(z, records)
        return vulndb.import_zip(z, lambda e: e.startswith(prefix), None)


class TestEcosystem(unittest.TestCase):
    def test_mapping(self):
        f = vulndb.ecosystem_for
        self.assertEqual(f("debian", "13"), ("deb", "Debian:13"))
        self.assertEqual(f("ubuntu", "24.04.5"), ("deb", "Ubuntu:24.04:LTS"))
        self.assertEqual(f("rocky", "9.9"), ("rpm", "Rocky Linux:9"))
        self.assertEqual(f("rhel", "8.10"), ("rpm", "Red Hat:enterprise_linux:8::%"))
        self.assertEqual(f("rhel", "9.6"), ("rpm", "Red Hat:enterprise_linux:9::%"))
        self.assertEqual(f("rhel", "10.0"), ("rpm", "Red Hat:enterprise_linux:10%"))        # RHEL 10 is split by minor
        self.assertIsNone(f("bazzite", "40"))
        self.assertIsNone(f(None, None))
        self.assertIsNone(f("debian", ""))


class TestImport(Base):
    def test_only_wanted_ecosystems_and_only_advisories_with_a_cve(self):
        a, p = self.load([
            rec("EX-1", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}]),
            rec("EX-2", "Debian:12", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}]),            # other release
            rec("RHBA-2099:1", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}]),      # bug fix advisory
            rec("EX-3", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}], cves=()),    # no CVE
        ], "Debian:13")
        self.assertEqual((a, p), (1, 1))

    def test_reimport_replaces_the_ecosystem(self):
        self.load([rec("EX-1", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}])], "Debian:13")
        self.load([rec("EX-9", "Debian:13", "bar", [{"introduced": "0"}, {"fixed": "2"}], cves=("CVE-2099-0009",))], "Debian:13")
        self.assertEqual(vulndb.meta()["advisories"], 1)
        self.assertEqual(vulndb.match([["foo", "1.0-1", "all", "foo", "1.0-1"]], "debian", "13"), [])

    def test_kev_and_epss(self):
        self.assertEqual(vulndb.import_kev(json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2099-0001", "dateAdded": "2099-01-02", "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "x"}]})), 1)
        raw = gzip.compress(b"#model_version:v1,score_date:2099\ncve,epss,percentile\nCVE-2099-0001,0.5,0.9\nCVE-2099-0002,bad,0.1\n")
        self.assertEqual(vulndb.import_epss(raw), 1)
        self.assertEqual(vulndb.meta()["kev"], 1)


class TestMatchDeb(Base):
    def setUp(self):
        super().setUp()
        self.load([rec("EX-1", "Debian:13", "libfoo", [{"introduced": "0"}, {"fixed": "1.2-3+deb13u2"}], cves=("CVE-2099-0001",)),
                   rec("EX-2", "Debian:13", "nofix", [{"introduced": "0"}], cves=("CVE-2099-0002",)),
                   rec("EX-3", "Debian:13", "linux", [{"introduced": "0"}, {"fixed": "6.12.63-1"}], cves=("CVE-2099-0003",))], "Debian:13")
        vulndb.import_kev(json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-0001", "dateAdded": "2099-01-02"}]}))

    def m(self, items, kernel=""):
        return {f["cve"]: f for f in vulndb.match(items, "debian", "13", kernel)}

    def test_source_package_is_what_is_matched(self):
        r = self.m([["libfoo1", "1.2-3+deb13u1", "amd64", "libfoo", "1.2-3+deb13u1"]])
        self.assertEqual(r["CVE-2099-0001"]["fixed"], "1.2-3+deb13u2")
        self.assertTrue(r["CVE-2099-0001"]["kev"])
        self.assertEqual(self.m([["libfoo1", "9", "amd64", "libfoo", "1.2-3+deb13u2"]]), {})            # exactly at the fixed version
        self.assertEqual(self.m([["libfoo1", "9", "amd64", "libfoo", "1.2-3+deb13u10"]]), {})           # 10 > 2, not a string compare
        self.assertEqual(self.m([["libfoo", "1.2-3+deb13u1", "amd64", "", ""]])["CVE-2099-0001"]["package"], "libfoo")   # no source: own name

    def test_two_binaries_of_one_source_count_once(self):
        r = vulndb.match([["libfoo1", "1", "a", "libfoo", "1.0"], ["libfoo-dev", "1", "a", "libfoo", "1.0"]], "debian", "13")
        self.assertEqual(len(r), 1)

    def test_no_fix_yet_is_reported_as_such(self):
        self.assertIsNone(self.m([["nofix", "1.0", "a", "nofix", "1.0"]])["CVE-2099-0002"]["fixed"])

    def test_only_the_running_kernel_is_judged_and_headers_never(self):
        items = [["linux-image-6.12.57+deb13-amd64", "6.12.57-1", "amd64", "linux", "6.12.57-1"],
                 ["linux-image-6.12.70+deb13-amd64", "6.12.70-1", "amd64", "linux", "6.12.70-1"],
                 ["linux-headers-6.12.57+deb13-amd64", "6.12.57-1", "amd64", "linux", "6.12.57-1"]]
        self.assertIn("CVE-2099-0003", self.m(items, "6.12.57+deb13-amd64"))               # the running kernel is old
        self.assertNotIn("CVE-2099-0003", self.m(items, "6.12.70+deb13-amd64"))            # the old one is not running
        self.assertEqual(self.m(items[2:], "6.12.57+deb13-amd64"), {})                      # headers are not code that runs

    def test_unsupported_system_matches_nothing(self):
        self.assertEqual(vulndb.match([["libfoo", "1", "a", "libfoo", "1"]], "bazzite", "40"), [])


class TestMatchRpm(Base):
    def setUp(self):
        super().setUp()
        self.load([rec("RHSA-2099:1", "Red Hat:enterprise_linux:9::baseos", "libbar", [{"introduced": "0"}, {"fixed": "0:2.34-28.el9_0"}]),
                   rec("RHSA-2099:2", "Red Hat:enterprise_linux:9::appstream", "libbar", [{"introduced": "0"}, {"fixed": "0:2.34-30.el9_1"}]),
                   rec("RHSA-2099:3", "Red Hat:enterprise_linux:9::baseos", "kernel", [{"introduced": "0"}, {"fixed": "0:5.14.0-600.el9"}], cves=("CVE-2099-0005",)),
                   rec("RHSA-2099:3b", "Red Hat:enterprise_linux:9::baseos", "kernel-core", [{"introduced": "0"}, {"fixed": "0:5.14.0-600.el9"}], cves=("CVE-2099-0005",)),
                   rec("RHSA-2099:3c", "Red Hat:enterprise_linux:9::baseos", "kernel-modules", [{"introduced": "0"}, {"fixed": "0:5.14.0-600.el9"}], cves=("CVE-2099-0005",)),
                   rec("RHSA-2099:4", "Red Hat:enterprise_linux:8::baseos", "libbar", [{"introduced": "0"}, {"fixed": "0:9-1.el8"}])], "Red Hat:enterprise_linux")

    def test_fixed_version_has_an_epoch_and_streams_collapse(self):
        r = vulndb.match([["libbar", "2.34-27.el9", "x86_64", "", ""]], "rhel", "9.8")
        self.assertEqual(len(r), 1)                                                         # two streams, one finding
        self.assertEqual(r[0]["fixed"], "0:2.34-30.el9_1")                                  # the newest fix is the one to install
        self.assertEqual(vulndb.match([["libbar", "0:2.34-30.el9_1", "x86_64", "", ""]], "rhel", "9.8"), [])
        self.assertEqual(vulndb.match([["libbar", "2.34-31.el9", "x86_64", "", ""]], "rhel", "9.8"), [])

    def test_other_major_release_is_not_mixed_in(self):
        self.assertEqual(vulndb.match([["libbar", "2.34-50.el9", "x86_64", "", ""]], "rhel", "9.8"), [])    # the el8 fix (9-1) is not applied to el9
        self.assertEqual(len(vulndb.match([["libbar", "1-1.el8", "x86_64", "", ""]], "rhel", "8.10")), 1)

    def test_kernel_family_is_one_finding_and_only_the_running_one(self):
        items = [["kernel-core", "5.14.0-570.el9_6", "x86_64", "", ""], ["kernel-modules", "5.14.0-570.el9_6", "x86_64", "", ""],
                 ["kernel-core", "5.14.0-611.el9_7", "x86_64", "", ""]]
        r = vulndb.match(items, "rhel", "9.8", "5.14.0-570.el9_6.x86_64")
        self.assertEqual([f["package"] for f in r if f["cve"] == "CVE-2099-0005"].__len__(), 1)
        self.assertEqual(vulndb.match(items[2:], "rhel", "9.8", "5.14.0-611.el9_7.x86_64"), [])
        self.assertEqual(vulndb.match([["kernel-headers", "5.14.0-1", "x86_64", "", ""]], "rhel", "9.8", ""), [])



class TestDebianSource(Base):
    """OSV stopped writing the per-release files (Debian:13/all.zip) in 2024; only Debian/all.zip is maintained."""

    def test_every_debian_release_is_read_from_the_one_maintained_file_downloaded_once(self):
        urls = []

        def download(url, dest, timeout=300):
            urls.append(url)
            make_zip(dest, [rec("DEBIAN-CVE-2099-0001", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "2"}]),
                            rec("DEBIAN-CVE-2099-0002", "Debian:12", "foo", [{"introduced": "0"}, {"fixed": "2"}], cves=("CVE-2099-0002",))])

        with mock.patch.object(vulndb, "_download", download):
            self.assertTrue(vulndb.refresh(["Debian:12", "Debian:13"], {"osv_base": "https://osv.example.org"}, kev=False, epss=False))
        self.assertEqual(urls, ["https://osv.example.org/Debian/all.zip"])
        for release in ("12", "13"):
            self.assertEqual(len(vulndb.match([["foo", "1", "a", "foo", "1"]], "debian", release)), 1)

    def test_an_unrated_security_advisory_does_not_hide_the_rating_of_the_cve_record(self):
        events = [{"introduced": "0"}, {"fixed": "1.0-2"}]
        dsa = rec("DSA-1-1", "Debian:13", "foo", events, summary="foo - security update")
        cve = rec("DEBIAN-CVE-2099-0001", "Debian:13", "foo", events, summary="")
        cve["affected"][0]["ecosystem_specific"] = {"urgency": "high"}
        newer = rec("DSA-1-2", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-3"}], summary="foo - regression update")
        for records, fixed in (([dsa, cve], "1.0-2"), ([cve, dsa], "1.0-2"), ([cve, newer], "1.0-3"), ([newer, cve], "1.0-3")):
            self.load(records, "Debian:13")
            f = vulndb.match([["foo", "1.0-1", "a", "foo", "1.0-1"]], "debian", "13")
            self.assertEqual([(x["fixed"], x["severity"]) for x in f], [(fixed, "high")])


class TestUbuntuWeekly(Base):
    """OSV stopped writing Ubuntu:24.04:LTS/all.zip in 2024; the maintained Ubuntu/all.zip is about 1 GB, so it is
    fetched weekly, to disk next to the database, by a low priority child process."""

    URLS = {"osv_base": "https://osv.example.org"}

    def setUp(self):
        super().setUp()
        self.calls = []
        self.fail = None
        self.records = [ubu("UBUNTU-CVE-2099-0001", "Ubuntu:24.04:LTS", "foo"),
                        ubu("UBUNTU-CVE-2099-0002", "Ubuntu:22.04:LTS", "foo", "CVE-2099-0002"),
                        ubu("UBUNTU-CVE-2099-0003", "Ubuntu:Pro:24.04:LTS", "foo", "CVE-2099-0003")]

        def run(url, ecosystems):
            self.calls.append(url)
            if self.fail:
                raise RuntimeError(self.fail)

            def download(u, dest, timeout=300, reserve=0):
                make_zip(dest, self.records)

            with mock.patch.object(vulndb, "_download", download):
                return vulndb.ubuntu_import(url, vulndb.path(), ecosystems)

        def download(url, dest, timeout=300):
            self.calls.append(url)
            make_zip(dest, [rec("DEBIAN-CVE-2099-0009", "Debian:13", "bar", [{"introduced": "0"}, {"fixed": "2"}])])

        for name, fn in (("_run_ubuntu", run), ("_download", download)):
            p = mock.patch.object(vulndb, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def host(self, name, os_id, ver):
        c = vulndb._conn()
        with c:
            c.execute("INSERT OR REPLACE INTO inventory (host, os_id, os_version, items) VALUES (?,?,?,?)", (name, os_id, ver, "[]"))
        c.close()

    def refresh(self, hours=24):
        daily, ubuntu = vulndb._parts(hours)
        return vulndb.refresh(vulndb.needed_ecosystems(), self.URLS, kev=False, epss=False, daily=daily, ubuntu=ubuntu)

    def set_meta(self, **kv):
        c = vulndb._conn()
        with c:
            c.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", list(kv.items()))
        c.close()

    def found(self, os_id="ubuntu", ver="24.04"):
        return sorted(f["cve"] for f in vulndb.match([["foo", "1", "a", "foo", "1"], ["bar", "1", "a", "bar", "1"]], os_id, ver))

    UBUNTU = "https://osv.example.org/Ubuntu/all.zip"
    DEBIAN = "https://osv.example.org/Debian/all.zip"

    def test_the_maintained_file_is_read_and_only_the_releases_in_use(self):
        self.host("a.example.org", "ubuntu", "24.04")
        self.assertTrue(self.refresh())
        self.assertEqual(self.calls, [self.UBUNTU])
        self.assertEqual(self.found(), ["CVE-2099-0001"])
        self.assertEqual(self.found(ver="22.04"), [])
        self.assertEqual([n for n in os.listdir(self.tmp) if "_ubuntu" in n], [])           # nothing left on disk

    def test_weekly_while_the_rest_stays_daily(self):
        self.host("a.example.org", "ubuntu", "24.04")
        self.host("b.example.org", "debian", "13")
        self.refresh()
        self.assertEqual(self.calls, [self.DEBIAN, self.UBUNTU])
        self.assertFalse(vulndb.due(24))
        self.set_meta(updated=ago(25), ubuntu_updated=ago(6 * 24))
        self.assertEqual(vulndb._parts(24), (True, False))
        self.set_meta(ubuntu_updated=ago(7 * 24 + 1))
        self.assertEqual(vulndb._parts(24), (True, True))

    def test_no_ubuntu_machine_no_download(self):
        self.host("b.example.org", "debian", "13")
        self.refresh()
        self.refresh(0)
        self.assertEqual(self.calls, [self.DEBIAN, self.DEBIAN])

    def test_upgrade_from_176_fetches_only_ubuntu_and_keeps_the_rest(self):
        self.host("a.example.org", "ubuntu", "24.04")
        self.host("b.example.org", "debian", "13")
        self.load([rec("DEBIAN-CVE-2099-0009", "Debian:13", "bar", [{"introduced": "0"}, {"fixed": "2"}])], "Debian:13")
        self.set_meta(updated=ago(1), ecosystems="Debian:13,Ubuntu:24.04:LTS", schema=vulndb.SCHEMA)     # as 176 left it
        self.assertEqual(vulndb._parts(24), (False, True))
        self.refresh()
        self.assertEqual(self.calls, [self.UBUNTU])
        self.assertEqual(self.found("debian", "13"), ["CVE-2099-0001"])
        self.assertFalse(vulndb.due(24))

    def test_a_failure_keeps_the_old_data_does_not_block_debian_and_waits_a_day(self):
        self.host("a.example.org", "ubuntu", "24.04")
        self.refresh()
        self.host("b.example.org", "debian", "13")
        self.set_meta(ubuntu_updated=ago(8 * 24))
        self.fail = "OSError: not enough free disk space"
        self.assertTrue(self.refresh())                                                     # Debian was imported
        self.assertEqual(self.found(), ["CVE-2099-0001"])
        self.assertEqual(self.found("debian", "13"), ["CVE-2099-0001"])
        self.assertIn("free disk space", vulndb.status()["error"])
        self.assertIn("free disk space", vulndb.meta()["ubuntu_error"])
        self.assertFalse(vulndb.due(24))                                                    # not again in an hour
        self.set_meta(ubuntu_tried=ago(25))
        self.assertEqual(vulndb._parts(24), (False, True))
        self.fail = None
        self.refresh()
        self.assertNotIn("ubuntu_error", vulndb.meta())

    def test_a_file_with_nothing_usable_is_an_error_and_keeps_the_old_data(self):
        self.host("a.example.org", "ubuntu", "24.04")
        self.refresh()
        self.set_meta(ubuntu_updated=ago(8 * 24))
        before = vulndb.meta()["ubuntu_updated"]
        self.records = []
        self.assertFalse(self.refresh())
        self.assertEqual(vulndb.meta()["ubuntu_updated"], before)
        self.assertIn("no usable", vulndb.meta()["ubuntu_error"])
        self.assertIn("no usable", vulndb.status()["error"])
        self.assertEqual(self.found(), ["CVE-2099-0001"])
        self.assertEqual([n for n in os.listdir(self.tmp) if "_ubuntu" in n], [])

    def test_a_debian_file_with_nothing_usable_is_an_error_and_the_rest_is_still_read(self):
        self.host("b.example.org", "debian", "13")
        self.host("r.example.org", "rocky", "9.4")
        got = []

        def download(url, dest, timeout=300):
            got.append(url)
            make_zip(dest, [] if "Debian" in url else [rec("RLSA-1", "Rocky Linux:9", "foo", [{"introduced": "0"}])])

        with mock.patch.object(vulndb, "_download", download):
            self.assertTrue(self.refresh())                                                     # what did arrive is matched
        self.assertEqual(len(got), 2)
        self.assertNotIn("updated", vulndb.meta())
        self.assertIn("no usable", vulndb.status()["error"])
        self.assertEqual(self.found("rocky", "9.4"), ["CVE-2099-0001"])

    def test_manual_refresh_ignores_the_wait_but_not_fresh_data(self):
        self.host("a.example.org", "ubuntu", "24.04")
        self.fail = "boom"
        self.refresh()
        self.assertEqual(vulndb._parts(0), (True, True))
        self.fail = None
        self.refresh(0)
        self.assertEqual(vulndb._parts(0), (True, False))                                   # a day old at least

    def test_a_new_release_is_fetched_without_waiting_for_the_week(self):
        self.host("a.example.org", "ubuntu", "24.04")
        self.refresh()
        self.host("c.example.org", "ubuntu", "22.04")
        self.assertEqual(vulndb._parts(24)[1], True)
        self.refresh()
        self.assertEqual(self.found(ver="22.04"), ["CVE-2099-0002"])


class TestUbuntuChild(Base):
    def test_real_child_process_from_a_local_file(self):
        src = os.path.join(self.tmp, "Ubuntu")
        os.mkdir(src)
        make_zip(os.path.join(src, "all.zip"), [ubu("UBUNTU-CVE-2099-0001", "Ubuntu:24.04:LTS", "foo")])
        out = vulndb._run_ubuntu("file://%s/all.zip" % src, ["Ubuntu:24.04:LTS"])
        self.assertEqual(out, (1, 1))
        self.assertEqual(len(vulndb.match([["foo", "1", "a", "foo", "1"]], "ubuntu", "24.04")), 1)
        with self.assertRaisesRegex(RuntimeError, "URLError"):
            vulndb._run_ubuntu("file://%s/missing.zip" % src, ["Ubuntu:24.04:LTS"])
        self.assertEqual(len(vulndb.match([["foo", "1", "a", "foo", "1"]], "ubuntu", "24.04")), 1)

    def test_too_little_disk_space_downloads_nothing(self):
        dest = os.path.join(self.tmp, "x.part")
        usage = mock.Mock(free=10 ** 8)
        with mock.patch.object(vulndb.shutil, "disk_usage", lambda p: usage), mock.patch.object(vulndb.urllib.request, "urlopen") as op:
            op.return_value.__enter__.return_value.headers = {"Content-Length": str(10 ** 9)}
            with self.assertRaisesRegex(OSError, "free disk space"):
                vulndb._download("https://osv.example.org/x", dest, reserve=10 ** 9)
        self.assertFalse(os.path.exists(dest))

    def test_truncated_download_is_an_error(self):
        dest = os.path.join(self.tmp, "x.part")
        with mock.patch.object(vulndb.urllib.request, "urlopen") as op:
            r = op.return_value.__enter__.return_value
            r.headers = {"Content-Length": "10"}
            r.read.side_effect = [b"abc", b""]
            with self.assertRaisesRegex(OSError, "incomplete"):
                vulndb._download("https://osv.example.org/x", dest, reserve=1)

    def test_long_version_lists_are_not_parsed(self):
        raw = json.dumps({"a": {"versions": ["1", "2~x"], "binaries": [{"binary_name": "p", "binary_version": "1"}]}, "b": 1},
                         separators=(",", ":")).encode()
        self.assertEqual(json.loads(vulndb._slim(raw)), {"a": {"versions": [], "binaries": []}, "b": 1})


class TestCvss(unittest.TestCase):
    def test_scores_of_known_vectors(self):
        f = vulndb.cvss3_score
        self.assertEqual(f("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(f("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"), 5.5)
        self.assertEqual(f("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(f("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertIsNone(f("CVSS:4.0/AV:N/AC:L")); self.assertIsNone(f("junk")); self.assertIsNone(f(None))

    def test_severity_from_cvss_only_when_the_distribution_gives_none(self):
        rec = {"id": "CVE-2099-1", "aliases": ["X"], "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
        self.assertEqual(vulndb._severity(rec), "critical")
        self.assertEqual(vulndb._severity(dict(rec, summary="Moderate: x")), "moderate")           # the distribution wins
        self.assertEqual(vulndb._severity({"id": "CVE-2099-2"}), "")
        deb = {"id": "CVE-2099-3", "aliases": ["X"], "severity": rec["severity"],
               "affected": [{"package": {"name": "p", "ecosystem": "Debian:13"}, "ecosystem_specific": {"urgency": "not yet assigned"},
                             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
        self.assertEqual(vulndb.parse_record(deb, lambda e: True)[1][0][5], "critical")              # Debian has no rating: CVSS decides
        deb["affected"][0]["ecosystem_specific"]["urgency"] = "low"
        self.assertEqual(vulndb.parse_record(deb, lambda e: True)[1][0][5], "low")                   # Debian's own urgency stays
        self.assertIsNone(vulndb.parse_record(dict(deb, withdrawn="2026-01-01T00:00:00Z"), lambda e: True))


class TestModules(unittest.TestCase):
    def test_module_fix_applies_only_to_a_module_build_of_the_same_series(self):
        f = vulndb._module_applies
        self.assertTrue(f("1.2-3.el9", "0:1.2-8.el9"))                                         # no module: always
        self.assertFalse(f("0.200007-3.el8", "0:0.200007-8.module+el8.10.0+21354+3ad137bb"))     # plain package, module fix
        self.assertTrue(f("18.1.0-1.module+el8.9.0+1+aa", "0:18.2.0-2.module+el8.10.0+2+bb"))   # same series
        self.assertFalse(f("16.20.2-1.module+el8.9.0+1+aa", "0:18.2.0-2.module+el8.10.0+2+bb"))  # another stream


class TestModuleStreams(Base):
    """RHEL module streams with a minor-level identity (mariadb 10.3 / 10.11): another stream's fix is not this one's."""

    M3, M11 = "3:10.3.39-2.module+el8.10.0+1+aa", "3:10.11.10-1.module+el8.10.0+2+bb"

    def stream(self, id_, version, cve, names=("mariadb", "mariadb-devel")):
        return [rec(id_, "Red Hat:enterprise_linux:8::appstream", n, [{"introduced": "0"}, {"fixed": version}], cves=(cve,)) for n in names]

    def merged(self, *groups):
        out = {}
        for g in groups:
            for r in g:
                out.setdefault(r["id"], dict(r, affected=[]))["affected"] += r["affected"]
        self.load(list(out.values()), "Red Hat")

    def found(self, version, *names):
        items = [[n, version, "x86_64", "", ""] for n in names or ("mariadb-devel",)]
        return {(f["cve"], f["package"]): f["fixed"] for f in vulndb.match(items, "rhel", "8.10")}

    def test_fixed_in_the_installed_stream_is_not_counted_against_another(self):
        self.merged(self.stream("RHSA-1", "3:10.3.39-1.module+el8.10.0+1+aa", "CVE-2099-0001"),
                    self.stream("RHSA-2", self.M11, "CVE-2099-0001"))
        self.assertEqual(self.found(self.M3), {})

    def test_an_unfixed_own_stream_shows_its_own_fix(self):
        own = "3:10.3.40-1.module+el8.10.0+3+cc"
        self.merged(self.stream("RHSA-1", own, "CVE-2099-0001"), self.stream("RHSA-2", self.M11, "CVE-2099-0001"))
        self.assertEqual(self.found(self.M3), {("CVE-2099-0001", "mariadb-devel"): own})

    def test_only_another_stream_has_a_fix_the_finding_stays_without_one(self):
        self.merged(self.stream("RHSA-2", self.M11, "CVE-2099-0002"))
        self.assertEqual(self.found(self.M3), {("CVE-2099-0002", "mariadb-devel"): None})
        self.assertEqual(self.found(self.M3, "mariadb"), {("CVE-2099-0002", "mariadb"): None})

    def test_an_exploited_one_still_counts_as_fixable(self):
        self.merged(self.stream("RHSA-2", self.M11, "CVE-2099-0002"))
        vulndb.import_kev(json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-0002"}]}))
        self.assertEqual(self.found(self.M3), {("CVE-2099-0002", "mariadb-devel"): self.M11})

    def test_the_own_stream_and_packages_of_unknown_stream_keep_the_fix(self):
        self.merged(self.stream("RHSA-2", self.M11, "CVE-2099-0002"),
                    self.stream("RHSA-3", "0:1.14.0-1.module+el8.10.0+4+dd", "CVE-2099-0003", names=("skopeo",)))
        self.assertEqual(self.found("3:10.11.8-1.module+el8.10.0+2+bb"), {("CVE-2099-0002", "mariadb-devel"): self.M11})
        self.assertEqual(self.found("1.2.0-1.module+el8.10.0+4+dd", "skopeo"),                    # a stream that rebases
                         {("CVE-2099-0003", "skopeo"): "0:1.14.0-1.module+el8.10.0+4+dd"})

    def test_other_packages_of_the_advisory_follow_its_stream(self):
        self.merged(self.stream("RHSA-4", "0:3.0.7-1.module+el8.10.0+5+ee", "CVE-2099-0004", names=("ruby",)),
                    self.stream("RHSA-4", "0:2.7.1-1.module+el8.10.0+5+ee", "CVE-2099-0004", names=("rubygem-json",)))
        items = [["ruby", "2.5.9-1.module+el8.10.0+1+aa", "x86_64", "", ""], ["rubygem-json", "2.1.0-1.module+el8.10.0+1+aa", "x86_64", "", ""]]
        self.assertEqual([(f["package"], f["fixed"]) for f in vulndb.match(items, "rhel", "8.10")], [("rubygem-json", None)])


class TestReleaseLines(Base):
    """RHEL maintains minor releases in parallel (el9_6 EUS next to el9_7 ...): each line gets its own builds."""

    MAIN, EUS = "Red Hat:enterprise_linux:9::baseos", "Red Hat:rhel_eus:9.6::baseos"
    K96, K99 = "0:5.14.0-570.100.1.el9_6", "0:5.14.0-741.5.1.el9_9"
    RUNNING = "5.14.0-570.150.1.el9_6"

    def adv(self, id_, eco, fixed, cve="CVE-2099-0001", pkg="kernel-core"):
        return rec(id_, eco, pkg, [{"introduced": "0"}, {"fixed": fixed}], cves=(cve,))

    def found(self, records, installed=RUNNING, pkg="kernel-core", os_version="9.8", os_id="rhel"):
        self.load(records, "Red Hat" if os_id == "rhel" else "Rocky")
        kernel = installed + ".x86_64" if pkg.startswith("kernel") else ""
        return [(f["advisory"], f["fixed"]) for f in vulndb.match([[pkg, installed, "x86_64", "", ""]], os_id, os_version, kernel)]

    def test_fixed_in_the_running_line(self):
        self.assertEqual(self.found([self.adv("RHSA-99", self.MAIN, self.K99), self.adv("RHSA-96", self.EUS, self.K96)]), [])

    def test_the_fix_of_the_own_line_is_the_one_shown(self):
        r = self.found([self.adv("RHSA-99", self.MAIN, self.K99), self.adv("RHSA-96", self.EUS, self.K96)], installed="5.14.0-570.10.1.el9_6")
        self.assertEqual(r, [("RHSA-96", self.K96)])

    def test_two_fixes_in_the_own_line_are_both_needed(self):
        newer = "0:5.14.0-570.200.1.el9_6"
        r = self.found([self.adv("RHSA-99", self.MAIN, self.K99), self.adv("RHSA-96", self.EUS, self.K96), self.adv("RHSA-96b", self.EUS, newer)])
        self.assertEqual([f for _a, f in r], [newer])

    def test_no_fix_in_the_own_line_stays(self):
        r = self.found([self.adv("RHSA-99", self.MAIN, self.K99), self.adv("RHSA-96", self.EUS, self.K96, cve="CVE-2099-0002")])
        self.assertEqual(r, [("RHSA-99", self.K99)])

    def test_the_kernel_binaries_share_one_build(self):
        r = self.found([self.adv("RHSA-99", self.MAIN, self.K99, pkg="kernel-modules"), self.adv("RHSA-96", self.EUS, self.K96, pkg="kernel")],
                       pkg="kernel-modules")
        self.assertEqual(r, [])

    def test_eus_data_alone_adds_no_finding(self):
        self.assertEqual(self.found([self.adv("RHSA-96", self.EUS, "0:5.14.0-570.200.1.el9_6")]), [])

    def test_a_package_built_for_an_earlier_minor_than_the_system_is_not_on_a_line_of_its_own(self):
        r = self.found([self.adv("RHSA-99", self.MAIN, "0:2-1.el9_9", pkg="libbar"), self.adv("RHSA-96", self.EUS, "0:1-5.el9_6", pkg="libbar")],
                       installed="1-9.el9_6", pkg="libbar", os_version="9.8")
        self.assertEqual(r, [("RHSA-99", "0:2-1.el9_9")])
        self.assertEqual(self.found([], installed="1-9.el9_6", pkg="libbar", os_version="9.6"), [])

    def test_a_distribution_without_parallel_lines_keeps_the_later_fix(self):
        main = "Rocky Linux:9"
        r = self.found([self.adv("RLSA-99", main, self.K99), self.adv("RLSA-96", main, self.K96)], os_id="rocky", os_version="9.6")
        self.assertEqual(r, [("RLSA-99", self.K99)])

    def test_the_download_takes_the_extended_support_data_of_the_same_major(self):
        def download(url, dest, timeout=300):
            make_zip(dest, [self.adv("RHSA-99", self.MAIN, self.K99), self.adv("RHSA-96", self.EUS, self.K96),
                            self.adv("RHSA-86", "Red Hat:rhel_eus:8.6::baseos", "0:4.18.0-1.el8_6", cve="CVE-2099-0008")])

        with mock.patch.object(vulndb, "_download", download):
            self.assertTrue(vulndb.refresh(["Red Hat:enterprise_linux:9::%"], {}, kev=False, epss=False))
        c = vulndb._conn()
        try:
            self.assertEqual(sorted(r[0] for r in c.execute("SELECT eco FROM adv_pkg")), sorted([self.MAIN, self.EUS]))
        finally:
            c.close()


class TestRhel10(Base):
    """Red Hat names the RHEL 10 ecosystems by minor release (enterprise_linux:10.1, enterprise_linux_eus:10.0)."""

    PRE = "Red Hat:enterprise_linux:"
    EUS = "Red Hat:enterprise_linux_eus:10.0"
    K0, K2 = "0:6.12.0-55.50.1.el10_0", "0:6.12.0-211.5.1.el10_2"

    def adv(self, id_, eco, fixed, cve="CVE-2099-0001", pkg="kernel-core"):
        return rec(id_, eco, pkg, [{"introduced": "0"}, {"fixed": fixed}], cves=(cve,))

    def found(self, records, installed, os_version, pkg="kernel-core"):
        self.load(records, "Red Hat")
        kernel = installed + ".x86_64" if pkg.startswith("kernel") else ""
        return sorted((f["advisory"], f["fixed"]) for f in vulndb.match([[pkg, installed, "x86_64", "", ""]], "rhel", os_version, kernel))

    def test_the_minor_release_ecosystems_are_matched(self):
        r = self.found([self.adv("RHSA-1", self.PRE + "10.1", "0:2-1.el10_1", pkg="libbar", cve="CVE-2099-0001"),
                        self.adv("RHSA-2", self.PRE + "10.10", "0:3-1.el10_10", pkg="libbar", cve="CVE-2099-0002"),
                        self.adv("RHSA-3", self.PRE + "10::fastdatapath", "0:4-1.el10", pkg="libbar", cve="CVE-2099-0003"),
                        self.adv("RHSA-4", self.PRE + "9::baseos", "0:9-1.el9", pkg="libbar", cve="CVE-2099-0004")],
                       "1-1.el10_1", "10.1", pkg="libbar")
        self.assertEqual([a for a, _f in r], ["RHSA-1", "RHSA-2", "RHSA-3"])

    def test_fixed_in_the_extended_support_line(self):
        r = self.found([self.adv("RHSA-102", self.PRE + "10.2", self.K2), self.adv("RHSA-100", self.EUS, self.K0)], self.K0[2:], "10.0")
        self.assertEqual(r, [])

    def test_the_fix_of_the_extended_support_line_is_the_one_shown(self):
        r = self.found([self.adv("RHSA-102", self.PRE + "10.2", self.K2), self.adv("RHSA-100", self.EUS, self.K0)],
                       "6.12.0-55.10.1.el10_0", "10.0")
        self.assertEqual(r, [("RHSA-100", self.K0)])

    def test_no_fix_in_the_own_line_stays(self):
        r = self.found([self.adv("RHSA-102", self.PRE + "10.2", self.K2), self.adv("RHSA-100", self.EUS, self.K0, cve="CVE-2099-0002")],
                       self.K0[2:], "10.0")
        self.assertEqual(r, [("RHSA-102", self.K2)])

    def test_a_minor_without_extended_support_keeps_the_later_fix(self):
        k1 = "6.12.0-124.8.1.el10_1"
        r = self.found([self.adv("RHSA-102", self.PRE + "10.2", self.K2), self.adv("RHSA-101", self.PRE + "10.1", "0:" + k1),
                        self.adv("RHSA-100", self.EUS, self.K0)], k1, "10.1")
        self.assertEqual(r, [("RHSA-102", self.K2)])

    def test_the_download_takes_the_minor_releases_and_their_extended_support(self):
        want = [self.PRE + "10.0", self.PRE + "10.3", self.EUS]

        def download(url, dest, timeout=300):
            make_zip(dest, [self.adv("RHSA-%d" % i, eco, self.K0) for i, eco in enumerate(
                want + [self.PRE + "9::baseos", "Red Hat:rhel_eus:9.6::baseos", "Red Hat:enterprise_linux_nvidia:10::el10"])])

        with mock.patch.object(vulndb, "_download", download):
            self.assertTrue(vulndb.refresh([vulndb.ecosystem_for("rhel", "10.0")[1]], {}, kev=False, epss=False))
        c = vulndb._conn()
        try:
            self.assertEqual(sorted(r[0] for r in c.execute("SELECT eco FROM adv_pkg")), sorted(want))
        finally:
            c.close()


class TestKernelSymbolLists(Base):
    """kernel-abi-stablelists (formerly -whitelists) is a list of symbols, not a kernel that can be running."""

    def test_the_symbol_lists_are_not_judged(self):
        names = ["kernel-abi-stablelists", "kernel-abi-whitelists", "kernel-core"]
        self.load([rec("RHSA-%d" % i, "Red Hat:enterprise_linux:9::baseos", n, [{"introduced": "0"}, {"fixed": "0:5.14.0-700.el9"}])
                   for i, n in enumerate(names)], "Red Hat")
        items = [[n, "5.14.0-600.el9", "noarch", "", ""] for n in names]
        found = vulndb.match(items, "rhel", "9.6", "5.14.0-600.el9.x86_64")
        self.assertEqual([f["package"] for f in found], ["kernel-core"])


class OldKernelToolsTest(unittest.TestCase):
    def test_tools_of_an_old_kernel_are_skipped(self):
        names = ["linux-tools-6.8.0-85", "linux-tools-6.8.0-85-generic", "linux-cloud-tools-6.8.0-85", "linux-headers-6.8.0-85",
                 "linux-tools-6.8.0-90", "linux-tools-6.8.0-90-generic", "linux-tools-common"]
        items = [[n, "1", "amd64", "linux", "1"] for n in names]
        skipped = {n for n, _ in vulndb._running_kernel_pkg(items, "6.8.0-90-generic")}
        self.assertEqual(skipped, {n for n in names if "-85" in n})
