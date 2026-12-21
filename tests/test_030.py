#!/usr/bin/env python3
"""
Tests for what was fixed or added in 0.3.0. No router needed; the ones that
look at processes start real ones.
"""

import os
import re
import socket
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True

import tarfile  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from test_monitor import Ctx, titles  # noqa: E402
from owm import core, proc  # noqa: E402
from owm.checks import arp, dns, firewall, integrity, ioc, logs, mounts, net, procs, remote, system, tmpfs, users, vpn  # noqa: E402,E501
from owm.core import Alerter, Config, HashCache, State, Tools, redact_cmd, redact_env  # noqa: E402


def write(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    if mode:
        os.chmod(path, mode)
    return path


class Patch:
    """Swap an attribute for the length of a test."""

    def __init__(self, obj, name, value):
        self.obj, self.name, self.value = obj, name, value

    def __enter__(self):
        self.old = getattr(self.obj, self.name)
        setattr(self.obj, self.name, self.value)

    def __exit__(self, *_):
        setattr(self.obj, self.name, self.old)


class RealAlerts(unittest.TestCase):
    """Alerts that go all the way: database, evidence and a fake msmtp."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.mail = os.path.join(self.d, "mail")
        write(os.path.join(self.d, "bin", "msmtp"), "#!/bin/sh\ncat >> %s\n" % self.mail, 0o755)
        self.path = os.environ["PATH"]
        os.environ["PATH"] = os.path.join(self.d, "bin") + ":" + self.path

    def tearDown(self):
        os.environ["PATH"] = self.path

    def ctx(self, conf="", db=None):
        c = Ctx("[general]\nmail_to = a@b.c\nevidence_dir = %s/ev\nsnapshot_dir = %s/snap\n%s" % (
            self.d, self.d, conf), scan=False)
        c.state = State(db or os.path.join(self.d, "state.db"))
        c.alerter = Alerter(c.cfg, c.state)
        return c

    def mails(self):
        try:
            with open(self.mail, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def evidence(self):
        """{name in archive: content} of everything saved."""
        out = {}
        for f in os.listdir(os.path.join(self.d, "ev")):
            with tarfile.open(os.path.join(self.d, "ev", f)) as t:
                for m in t.getmembers():
                    out[m.name] = t.extractfile(m).read()
        return out


class TestNothingSilencesAnAlert(RealAlerts):
    def test_file_name_that_is_not_utf8(self):
        # Bug: an implant called "\xff" made its own alert fail when it was
        # stored, and since it was already marked as seen, nobody ever knew.
        tmp = os.path.join(self.d, "tmp")
        os.makedirs(tmp)
        with open(os.path.join(os.fsencode(tmp), b"\xff"), "wb") as f:
            f.write(b"\x7fELF....")
        c = self.ctx("[tmpfs]\npaths = %s\n" % tmp)
        tmpfs.TmpfsCheck(c).run()
        c.alerter.flush()
        self.assertIn("xff", self.mails())

    def test_disk_full(self):
        # Bug: with the disk full the alert couldn't be stored and was never
        # sent. Filling the disk was enough to blind the monitor.
        c = self.ctx()
        c.state.db.execute("PRAGMA max_page_count = 1")
        big = "x" * 100000
        c.alerter.alert("t", "high", "while the disk is full", big, evidence=False)
        self.assertTrue(c.state.broken)
        c.alerter.flush()
        self.assertIn("while the disk is full", self.mails())
        before = len(self.mails())
        c.alerter.flush()
        self.assertEqual(len(self.mails()), before, "sent twice")

    def test_change_seen_with_disk_full_is_not_lost(self):
        c = self.ctx()
        chk = tmpfs.TmpfsCheck(c)
        chk.baseline("k", {"a": "1"})
        c.state.commit()
        c.state.db.execute("PRAGMA max_page_count = 1")
        self.assertEqual(chk.baseline("k", {"a": "1", "b" * 50000: "2"})[0], ["b" * 50000])

    def test_mailed_but_not_marked_is_not_sent_again(self):
        c = self.ctx()
        c.alerter.alert("t", "high", "only once", evidence=False)

        class ReadOnly:
            def __init__(self, db):
                self.db = db

            def execute(self, sql, args=()):
                if not sql.startswith("SELECT"):
                    raise sqlite3.OperationalError("attempt to write a readonly database")
                return self.db.execute(sql, args)

            def commit(self):
                raise sqlite3.OperationalError("disk I/O error")

        c.state.db = ReadOnly(c.state.db)
        for _ in range(5):
            c.alerter.flush()
        self.assertEqual(self.mails().count("Subject:"), 1)

    def test_evidence_failure(self):
        c = self.ctx()

        def boom(*_a, **_k):
            raise MemoryError("no memory")

        with Patch(c.alerter.evidence, "collect", boom):
            c.alerter.alert("t", "critical", "still gets out")
        c.alerter.flush()
        self.assertIn("still gets out", self.mails())

    def test_damaged_database(self):
        # Bug: a damaged database stopped the daemon from starting at all.
        db = write(os.path.join(self.d, "state.db"), b"SQLite format 3\x00" + b"garbage" * 500)
        c = self.ctx(db=db)
        self.assertTrue(os.path.exists(c.state.recovered))
        system.SystemCheck(c).run()
        self.assertTrue(any("database was damaged" in r[0] for r in c.state.execute("SELECT title FROM alerts")))

    def test_worst_first(self):
        c = self.ctx()
        for i in range(60):
            c.alerter.alert("noise%d" % (i % 9), "medium", "noise %d" % i)
        c.alerter.alert("t", "critical", "the one that matters", evidence=False)
        c.alerter.flush()
        self.assertIn("the one that matters", self.mails())

    def test_noise_does_not_use_up_the_email_quota(self):
        c = self.ctx("max_mails_per_hour = 2\n")
        for i in range(4):
            c.alerter.alert("t", "medium", "noise %d" % i)
            c.alerter.flush()
        self.assertEqual(self.mails().count("Subject:"), 2)
        c.alerter.alert("t", "critical", "the one that matters", evidence=False)
        c.alerter.flush()
        self.assertIn("the one that matters", self.mails())

    def test_alerts_per_hour_limit(self):
        c = self.ctx("max_alerts_per_check_hour = 5\n")
        for i in range(50):
            c.alerter.alert("arp", "medium", "junk %d" % i)
        c.alerter.alert("arp", "critical", "real", evidence=False)
        rows = [r[0] for r in c.state.execute("SELECT title FROM alerts")]
        self.assertEqual(len(rows), 6)
        self.assertIn("real", rows)

    def test_changing_the_date_does_not_stop_email(self):
        # Bug: limits used the wall clock. Date forward, a few alerts, date
        # back: no more email until that future date came around.
        c = self.ctx("max_mails_per_hour = 1\n")
        future = time.time() + 10 * 365 * 86400
        mono = time.monotonic()
        with Patch(core.time, "time", lambda: future):
            c.alerter.alert("t", "medium", "one")
            c.alerter.flush()
        c.alerter.alert("t", "medium", "two")
        with Patch(core.time, "monotonic", lambda: mono + 4000):
            c.alerter.flush()
        self.assertEqual(self.mails().count("Subject:"), 2)

    def test_learning_does_not_last_forever_after_a_date_change(self):
        c = self.ctx()
        chk = net.ListenCheck(c)
        chk.grow("ports", ["a"])
        c.state.set("listen.ports.since", int(time.time()) + 10 * 365 * 86400)
        self.assertEqual(chk.grow("ports", ["a", "b"]), ["b"])


class TestSecrets(RealAlerts):
    KEY = "-----BEGIN PRIVATE KEY-----\nMIIsecretsecret\n-----END PRIVATE KEY-----\n"

    def test_private_keys_are_never_copied(self):
        # Bug: /etc/nginx is watched, and its private key was copied to the
        # snapshots, and mailed in the diff and the evidence when it changed.
        for name, text in (("nginx.key", self.KEY), ("site.conf", "x\n" + self.KEY), ("wg.conf", "PrivateKey = abcdef=\n")):
            p = write(os.path.join(self.d, "nginx", name), text)
            c = self.ctx("[files]\nwatch = %s\n" % p, db=os.path.join(self.d, name + ".db"))
            chk = integrity.FilesCheck(c)
            chk.run()
            write(p, text + "changed\n")
            chk.run()
            c.alerter.flush()
        self.assertIn("nginx.key", self.mails())
        stored = b""
        for dp, _, fs in os.walk(os.path.join(self.d, "snap")):
            for f in fs:
                with open(os.path.join(dp, f), "rb") as fh:
                    stored += fh.read()
        everything = self.mails().encode() + stored + b"".join(self.evidence().values())
        self.assertNotIn(b"MIIsecret", everything)
        self.assertNotIn(b"abcdef=", everything)

    def test_overlay_does_not_copy_ssh_keys(self):
        up = os.path.join(self.d, "upper")
        write(up + "/root/.ssh/known", "x")
        c = self.ctx("[overlay]\nupper = %s\n" % up)
        chk = integrity.OverlayCheck(c)
        chk.run()
        write(up + "/root/.ssh/id_ed25519", b"SECRETKEYBYTES")
        chk.run()
        blob = b"".join(self.evidence().values())
        self.assertIn(b"withheld", blob)
        self.assertNotIn(b"SECRETKEYBYTES", blob)

    def test_command_lines_and_environment(self):
        cmd = redact_cmd("/usr/sbin/pppd nodetach user me@isp password S3cret mtu 1492 --token=T0k https://u:pw@h/")
        for s in ("S3cret", "T0k", "pw@"):
            self.assertNotIn(s, cmd)
        self.assertIn("mtu 1492", cmd)
        env = redact_env(b"PATH=/bin\0API_KEY=zzz\0MY_PASSWORD=yyy\0")
        self.assertIn("PATH=/bin", env)
        self.assertNotIn("zzz", env)
        self.assertNotIn("yyy", env)

    def test_multiline_uci_secret(self):
        t = integrity.redact_uci("config x\n\toption private_key 'one\ntwo\nthree'\n\toption name 'ok'\n")
        self.assertNotIn("two", t)
        self.assertNotIn("three", t)
        self.assertIn("'ok'", t)

    def test_no_password_hashes_in_evidence(self):
        p = write(os.path.join(self.d, "passwd"), "root:$1$HASHHASH:0:0:root:/root:/bin/ash\n")
        g = write(os.path.join(self.d, "group"), "root:x:0:\n")
        c = self.ctx("[users]\npasswd = %s\ngroup = %s\nshadow = /nonexistent\n" % (p, g))
        chk = users.UsersCheck(c)
        chk.run()
        write(p, "root:$1$HASHHASH:0:0:root:/root:/bin/ash\nevil:$1$EVILHASH:0:0::/:/bin/ash\n")
        chk.run()
        c.alerter.flush()
        blob = self.mails().encode() + b"".join(self.evidence().values())
        self.assertIn(b"evil", blob)
        self.assertNotIn(b"HASHHASH", blob)

    def test_regexes_cannot_be_stalled(self):
        # Patterns that take quadratic time on a careless regex.
        t = time.monotonic()
        for bad in ("a." * 32000, "key" * 20000, "option " + "key" * 20000, "\n" * 60000, "pass" * 16000):
            integrity.redact_text(bad)
            integrity.redact_uci(bad)
            redact_cmd(bad[:8192])
        core.is_secret("/x", b"\n" * (4 << 20))
        redact_env(b"key" * 40000)
        self.assertLess(time.monotonic() - t, 5)


class TestTampering(unittest.TestCase):
    def test_restored_mtime_is_noticed(self):
        # Bug: same size, same inode and the date put back with touch looked
        # like an unchanged file.
        p = write(os.path.join(tempfile.mkdtemp(), "f"), "aaaa")
        c = HashCache()
        before, st = c.entry(p), os.stat(p)
        time.sleep(0.02)
        with open(p, "r+b") as f:
            f.write(b"bbbb")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertNotEqual(c.entry(p), before)

    def test_setuid_is_a_change(self):
        p = write(os.path.join(tempfile.mkdtemp(), "f"), "x", 0o755)
        c = HashCache()
        before = c.entry(p)
        os.chmod(p, 0o4755)
        self.assertNotEqual(c.entry(p), before)

    def test_replaced_tool_is_not_run(self):
        # The November 2026 implant replaces netstat with a script that starts
        # it again. The monitor used to run netstat on every serious alert.
        d = tempfile.mkdtemp()
        rom, live = os.path.join(d, "rom"), os.path.join(d, "bin")
        ran = os.path.join(d, "malware-ran")
        tool = write(os.path.join(live, "netstat"), "#!/bin/sh\ntouch %s\necho fake\n" % ran, 0o755)
        write(rom + tool, "#!/bin/sh\necho firmware\n", 0o755)
        t = Tools(rom)
        with Patch(core, "tools", t):
            self.assertEqual(core.run([tool]), "firmware\n")
            self.assertFalse(os.path.exists(ran))
            self.assertIn(tool, t.tampered)
            t.trusted = {"netstat"}
            self.assertEqual(core.run([tool]), "fake\n")

    def test_replaced_link_is_not_run(self):
        # The usual case: a busybox link turned into a script.
        d = tempfile.mkdtemp()
        rom, live = os.path.join(d, "rom"), os.path.join(d, "bin")
        box = write(os.path.join(live, "busybox"), "#!/bin/sh\necho box\n", 0o755)
        write(rom + box, "#!/bin/sh\necho box\n", 0o755)
        os.symlink("busybox", rom + live + "/ps")
        os.symlink("busybox", live + "/ps")
        t = Tools(rom)
        with Patch(core, "tools", t):
            self.assertEqual(core.run([live + "/ps"]), "box\n")
            self.assertEqual(t.tampered, {})
            os.unlink(live + "/ps")
            write(live + "/ps", "#!/bin/sh\necho evil\n", 0o755)
            self.assertEqual(core.run([live + "/ps"]), "box\n")
            self.assertTrue(t.tampered)

    def test_evidence_does_not_run_ps_or_netstat(self):
        ran = []
        with Patch(core, "run", lambda cmd, **_k: ran.append(cmd[0]) or ""):
            snap = core.Evidence(Config()).snapshot()
        self.assertFalse({"ps", "netstat"} & set(ran))
        self.assertIn(str(os.getpid()), snap["ps.txt"])

    def test_rom_check_handles_links(self):
        d = tempfile.mkdtemp()
        rom, live = d + "/rom", d + "/live"
        for r in (rom, live):
            write(r + "/bin/busybox", "box")
            os.symlink("busybox", r + "/bin/netstat")
        c = Ctx("[rom]\nrom_dir = %s\nroot = %s\nmust_match = /bin/netstat /bin/busybox\n" % (rom, live))
        chk = integrity.RomCheck(c)
        chk.run()
        self.assertEqual(titles(c), [])
        os.unlink(live + "/bin/netstat")
        write(live + "/bin/netstat", "#!/bin/sh\n")
        chk.run()
        chk.run()
        self.assertEqual(len(titles(c)), 1)
        self.assertEqual(c.alerter.alerts[0][1], "critical")


class TestOverlay(unittest.TestCase):
    def setUp(self):
        self.up = os.path.join(tempfile.mkdtemp(), "upper")
        write(self.up + "/usr/bin/tool", "x", 0o755)
        self.c = Ctx("[overlay]\nupper = %s\nrom_dir = %s-rom\n" % (self.up, self.up))
        self.chk = integrity.OverlayCheck(self.c)

    def test_nowhere_to_hide_among_the_ignored(self):
        # Bug: "openwrtmonitor*" and "*.pyc" were ignored wherever they were.
        self.chk.run()
        for p in ("/root/openwrtmonitor-x/implant", "/root/openwrtmonitor/implant",
                  "/usr/lib/python3.9/os.pyc", "/usr/lib/x/__pycache__/y"):
            write(self.up + p, "x")
        write(self.up + "/root/openwrtmonitor/openwrtmonitor.db", "x")
        write(self.up + "/root/openwrtmonitor/evidence/a.tar.gz", "x")
        self.chk.run()
        self.assertEqual(len(titles(self.c)), 4)

    def test_junk_does_not_dilute_a_serious_one(self):
        self.chk.run()
        for i in range(40):
            write(self.up + "/etc/hotplug.d/a%02d" % i, "x")
        write(self.up + "/bin/zz", "x")
        self.chk.run()
        self.assertEqual(self.c.alerter.alerts[0][1], "critical")
        self.assertIn("/bin/zz", self.c.alerter.alerts[0][3].splitlines()[0])

    def test_too_many_files_is_said(self):
        self.chk.run()
        for i in range(30):
            write(self.up + "/www/%d" % i, "x")
        with Patch(self.chk, "opt_int", lambda k: 10):
            self.chk.run()
        self.assertIn("Too many files", titles(self.c)[0])

    def test_first_run_lists_changed_firmware(self):
        write(self.up + "-rom/usr/bin/tool", "original", 0o755)
        write(self.up + "-rom/etc/same", "x")
        self.chk.run()
        self.assertEqual(len(titles(self.c)), 1)
        self.assertIn("/usr/bin/tool", self.c.alerter.alerts[0][3])


    def test_first_run_skips_the_normal_and_shows_the_diff(self):
        # Seen on a real GL-MT5000 with 4.9.2.
        rom = self.up + "-rom"
        write(rom + "/etc/init.d/dnsmasq", "start\n")
        write(self.up + "/etc/init.d/dnsmasq", "start\nevil\n")
        for r, target in ((rom, "busybox"), (self.up, "/bin/busybox")):
            os.makedirs(r + "/bin", exist_ok=True)
            os.symlink(target, r + "/bin/login")
        write(rom + "/etc/uci-defaults/99-dns", "x")
        cur = {"/etc/init.d/dnsmasq": "f:new", "/bin/login": "l:/bin/busybox", "/etc/uci-defaults/99-dns": "w"}
        self.chk.report_changed(cur)
        body = self.c.alerter.alerts[0][3]
        self.assertIn("1 firmware files", titles(self.c)[0])
        self.assertIn("+evil", body)
        self.assertNotIn("/bin/login", body)
        self.assertIn("1 first-boot scripts", body)

    def test_a_cut_diff_says_so(self):
        # Bug: diffs were cut without a word, and what gets added to a script goes at the end.
        text = "+line\n" * 1000 + "+evil\n"
        cut = integrity.shorten(text, 600)
        self.assertIn("901 more lines", cut)
        self.assertEqual(integrity.shorten("+x\n", 600), "+x\n")
        write(self.up + "-rom/usr/bin/tool", "original\n", 0o755)
        write(self.up + "/usr/bin/tool", "original\n" + "line\n" * 5000 + "evil\n", 0o755)
        self.c.scan = True
        self.chk.run()
        self.assertIn("+evil", self.c.alerter.alerts[0][3])  # --scan shows it all

    def test_bypass_is_not_a_password(self):
        for line in ("NTS_BYPASS_FILE=abcdef", "passthrough=abcdef", "bypass=abcdef"):
            self.assertEqual(integrity.redact_text(line), line)
        for line in ("pass=abcdef", "MY_PASS=abcdef", "babypass=abcdef", "bypass_password=abcdef", "wifi_passphrase=abcdef"):
            self.assertNotIn("abcdef", integrity.redact_text(line))


class TestFirmwareNoise(unittest.TestCase):
    def test_allowed_only_as_what_it_is(self):
        ok = tmpfs.TmpfsCheck.defaults["allow_firmware"].split()
        conf = "/tmp/run/modem/operator-config.json"
        self.assertTrue(tmpfs.allowed_as(conf, "executable", ok))
        for kind in ("elf", "script", "lua"):
            self.assertFalse(tmpfs.allowed_as(conf, kind, ok))
        self.assertTrue(tmpfs.allowed_as("/tmp/gl_nas/pipe_disk_remove", "fifo", ok))
        self.assertFalse(tmpfs.allowed_as("/tmp/f", "fifo", ok))
        self.assertFalse(tmpfs.allowed_as("/tmp/run/vpn_tmp_dir/vpn_hotplug.ipt", "elf", ok))
        # No type: any program or script, as before, but never a FIFO.
        self.assertTrue(tmpfs.allowed_as("/tmp/x", "elf", ["/tmp/x"]))
        self.assertFalse(tmpfs.allowed_as("/tmp/x", "fifo", ["/tmp/x"]))

    def test_same_link_written_another_way(self):
        d = tempfile.mkdtemp()
        rom, live = d + "/rom", d + "/live"
        for r, target in ((rom, "busybox"), (live, "/bin/busybox")):
            os.makedirs(r + "/bin")
            os.symlink(target, r + "/bin/login")
        c = Ctx("[rom]\nrom_dir = %s\nroot = %s\nmust_match = /bin/login\n" % (rom, live))
        chk = integrity.RomCheck(c)
        chk.run()
        self.assertEqual(titles(c), [])
        os.unlink(live + "/bin/login")
        os.symlink("/usr/lib/evil", live + "/bin/login")
        chk.run()
        self.assertEqual(len(titles(c)), 1)


class TestFiles(unittest.TestCase):
    def test_upgrade_does_not_flood(self):
        d = tempfile.mkdtemp()
        write(d + "/a/1", "x")
        for i in range(30):
            write(d + "/b/%d" % i, "x")
        c = Ctx("[files]\nwatch = %s/a/*\n[general]\nsnapshot_dir = %s/snap\n" % (d, d))
        integrity.FilesCheck(c).run()
        c.cfg.cp.set("files", "watch", "%s/a/* %s/b/*" % (d, d))
        chk = integrity.FilesCheck(c)
        write(d + "/a/1", "changed")
        chk.run()
        self.assertEqual(sorted(a[1] for a in c.alerter.alerts), ["high", "info"])
        write(d + "/b/1", "changed")
        chk.run()
        self.assertEqual(len(titles(c)), 3)

    def test_what_a_link_points_to_is_watched(self):
        d = tempfile.mkdtemp()
        write(d + "/elsewhere", "good")
        os.makedirs(d + "/w")
        os.symlink(d + "/elsewhere", d + "/w/cron")
        c = Ctx("[files]\nwatch = %s/w/*\n" % d)
        chk = integrity.FilesCheck(c)
        chk.run()
        write(d + "/elsewhere", "evil")
        chk.run()
        self.assertEqual(len(titles(c)), 1)


class TestUsers(unittest.TestCase):
    PW = "root:x:0:0:root:/root:/bin/ash\nnobody:*:65534:65534:nobody:/var:/bin/false\n"

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.write(self.PW)
        write(self.d + "/group", "root:x:0:\n")
        write(self.d + "/shadow", "root:$1$abc:1:0:9:7:::\n")
        self.c = Ctx("[users]\n" + "".join("%s = %s/%s\n" % (f, self.d, f) for f in ("passwd", "group", "shadow")))
        self.chk = users.UsersCheck(self.c)
        self.chk.run()
        self.assertEqual(titles(self.c), [])

    def write(self, text):
        write(self.d + "/passwd", text)

    def test_hash_written_into_passwd(self):
        # Bug: only shadow was looked at for password changes.
        self.write(self.PW.replace("root:x:", "root:$1$evil:"))
        self.chk.run()
        self.assertIn("Password changed: root", titles(self.c))

    def test_duplicate_line_before_the_real_one(self):
        self.write("root:$1$evil:0:0:root:/root:/bin/ash\n" + self.PW)
        self.chk.run()
        self.assertTrue(any("more than once" in t for t in titles(self.c)))

    def test_uid_zero_in_disguise(self):
        self.write(self.PW + "toor:x:00:0::/root:/bin/ash\n")
        self.chk.run()
        self.assertTrue(any("UID 0" in t for t in titles(self.c)))

    def test_empty_password(self):
        write(self.d + "/shadow", "root::1:0:9:7:::\n")
        self.chk.run()
        self.assertIn("User without a password: root", titles(self.c))


class TestProcs(unittest.TestCase):
    """Real processes."""

    def setUp(self):
        self.kids = []
        self.c = Ctx("[procs]\nlearn_hours = 0\n")
        self.chk = procs.ProcsCheck(self.c)
        self.chk.run()
        self.c.alerter.alerts.clear()

    def tearDown(self):
        for k in self.kids:
            k.kill()
            k.communicate()

    def spawn(self, *a, **k):
        self.kids.append(subprocess.Popen(*a, **k))
        time.sleep(0.3)
        return self.kids[-1]

    def mine(self, pid):
        return [a[2] for a in self.c.alerter.alerts if "PID: %d\n" % pid in a[3]]

    def test_reverse_shell(self):
        srv = socket.create_server(("127.0.0.1", 0))
        cli = socket.create_connection(srv.getsockname())
        p = self.spawn(["/bin/sh", "-c", "read x; read y"], stdin=cli.fileno(), stdout=cli.fileno())
        self.chk.run()
        self.assertTrue(any("Shell connected to the network" in t for t in self.mine(p.pid)), titles(self.c))
        cli.close()
        srv.close()

    def test_ordinary_shell_is_fine(self):
        p = self.spawn(["/bin/sh", "-c", "read x; true"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.chk.run()
        self.assertEqual(self.mine(p.pid), [])

    def test_disguised(self):
        for fake, word in (("[kworker/0:1]", "kernel thread"), ("/bin/sh", "disguised as /bin/sh"),
                           ("sh -i /tmp/.log", "disguised as")):
            p = self.spawn([fake, "30"], executable="/bin/sleep")
            self.chk.run()
            self.assertTrue(any(word in t for t in self.mine(p.pid)), (fake, titles(self.c)))

    def test_script_from_tmp(self):
        s = write(os.path.join(tempfile.mkdtemp(dir="/tmp"), "x"), "read x; true\n")
        p = self.spawn(["/bin/sh", s], stdin=subprocess.PIPE)
        self.chk.run()
        self.assertTrue(any("Script running from tmpfs" in t for t in self.mine(p.pid)))

    def test_known_marker_and_preload(self):
        p = self.spawn(["/bin/sleep", "30"], env={"__DAEMON_STAGE": "2"})
        q = self.spawn(["/bin/sleep", "30"], env={"LD_PRELOAD": "/nonexistent/evil.so"}, stderr=subprocess.DEVNULL)
        self.chk.run()
        self.assertTrue(any("malware marker" in t for t in self.mine(p.pid)))
        self.assertTrue(any("evil.so" in t for t in self.mine(q.pid)))

    def test_known_hash(self):
        exe = os.path.join(tempfile.mkdtemp(dir="/tmp"), "ujaild")
        with open("/bin/sleep", "rb") as f:
            write(exe, f.read(), 0o755)
        self.c.cfg.cp.add_section("ioc")
        self.c.cfg.cp.set("ioc", "sha256", core.sha256_file(exe))
        p = self.spawn([exe, "30"])
        os.unlink(exe)
        procs.ProcsCheck(self.c).run()
        self.assertTrue(any("Known malware" in t for t in self.mine(p.pid)))

    def test_reused_pid(self):
        # Bug: a new process with the PID of one already reported was skipped.
        def fake(start):
            p = proc.Proc()
            p.pid, p.start, p.exe, p.path, p.deleted = 999999, start, "/tmp/evil", "/tmp/evil", False
            p.argv, p.raw, p.comm = ["/tmp/evil"], "/tmp/evil", "evil"
            return [p]
        for start in ("1", "1", "2"):
            with Patch(procs, "processes", lambda s=start: fake(s)):
                self.chk.run()
        self.assertEqual(sum("from tmpfs" in t for t in titles(self.c)), 2)


class TestLogFormats(unittest.TestCase):
    # Copied from dropbear's source: 2020.81, 2022.83, 2024.86; and OpenSSH.
    LOGINS = [
        "dropbear[1]: Password auth succeeded for 'root' from 203.0.113.5:22",
        "dropbear[1]: Pubkey auth succeeded for 'root' with key sha1!! aa:bb:cc from 203.0.113.5:22",
        "dropbear[1]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:AbC+/d from 203.0.113.5:22",
        "dropbear[1]: Pubkey auth succeeded for 'root' with ssh-rsa key SHA256:x from 203.0.113.5:22, extra auth required",
        "dropbear[1]: Auth succeeded with blank password for 'root' from 203.0.113.5:22",
        "sshd[1]: Accepted publickey for root from 203.0.113.5 port 5000 ssh2: ED25519 SHA256:xyz",
        "sshd-session[1]: Accepted password for root from 203.0.113.5 port 5000 ssh2",
        "luci: accepted login on /admin for root from 203.0.113.5",
    ]

    def check(self, conf=""):
        c = Ctx("[logs]\n" + conf)
        return c, logs.LogsCheck(c)

    def test_every_login_format(self):
        # Bug: logins with an SSH key never matched, so they were never reported.
        for line in self.LOGINS:
            c, chk = self.check()
            chk.handle("Mon Dec 21 10:00:00 2026 authpriv.notice " + line)
            self.assertEqual(len(titles(c)), 1, line)
            self.assertIn("root", titles(c)[0])
            self.assertIn("203.0.113.5", titles(c)[0])

    def test_trusted_network(self):
        c, chk = self.check("trusted_nets = 203.0.113.0/24\n")
        chk.handle(self.LOGINS[2])
        self.assertEqual(titles(c), [])
        chk.handle(self.LOGINS[4])  # an empty password is worth knowing about from anywhere
        self.assertEqual(c.alerter.alerts[0][1], "critical")

    def test_failures_without_an_address(self):
        c, chk = self.check("ssh_fail_threshold = 3\n")
        for i in range(3):
            chk.handle("dropbear[%d]: Child connection from 198.51.100.7:%d" % (100 + i, 4000 + i))
            chk.handle("dropbear[%d]: Login attempt for nonexistent user" % (100 + i))
        self.assertEqual(titles(c), ["Possible SSH brute force from 198.51.100.7"])

    def test_spread_over_many_addresses(self):
        c, chk = self.check()
        for i in range(40):
            chk.handle("dropbear[9]: Bad password attempt for 'root' from 198.51.100.%d:4000" % i)
        self.assertEqual(len(titles(c)), 1)
        self.assertIn("addresses at once", titles(c)[0])

    def test_flooding_is_reported(self):
        c, chk = self.check()
        chk.lost = 12
        chk.run()
        self.assertIn("12 lines lost", titles(c)[0])


class TestNet(unittest.TestCase):
    def fake(self, path, comm=None, pid=1):
        p = proc.Proc()
        p.pid, p.start, p.exe, p.path, p.deleted = pid, "1", path, path, False
        p.argv, p.raw, p.comm = [path], path, comm or os.path.basename(path)
        return p

    def test_port_changes_hands(self):
        c = Ctx("[listen]\nlearn_hours = 0\n")
        chk = net.ListenCheck(c)
        socks = [("tcp", "0.0.0.0", 22, "0.0.0.0", 0, "0A", "77")]
        with Patch(net, "sockets", lambda *_: socks), Patch(net, "packet_sockets", lambda *_: {"88"}):
            owner = {"77": self.fake("/usr/sbin/dropbear"), "88": self.fake("/usr/sbin/netifyd")}
            with Patch(net, "socket_owners", lambda *_: owner):
                chk.run()
                chk.run()
                self.assertEqual(titles(c), [])
                owner["77"] = self.fake("/usr/bin/evil")
                owner["88"] = self.fake("/usr/bin/tcpdump")
                chk.run()
        self.assertEqual(len(titles(c)), 2)
        self.assertIn("served by another program: /usr/bin/evil", titles(c)[0])
        self.assertIn("all the traffic: /usr/bin/tcpdump", titles(c)[1])

    def test_outbound(self):
        c = Ctx("[outbound]\nlearn_hours = 0\n")
        chk = net.OutboundCheck(c)
        socks = [("tcp", "10.0.0.1", 5000, "1.1.1.1", 443, "01", "1"),
                 ("tcp", "0.0.0.0", 22, "0.0.0.0", 0, "0A", "2")]
        owner = {"1": self.fake("/usr/sbin/dnsproxy"), "3": self.fake("/usr/bin/lua5.1", "monitord"),
                 "4": self.fake("/usr/sbin/dropbear"), "5": self.fake("/bin/x")}
        with Patch(net, "sockets", lambda *_: socks), Patch(net, "socket_owners", lambda *_: owner):
            chk.run()
            chk.run()
            self.assertEqual(titles(c), [])
            socks.append(("tcp", "10.0.0.1", 22, "8.8.8.8", 999, "01", "4"))        # someone coming in to SSH
            socks.append(("tcp", "10.0.0.1", 5002, "192.168.8.5", 80, "01", "5"))   # inside the LAN
            chk.run()
            self.assertEqual(titles(c), [])
            socks.append(("tcp", "10.0.0.1", 5001, "8.8.8.8", 443, "02", "3"))
            chk.run()
        self.assertEqual(titles(c), ["New program connecting to the Internet: /usr/bin/lua5.1 (monitord) to 8.8.8.8:443"])

    def test_mapped_address(self):
        ip, port = proc.hex_addr("0000000000000000FFFF000001010101:01BB")
        self.assertEqual((ip, port), ("1.1.1.1", 443))

    def test_ioc_address_in_a_socket(self):
        c = Ctx("[conntrack]\nfile = /dev/null\n")
        socks = [("tcp", "10.0.0.1", 5000, "66.245.219.252", 8899, "01", "1")]
        with Patch(net, "sockets", lambda *_: socks):
            net.ConntrackCheck(c).run()
        self.assertEqual(len(titles(c)), 1)


class TestFirewall(unittest.TestCase):
    BASE = ("*nat\n-A zone_wan_prerouting -d 80.1.2.3/32 -p tcp --dport 80 -j DNAT --to-destination 192.168.8.10:80\n"
            "*filter\n:INPUT DROP\n-A INPUT -i lo -j ACCEPT\n")

    def run_with(self, *texts):
        c = Ctx("[firewall]\nlearn_hours = 0\n")
        chk = firewall.FirewallCheck(c)
        for t in texts:
            with Patch(firewall, "ruleset", lambda t=t: t):
                chk.run()
        return titles(c)

    def test_new_public_ip_is_not_a_change(self):
        self.assertEqual(self.run_with(self.BASE, self.BASE.replace("80.1.2.3", "81.4.5.6")), [])

    def test_forward_to_another_public_address(self):
        # Bug: the destination was generalized too, so this looked the same.
        a = self.BASE + "-A PREROUTING -p udp --dport 53 -j DNAT --to-destination 9.9.9.9\n"
        self.assertEqual(len(self.run_with(a, a.replace("9.9.9.9", "6.6.6.6"))), 1)

    def test_router_opened(self):
        t = self.run_with(self.BASE, self.BASE.replace(":INPUT DROP", ":INPUT ACCEPT") +
                          "-A INPUT -p tcp -m tcp --dport 4444 -j ACCEPT\n")
        self.assertEqual(len(t), 2)

    def test_nft(self):
        nft = 'table inet fw4 {\n\tchain input_wan {\n\t\ttcp dport 4444 counter packets 1 bytes 2 accept comment "x"\n\t}\n}\n'
        with Patch(firewall, "run", lambda cmd, **_k: nft if cmd[0] == "nft" else ""), \
                Patch(firewall, "which", lambda _n: "/usr/sbin/nft"):
            text = firewall.ruleset()
        self.assertTrue(any(firewall.INPUT_RE.search(line) for line in text.splitlines()))


class TestSmallChecks(unittest.TestCase):
    def test_mount_over_a_system_file(self):
        d = tempfile.mkdtemp()
        base = "22 1 0:20 / / rw,noatime - overlay overlayfs:/overlay rw\n"
        f = write(d + "/mi", base)
        c = Ctx("[mounts]\nfile = %s\nlearn_hours = 0\n" % f)
        chk = mounts.MountsCheck(c)
        chk.run()
        write(f, base + "40 22 0:21 /evil /usr/sbin/dropbear rw - tmpfs tmpfs rw\n"
                        "41 22 8:1 / /mnt/sda1 rw - ext4 /dev/sda1 rw\n")
        chk.run()
        self.assertEqual(sorted(a[1] for a in c.alerter.alerts), ["critical", "medium"])

    def test_dns(self):
        d = tempfile.mkdtemp()
        r, m = write(d + "/resolv", "nameserver 1.1.1.1\n"), write(d + "/dm", "server=9.9.9.9\nport=53\n")
        c = Ctx("[dns]\nresolv = %s\ndnsmasq = %s\nlearn_hours = 0\n" % (r, m))
        chk = dns.DnsCheck(c)
        chk.run()
        write(r, "nameserver 6.6.6.6\n")
        write(m, "server=9.9.9.9\naddress=/bank.example/6.6.6.6\n")
        chk.run()
        self.assertEqual(len(titles(c)), 1)
        self.assertIn("bank.example", c.alerter.alerts[0][3])
        write(m, "".join("address=/ad%d.example/0.0.0.0\n" % i for i in range(5000)))
        chk.run()
        self.assertEqual(len(titles(c)), 1)

    def test_remote_access(self):
        d = tempfile.mkdtemp()
        f = write(d + "/gl-cloud", "config cloud\n\toption token 'x'\n\toption enable '0'\n")
        c = Ctx("[remote]\nconfig_dir = %s\n" % d)
        chk = remote.RemoteCheck(c)
        chk.run()
        self.assertEqual(titles(c), [])
        for value, expected in (("1", 1), ("1", 1), ("0", 1), ("1", 2)):
            write(f, "config cloud\n\toption token 'x'\n\toption enable '%s'\n" % value)
            chk.run()
            self.assertEqual(len(titles(c)), expected)

    def test_wireguard_interface_down(self):
        # Bug: with another tunnel up, restarting the server reported every
        # peer as removed and then as new.
        a = "wgserver\tPEER=\t(none)\t(none)\t10.1.0.2/32\t0\t0\t0\toff\n"
        b = "wgclient1\tOTHER=\t(none)\t1.1.1.1:1\t0.0.0.0/0\t0\t0\t0\toff\n"
        c = Ctx()
        chk = vpn.WireguardCheck(c)
        for out in (a + b, b, a + b):
            with Patch(vpn, "run", lambda *_a, o=out, **_k: o):
                chk.run()
        self.assertEqual(titles(c), [])

    def test_made_up_macs(self):
        d = tempfile.mkdtemp()
        f = write(d + "/arp", "192.168.8.2 0x1 0x2 aa:aa:aa:aa:aa:01 * br-lan\n")
        c = Ctx("[arp]\narp_file = %s\nleases = /nonexistent\nlegacy_db =\n" % f)
        chk = arp.ArpCheck(c)
        chk.run()
        write(f, "".join("192.168.8.%d 0x1 0x2 02:00:00:00:00:%02x * br-lan\n" % (i, i) for i in range(1, 200)))
        chk.run()
        self.assertEqual(len(titles(c)), 1)

    def test_allowing_a_folder_does_not_allow_programs(self):
        # Bug: /tmp/.uci was allowed with everything inside it.
        d = tempfile.mkdtemp()
        write(d + "/.uci/settings", "x")
        c = Ctx("[tmpfs]\npaths = %s\nallow = %s/.uci %s/.uci/*\n" % (d, d, d))
        chk = tmpfs.TmpfsCheck(c)
        chk.run()
        self.assertEqual(titles(c), [])
        write(d + "/.uci/implant", b"\x7fELF")
        write(d + "/.uci/loader", b"\x1bLua")
        chk.run()
        self.assertEqual([a[1] for a in c.alerter.alerts], ["critical", "critical"])

    def test_similar_name_is_not_ours(self):
        # Bug: whatever started with the name of our files was let through.
        d = tempfile.mkdtemp()
        f = write(d + "/keep", "/usr/bin/openwrtmonitord\n/usr/lib/openwrtmonitor/\n/usr/bin/openwrtmonitord-x\n")
        c = Ctx("[ioc]\nfiles =\nbad_hashes =\nkeep_files = %s\n" % f)
        ioc.IocCheck(c).run()
        self.assertEqual(len(titles(c)), 1)


class TestStartup(RealAlerts):
    def titles(self, c):
        return [r[0] for r in c.state.execute("SELECT title FROM alerts ORDER BY id")]

    def test_first_clean_and_killed(self):
        c = self.ctx()
        s = system.SystemCheck(c)
        s.run()
        self.assertIn("Monitor started for the first time", self.titles(c))
        s.close()
        c.state.close()
        c = self.ctx()
        system.SystemCheck(c).run()
        self.assertEqual(self.titles(c)[-1], "Monitor started")
        c.state.close()  # no s.close(): like a kill -9
        c = self.ctx()
        system.SystemCheck(c).run()
        self.assertEqual(self.titles(c)[-1], "The monitor was killed and has started again")

    def test_changed_while_stopped(self):
        rc = write(os.path.join(self.d, "msmtprc"), "password hunter2\n")
        conf = "[system]\nown_extra = %s\n" % rc
        c = self.ctx(conf)
        s = system.SystemCheck(c)
        s.run()
        s.close()
        c.state.close()
        write(rc, "password hunter3\nhost evil.example\n")
        c = self.ctx(conf)
        s = system.SystemCheck(c)
        s.run()
        s.run()
        hits = [t for t in self.titles(c) if "while it was stopped" in t]
        self.assertEqual(len(hits), 1)
        c.alerter.flush()
        self.assertNotIn("hunter", self.mails() + str(self.evidence()))

    def test_heartbeat_later_in_the_day(self):
        # Bug: if the router was off at that hour, there was none that day.
        c = self.ctx("[system]\nheartbeat_hour = 0\n")
        s = system.SystemCheck(c)
        s.run()
        s.run()
        self.assertEqual(self.mails().count("still alive"), 2)  # subject and body, once


class TestDaemon(unittest.TestCase):
    def test_starts_with_only_what_install_sh_installs(self):
        # Bug: email needs urllib, which OpenWrt ships in its own package and
        # python3-email doesn't depend on. The daemon didn't start.
        with open(os.path.join(ROOT, "install.sh")) as f:
            installed = set(re.findall(r"python3-(\w+)", f.read()))
        separate = {"email": "email", "urllib": "urllib", "sqlite3": "sqlite3", "_sqlite3": "sqlite3",
                    "logging": "logging", "asyncio": "asyncio", "ctypes": "ctypes", "_ctypes": "ctypes",
                    "decimal": "decimal", "_decimal": "decimal", "xml": "xml", "pyexpat": "xml",
                    "multiprocessing": "multiprocessing", "_ssl": "openssl", "_hashlib": "openssl",
                    "lzma": "lzma", "_lzma": "lzma", "unittest": "unittest", "distutils": "distutils",
                    "unicodedata": "codecs", "cgi": "cgi", "dbm": "dbm", "pydoc": "pydoc"}
        code = (
            "import sys, runpy\n"
            "missing = %r\n"
            "class Block:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name in missing: raise ModuleNotFoundError(name)\n"
            "for m in missing: sys.modules.pop(m, None)\n"
            "sys.meta_path.insert(0, Block())\n"
            "sys.argv = ['x', '--list']\n"
            "runpy.run_path(%r, run_name='__main__')\n"
        ) % ({m for m, p in separate.items() if p not in installed}, os.path.join(ROOT, "openwrtmonitord.py"))
        r = subprocess.run([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr.decode()[-500:])

    def test_failing_check_is_reported_once(self):
        sys.argv, old = ["x"], sys.argv
        try:
            import openwrtmonitord as daemon
        finally:
            sys.argv = old
        c = Ctx()

        class Bad:
            name, ctx = "bad", c

            def run(self):
                raise ValueError("boom")

        b = Bad()
        daemon.run_check(b)
        daemon.run_check(b)
        self.assertEqual(titles(c), ["The 'bad' check is failing"])

    def test_no_bytecode_written(self):
        with open(os.path.join(ROOT, "openwrtmonitord.py")) as f:
            src = f.read()
        self.assertLess(src.index("dont_write_bytecode"), src.index("import argparse"))


if __name__ == "__main__":
    unittest.main()
