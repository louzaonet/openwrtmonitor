#!/usr/bin/env python3
"""
openwrtmonitor tests that don't need a router.

    python3 -m unittest discover -s tests -v

Each test covers a specific bug found in a review. What was added in 0.3.0 is
in test_030.py.
"""

import os
import subprocess
import sys

sys.dont_write_bytecode = True

import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from owm.core import Alerter, Config, State, clean_text, read_bytes, sha256_file  # noqa: E402
from owm.checks import Check  # noqa: E402
from owm.checks.logs import LogsCheck  # noqa: E402
from owm.checks.net import listening  # noqa: E402
from owm.checks.tmpfs import TmpfsCheck, classify  # noqa: E402
from owm.checks.vpn import WireguardCheck, parse_wg_dump  # noqa: E402

DAEMON = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "openwrtmonitord.py")


class FakeAlerter:
    def __init__(self):
        self.alerts = []

    def alert(self, check, severity, title, details="", **kw):
        self.alerts.append((check, severity, title, details))


class Ctx:
    def __init__(self, conf_text="", scan=True):
        fd, path = tempfile.mkstemp(suffix=".conf")
        with os.fdopen(fd, "w") as f:
            f.write(conf_text)
        self.cfg = Config(path)
        self.state = State(":memory:")
        self.alerter = FakeAlerter()
        self.scan = scan


def titles(ctx):
    return [a[2] for a in ctx.alerter.alerts]


class TestSafeReads(unittest.TestCase):
    def test_fifo_does_not_block(self):
        # Bug: open() on a FIFO with no writer hung the daemon forever.
        d = tempfile.mkdtemp()
        fifo = os.path.join(d, "f")
        os.mkfifo(fifo)
        done = []

        def target():
            try:
                read_bytes(fifo, 4)
            except OSError:
                done.append("oserror")
            done.append(sha256_file(fifo))

        t = threading.Thread(target=target, daemon=True)
        t.start()
        t.join(3)
        self.assertFalse(t.is_alive(), "reading a FIFO blocked")
        self.assertEqual(done, ["oserror", None])

    def test_classify_fifo_and_symlink(self):
        d = tempfile.mkdtemp()
        fifo = os.path.join(d, "f")
        os.mkfifo(fifo)
        self.assertEqual(classify(fifo, os.lstat(fifo)), "fifo")
        target = os.path.join(d, "real.sh")
        with open(target, "w") as f:
            f.write("#!/bin/sh\n")
        link = os.path.join(d, "link")
        os.symlink(target, link)
        # A symlink to a script isn't classified (and isn't followed when reading).
        self.assertIsNone(classify(link, os.lstat(link)))
        with self.assertRaises(OSError):
            read_bytes(link, 4, follow=False)

    def test_bidi_stripped(self):
        self.assertNotIn("\u202e", clean_text("abc\u202edef"))
        self.assertNotIn("\u200b", clean_text("a\u200bb"))


class TestOptBool(unittest.TestCase):
    def test_default_no_is_false(self):
        # Bug: bool("no") == True.
        class C(Check):
            name = "x"
            defaults = {"flag": "no", "flag2": "yes"}

            def run(self):
                pass
        c = C(Ctx())
        self.assertFalse(c.opt_bool("flag"))
        self.assertTrue(c.opt_bool("flag2"))


class TestGrowLearning(unittest.TestCase):
    def test_learning_window(self):
        class C(Check):
            name = "x"
            defaults = {"learn_hours": "1"}

            def run(self):
                pass
        c = C(Ctx())
        self.assertIsNone(c.grow("k", ["a"]))
        self.assertEqual(c.grow("k", ["a", "b"]), [])      # inside the window: learns
        c.state.set("x.k.since", int(time.time()) - 7200)  # window over
        self.assertEqual(c.grow("k", ["a", "b", "c"]), ["c"])
        self.assertEqual(c.grow("k", ["a"]), [])           # known items don't alert again


class TestWireguard(unittest.TestCase):
    def dump(self, hs1, peers=("PEER1PUB=",)):
        lines = ["wgserver\tPRIVKEY\tPUB\t51820\toff"]
        for p in peers:
            lines.append("wgserver\t%s\t(none)\t1.2.3.4:5\t10.1.0.2/32\t%d\t0\t0\toff" % (p, hs1))
        return "\n".join(lines)

    def test_private_key_never_parsed(self):
        peers = parse_wg_dump(self.dump(0))
        self.assertNotIn("PRIVKEY", repr(peers))

    def test_names_with_base64_padding(self):
        # Bug: "key=name" with the key ending in '=' was split wrong.
        key = "uq3Sk75zfdTttKue/mCDCYj1x2KtBz3YvCD8KKkYy1k="
        ctx = Ctx("[wireguard]\nnames = %s=phone\n" % key)
        wg = WireguardCheck(ctx)
        self.assertEqual(wg.names, {key: "phone"})
        self.assertIn("phone", wg.label("wgserver", key, "10.1.0.2/32"))

    def test_idle_peer_does_not_realert(self):
        # Bug: with a 180 s window, an idle phone "reconnected" every time.
        ctx = Ctx()
        wg = WireguardCheck(ctx)
        now = int(time.time())
        out = {"v": self.dump(now - 60)}
        vpn = sys.modules["owm.checks.vpn"]
        real_run = vpn.run
        vpn.run = lambda cmd, **kw: out["v"]
        try:
            wg.run()                          # first pass: no alerts
            out["v"] = self.dump(now - 400)   # 400 s without handshake: same session
            wg.run()
            out["v"] = self.dump(now)         # traffic again
            wg.run()
            self.assertEqual(titles(ctx), [])
            out["v"] = self.dump(now - 2000)  # 33 min of silence: session closed
            wg.run()
            out["v"] = self.dump(int(time.time()))
            wg.run()
            self.assertEqual(len(titles(ctx)), 1)
            self.assertIn("WireGuard connection", titles(ctx)[0])
        finally:
            vpn.run = real_run


class TestLogs(unittest.TestCase):
    def setUp(self):
        self.TS = time.strftime("%a %b %e %H:%M:%S %Y")

    def check(self, conf=""):
        ctx = Ctx("[logs]\n" + conf)
        return ctx, LogsCheck(ctx)

    def feed(self, lc, line, spawned=None, read_at=None):
        now = time.time()
        lc.q.put((line, spawned or now - 60, read_at or now))
        lc.run()

    def test_username_cannot_hide_alert(self):
        # Bug: any line containing "openwrtmonitor" was ignored.
        ctx, lc = self.check()
        self.feed(lc, "%s authpriv.notice dropbear[9]: Password auth succeeded for 'openwrtmonitor' from 203.0.113.5:22" % self.TS)
        self.assertEqual(len(ctx.alerter.alerts), 1)

    def test_own_lines_skipped(self):
        ctx, lc = self.check()
        self.feed(lc, "%s daemon.info openwrtmonitord[77]: ALERT high logs: Successful SSH login: root" % self.TS)
        self.assertEqual(ctx.alerter.alerts, [])

    def test_spoofed_ip_in_username(self):
        # Bug: the username "x' from 192.168.8.5" set that IP and fell inside trusted_nets.
        ctx, lc = self.check("trusted_nets = 192.168.8.0/24\n")
        self.feed(lc, "%s authpriv.notice dropbear[9]: Password auth succeeded for "
                      "'x' from 192.168.8.5:1' from 203.0.113.5:4444" % self.TS)
        self.assertEqual(len(ctx.alerter.alerts), 1)
        self.assertIn("203.0.113.5", ctx.alerter.alerts[0][2])
        self.feed(lc, "%s authpriv.notice dropbear[9]: Pubkey auth succeeded for 'root' from 192.168.8.20:5000" % self.TS)
        self.assertEqual(len(ctx.alerter.alerts), 1)  # trusted network: no alert

    def test_dump_after_logread_restart(self):
        # Bug: when logread was restarted, its buffer dump alerted again.
        ctx, lc = self.check()
        spawned = time.time()
        old = time.strftime("%a %b %e %H:%M:%S %Y", time.localtime(spawned - 300))
        self.feed(lc, "%s authpriv.notice dropbear[9]: Password auth succeeded for 'root' from 203.0.113.5:22" % old,
                  spawned=spawned, read_at=spawned + 0.1)
        self.assertEqual(ctx.alerter.alerts, [])
        # After the dump window the date doesn't matter (NTP setting the clock back).
        self.feed(lc, "%s authpriv.notice dropbear[9]: Password auth succeeded for 'root' from 203.0.113.5:22" % old,
                  spawned=spawned, read_at=spawned + 30)
        self.assertEqual(len(ctx.alerter.alerts), 1)

    def test_bruteforce_ip_from_end(self):
        ctx, lc = self.check("ssh_fail_threshold = 3\n")
        for _ in range(3):
            self.feed(lc, "%s authpriv.warn dropbear[9]: Bad password attempt for 'a 1.1.1.1:2' from 198.51.100.7:4000" % self.TS)
        self.assertEqual(len(ctx.alerter.alerts), 1)
        self.assertIn("198.51.100.7", ctx.alerter.alerts[0][2])

    def test_openvpn_rule(self):
        ctx, lc = self.check()
        self.feed(lc, "%s daemon.notice openvpn(server)[3]: 5.6.7.8:1194 Peer Connection Initiated with [AF_INET]5.6.7.8:1194" % self.TS)
        self.assertEqual(len(ctx.alerter.alerts), 1)
        self.assertIn("5.6.7.8", ctx.alerter.alerts[0][2])


class TestTmpfs(unittest.TestCase):
    def test_growing_hidden_file_alerts_once(self):
        d = tempfile.mkdtemp()
        ctx = Ctx("[tmpfs]\npaths = %s\nallow =\n" % d)
        t = TmpfsCheck(ctx)
        p = os.path.join(d, ".log")
        for i in range(4):
            with open(p, "a") as f:
                f.write("line %d\n" % i)
            t.run()
        self.assertEqual(len(titles(ctx)), 1)

    def test_budget_exceeded_alerts(self):
        d = tempfile.mkdtemp()
        for i in range(30):
            open(os.path.join(d, "f%d" % i), "w").close()
        ctx = Ctx("[tmpfs]\npaths = %s\nmax_entries = 10\n" % d)
        TmpfsCheck(ctx).run()
        self.assertTrue(any("Too many entries" in t for t in titles(ctx)))

    def test_same_dir_not_walked_twice(self):
        d = tempfile.mkdtemp()
        sub = os.path.join(d, "shm")
        os.mkdir(sub)
        link = os.path.join(tempfile.mkdtemp(), "shm")
        os.symlink(sub, link)  # like /dev/shm -> /tmp/shm
        os.mkfifo(os.path.join(sub, "f"))
        ctx = Ctx("[tmpfs]\npaths = %s %s\n" % (d, link))
        TmpfsCheck(ctx).run()
        self.assertEqual(len(titles(ctx)), 1)


class TestListen(unittest.TestCase):
    def test_kernel_udp_in_ephemeral_range(self):
        # Bug: all UDP >= 32768 was dropped, WireGuard included.
        d = tempfile.mkdtemp()
        hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        # 51821 = 0xCA6D (kernel, inode 0) and 40000 = 0x9C40 (process, inode 1234)
        rows = ("   1: 00000000:CA6D 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 2 0000 0\n"
                "   2: 00000000:9C40 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1234 2 0000 0\n"
                "   3: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 99 2 0000 0\n")
        with open(os.path.join(d, "udp"), "w") as f:
            f.write(hdr + rows)
        keys = set(listening(d))
        self.assertIn("udp/any:51821", keys)
        self.assertIn("udp/any:53", keys)
        self.assertNotIn("udp/any:40000", keys)


class TestMailBackoff(unittest.TestCase):
    def test_failing_msmtp_does_not_retry_every_tick(self):
        d = tempfile.mkdtemp()
        calls = os.path.join(d, "calls")
        msmtp = os.path.join(d, "msmtp")
        with open(msmtp, "w") as f:
            f.write("#!/bin/sh\necho x >> %s\nexit 1\n" % calls)
        os.chmod(msmtp, 0o755)
        old = os.environ["PATH"]
        os.environ["PATH"] = d + ":" + old
        try:
            fd, conf = tempfile.mkstemp()
            with os.fdopen(fd, "w") as f:
                f.write("[general]\nmail_to = a@b.c\nevidence = no\n")
            cfg = Config(conf)
            al = Alerter(cfg, State(":memory:"))
            al.alert("t", "high", "something", evidence=False)
            for _ in range(5):
                al.flush()
            with open(calls) as f:
                self.assertEqual(len(f.read().split()), 1)
            self.assertGreater(al._retry_at, time.monotonic())
        finally:
            os.environ["PATH"] = old


class TestDaemon(unittest.TestCase):
    def test_scan_writes_nothing(self):
        root = tempfile.mkdtemp()
        snap = os.path.join(root, "snap")
        watched = os.path.join(root, "rc.local")
        with open(watched, "w") as f:
            f.write("exit 0\n")
        conf = os.path.join(root, "c.conf")
        with open(conf, "w") as f:
            f.write("[general]\nsnapshot_dir = %s\nevidence_dir = %s/ev\n"
                    "[files]\nwatch = %s\n[uci]\ndir = %s\n[logs]\nenabled = no\n" % (snap, root, watched, root))
        subprocess.run([sys.executable, DAEMON, "-c", conf, "--scan"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=120)
        self.assertFalse(os.path.exists(snap), "--scan wrote snapshots")
        self.assertFalse(os.path.exists(os.path.join(root, "ev")))

    def test_placeholder_mail_to_refused(self):
        d = tempfile.mkdtemp()
        conf = os.path.join(d, "c.conf")
        with open(conf, "w") as f:
            f.write("[general]\nmail_to = you@example.com\n")
        r = subprocess.run([sys.executable, DAEMON, "-c", conf], stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
