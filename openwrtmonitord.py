#!/usr/bin/env python3
"""
openwrtmonitord: compromise detection daemon for OpenWrt routers.

Copyright (C) 2026 Jorge Louzao Penalva
License: GNU AGPL v3. See LICENSE.

Usage:
  openwrtmonitord -c /etc/openwrtmonitor.conf          daemon (started by procd)
  openwrtmonitord -c /etc/openwrtmonitor.conf --scan   one pass, saves nothing
                                                       and sends no email
  openwrtmonitord -c ... --test-mail                   send a test email
  openwrtmonitord --list                               list the checks

Each check runs on its own interval. A 5 s loop decides which one is due.
Alerts from one cycle go out in a single email.
"""

import sys

# Before any import of ours: compiled copies would be written to the eMMC, and
# they'd be one more place where someone could leave altered code.
sys.dont_write_bytecode = True

import argparse  # noqa: E402
import configparser  # noqa: E402
import os  # noqa: E402
import signal  # noqa: E402
import time  # noqa: E402
import traceback  # noqa: E402

# The owm package is installed in /usr/lib/openwrtmonitor.
for p in (os.path.dirname(os.path.abspath(__file__)), "/usr/lib/openwrtmonitor"):
    if os.path.isdir(os.path.join(p, "owm")) and p not in sys.path:
        sys.path.insert(0, p)

from owm.core import VERSION, Alerter, Config, State, log, stop, tools  # noqa: E402
from owm.checks import all_checks  # noqa: E402

TICK = 5
LOCK = "/var/run/openwrtmonitor.lock"  # tmpfs


class Ctx:
    """What all checks share."""

    def __init__(self, cfg, state, alerter, scan=False):
        self.cfg, self.state, self.alerter, self.scan = cfg, state, alerter, scan


def build_checks(ctx):
    checks = []
    for cls in all_checks():
        if not ctx.cfg.getbool(cls.name, "enabled", True):
            log("check disabled: %s" % cls.name)
            continue
        try:
            checks.append(cls(ctx))
        except Exception as e:
            log("couldn't start %s: %s" % (cls.name, e))
            ctx.alerter.alert("system", "high", "The '%s' check couldn't start" % cls.name,
                              "Nothing is watching that right now.\n%s" % traceback.format_exc(limit=3),
                              evidence=False)
    return checks


def run_check(c):
    """
    A failing check doesn't affect the others. The first failure is mailed: a
    check that fails on every pass is a blind spot, and nobody reads syslog.
    """
    try:
        c.run()
    except Exception:
        err = traceback.format_exc(limit=5)
        log("error in %s:\n%s" % (c.name, err))
        if not getattr(c, "reported", False):
            c.reported = True
            c.ctx.alerter.alert("system", "medium", "The '%s' check is failing" % c.name,
                                "It may not be seeing what it should.\n%s" % err, evidence=False)


def only_one():
    """
    Lock so two daemons don't share the database and the baseline. Returns
    the open file (it must stay referenced), or None if there's one already.
    """
    try:
        import fcntl
        fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except (ImportError, OSError):
        return True  # no way to lock here: better to run than not to
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def main():
    ap = argparse.ArgumentParser(description="openwrtmonitor %s" % VERSION)
    ap.add_argument("-c", "--config", default="/etc/openwrtmonitor.conf")
    ap.add_argument("--scan", action="store_true",
                    help="one pass showing what would alert, no state and no email")
    ap.add_argument("--test-mail", action="store_true", help="send a test email and exit")
    ap.add_argument("--list", action="store_true", help="list the checks and exit")
    args = ap.parse_args()

    if args.list:
        for cls in all_checks():
            print("%-10s every %4ds  %s" % (cls.name, cls.default_interval, cls.desc))
        return 0

    try:
        cfg = Config(args.config if os.path.exists(args.config) else None)
    except (configparser.Error, OSError, UnicodeDecodeError) as e:
        print("error in %s: %s" % (args.config, e), file=sys.stderr)
        return 2
    os.umask(0o077)
    tools.trusted = set(cfg.getlist("general", "trusted_tools"))
    mail_to = cfg.get("general", "mail_to").strip()
    if not args.scan and mail_to in ("", "you@example.com"):
        print("set mail_to in [general] of %s" % args.config, file=sys.stderr)
        return 2

    if args.scan:
        # In-memory database: the baseline is learned and thrown away. Shows
        # absolute detections (tmpfs, processes, IoC, rom...). Useful to tune allowlists.
        state = State(":memory:")
        alerter = Alerter(cfg, state, dry_run=True)
        ctx = Ctx(cfg, state, alerter, scan=True)
        for c in build_checks(ctx):
            run_check(c)
        print("--scan finished")
        return 0

    if args.test_mail:
        ok = Alerter(cfg, State(":memory:")).send_now("test email", "If you're reading this, msmtp works.")
        print("sent to %s" % mail_to if ok else "couldn't send it: see the message above")
        return 0 if ok else 1

    lock = only_one()
    if lock is None:
        print("openwrtmonitord is already running", file=sys.stderr)
        return 1
    db = cfg.get("general", "db", "/root/openwrtmonitor/openwrtmonitor.db")
    try:
        os.makedirs(os.path.dirname(db), mode=0o700, exist_ok=True)
        state = State(db)
    except Exception as e:
        # Read-only or full disk. Watching without memory beats not watching.
        log("can't open %s: %s. Carrying on in memory" % (db, e))
        state = State(":memory:")
        state.broken = str(e)
    alerter = Alerter(cfg, state)

    def on_signal(signum, _frame):
        stop.set()
        on_signal.signum = signum
    on_signal.signum = None
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    ctx = Ctx(cfg, state, alerter)
    checks = build_checks(ctx)
    log("openwrtmonitor %s started: %s" % (VERSION, " ".join(c.name for c in checks)))
    alerter.flush()  # anything pending from before a restart

    next_run = {c.name: 0.0 for c in checks}
    while not stop.is_set():
        now = time.monotonic()
        for c in checks:
            if stop.is_set():
                break
            if now >= next_run[c.name]:
                run_check(c)
                next_run[c.name] = time.monotonic() + c.interval
        try:
            state.commit()  # one commit per cycle, only if something changed
            alerter.flush()
        except Exception:
            # Full eMMC or locked database: log it and keep watching, instead
            # of dying and burning through procd's respawn attempts.
            log("error saving state or sending:\n%s" % traceback.format_exc(limit=3))
        stop.wait(TICK)

    for c in checks:
        try:
            c.close()
        except Exception:
            pass
    # A stop is a security event: someone (or an upgrade) stopped the monitor.
    # Short timeout: procd kills the process after term_timeout (30 s in the init script).
    if cfg.getbool("general", "mail_on_stop", True):
        alerter.send_now("monitor stopped", "Got signal %s. If you didn't stop it, check the router."
                         % on_signal.signum, timeout=20)
    try:
        state.close()
    except Exception:
        pass
    log("openwrtmonitor stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
