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

import argparse
import configparser
import os
import signal
import sys
import time
import traceback

# The owm package is installed in /usr/lib/openwrtmonitor.
for p in (os.path.dirname(os.path.abspath(__file__)), "/usr/lib/openwrtmonitor"):
    if os.path.isdir(os.path.join(p, "owm")) and p not in sys.path:
        sys.path.insert(0, p)

from owm.core import VERSION, Alerter, Config, State, log, stop  # noqa: E402
from owm.checks import all_checks  # noqa: E402

TICK = 5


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
    return checks


def run_check(c):
    """A failing check is logged and doesn't affect the others."""
    try:
        c.run()
    except Exception:
        log("error in %s:\n%s" % (c.name, traceback.format_exc(limit=5)))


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
    except configparser.Error as e:
        print("error in %s: %s" % (args.config, e), file=sys.stderr)
        return 2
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

    db = cfg.get("general", "db", "/root/openwrtmonitor/openwrtmonitor.db")
    os.makedirs(os.path.dirname(db), mode=0o700, exist_ok=True)
    state = State(db)
    alerter = Alerter(cfg, state)

    if args.test_mail:
        ok = alerter.send_now("test email", "If you're reading this, msmtp works.")
        return 0 if ok else 1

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
