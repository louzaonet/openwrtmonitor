"""
system: overall state of the router and of the monitor itself.

  - the monitor starting, and whether it had stopped properly the last time
  - a first run, or a baseline learned again because the database is gone
  - reboot detected (boot_id changes)
  - firmware version changed
  - new kernel modules
  - packages installed or removed
  - integrity of the monitor itself, of its settings and of msmtp's (whoever
    changes msmtp's settings decides where the alerts go), also while it's
    stopped
  - disk almost full, or a database that can't be written
  - daily heartbeat: a "still alive" email at the configured hour. If it
    stops arriving, the router or the monitor is down, or someone stopped them.
"""

import os
import sys
import time

from . import Check
from ..core import VERSION, clean_line, is_secret, log, read_text, sha256_file, which


def firmware():
    parts = []
    for p in ("/etc/glversion", "/etc/openwrt_version"):
        try:
            parts.append(read_text(p, 256).strip())
        except OSError:
            pass
    try:
        for line in read_text("/etc/openwrt_release", 4096).splitlines():
            if line.startswith(("DISTRIB_REVISION", "DISTRIB_RELEASE")):
                parts.append(line.split("=", 1)[1].strip("'\""))
    except OSError:
        pass
    return clean_line(" ".join(parts))


def packages(path="/usr/lib/opkg/status"):
    out, name = {}, None
    try:
        text = read_text(path, 16 << 20)
    except OSError:
        return out
    for line in text.splitlines():
        if line.startswith("Package: "):
            name = line[9:].strip()
        elif line.startswith("Version: ") and name:
            out[name] = line[9:].strip()
    return out


def own_files():
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    files = []
    for dp, _, fns in os.walk(base):
        files += [os.path.join(dp, f) for f in fns]
    files.append(os.path.abspath(sys.argv[0]))
    return files


class SystemCheck(Check):
    name = "system"
    desc = "start-up, reboots, firmware, modules, packages, itself, disk, heartbeat"
    default_interval = 300
    defaults = {
        "heartbeat_hour": "9",
        "heartbeat": "yes",
        "learn_hours": "24",        # kernel modules loaded on demand
        "alerts_keep_days": "180",  # already-notified alerts kept in the database
        "disk_percent": "90",       # warn when the disk holding the database is this full
        "own_extra": "/etc/msmtprc /root/.msmtprc /etc/init.d/openwrtmonitor",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        files = own_files() + self.opt_list("own_extra")
        if self.cfg.path:
            files.append(os.path.abspath(self.cfg.path))
        msmtp = which("msmtp")
        if msmtp:
            files.append(msmtp)
        self.files = sorted(set(files))
        self.started = False

    def own(self):
        # None (missing) counts too: a file that shows up later is a change.
        return {f: sha256_file(f) for f in self.files}

    def startup(self, boot):
        """What had happened before this start. Runs once, on the first pass."""
        prev = self.state.get("system.run")
        self.state.set("system.run", {"boot": boot, "clean": False})
        if self.state.recovered:
            self.alert("high", "The monitor's database was damaged",
                       "Moved to %s. Everything is being learned again from scratch, so whatever is on the "
                       "router right now will count as normal." % self.state.recovered)
        if prev is None:
            fresh = not self.state.has("system.packages")
            self.alert("info" if not fresh else "medium",
                       "Monitor started for the first time" if fresh else "Monitor started: version %s" % VERSION,
                       "Learning what's normal on this router. If you haven't just installed it, someone has "
                       "deleted its database to make it forget.\nFirmware: %s" % firmware() if fresh else
                       "Firmware: %s" % firmware())
        elif prev.get("boot") == boot and not prev.get("clean"):
            self.alert("high", "The monitor was killed and has started again",
                       "It didn't stop properly and the router hasn't rebooted: it crashed, ran out of memory, "
                       "or someone killed it. Whatever happened in between wasn't seen as it happened.")
        elif prev.get("boot") == boot:
            self.alert("info", "Monitor started", "Version %s. Firmware: %s" % (VERSION, firmware()))

    def itself(self):
        now, known = self.own(), self.state.get("system.own")
        if known is not None:
            # Files that weren't watched before (a new version adds some) aren't a change.
            diff = sorted(f for f in now if f in known and known[f] != now[f])
            if diff:
                self.alert("critical", "Monitor files modified%s: %s%s" % (
                    " while it was stopped" if not self.started else "", diff[0],
                    " and %d more" % (len(diff) - 1) if len(diff) > 1 else ""),
                    "The monitor's own code or settings, or the mail settings. Expected if you've just "
                    "upgraded or edited them.\n\n" + "\n".join(
                        # A hash of a file with a password in it can be used to guess the password.
                        f if is_secret(f) else "%s\n  before: %s\n  now:    %s" % (f, known[f], now[f])
                        for f in diff[:40]),
                    files=[f for f in diff[:10] if now[f]])
        self.state.set("system.own", now)

    def close(self):
        prev = self.state.get("system.run")
        if prev:
            self.state.set("system.run", dict(prev, clean=True))

    def run(self):
        try:
            boot = read_text("/proc/sys/kernel/random/boot_id", 64).strip()
            up = float(read_text("/proc/uptime", 64).split()[0])
        except (OSError, ValueError, IndexError):
            boot, up = "", 0
        if not self.started and not self.ctx.scan:
            self.startup(boot)
        self.itself()
        self.started = True
        # Reboot
        prev = self.state.get("system.boot_id")
        if boot and boot != prev:
            self.state.set("system.boot_id", boot)
            if prev:
                self.alert("info", "Router rebooted (uptime %d min)" % (up // 60),
                           "Firmware: %s" % firmware())
        # Firmware
        fw = firmware()
        old = self.state.get("system.firmware")
        if fw and fw != old:
            self.state.set("system.firmware", fw)
            if old:
                self.alert("high", "Firmware version changed", "Before: %s\nNow: %s" % (old, fw))
        # Kernel modules
        try:
            mods = [line.split()[0] for line in read_text("/proc/modules").splitlines() if line.strip()]
        except OSError:
            mods = []
        for m in self.grow("modules", mods) or ():
            self.alert("high", "New kernel module: %s" % m, "Loaded: %s" % m)
        # Packages
        d = self.baseline("packages", packages())
        if d and any(d):
            added, removed, changed = d
            self.alert("medium", "Packages changed: +%d -%d ~%d" % (len(added), len(removed), len(changed)),
                       "Installed: %s\nRemoved: %s\nUpgraded: %s" % (
                           " ".join(added) or "-", " ".join(removed) or "-", " ".join(changed) or "-"))
        self.disk()
        self.daily(up, fw)

    def disk(self):
        if self.state.broken and self.once("db"):
            self.alert("high", "The monitor can't write to its database",
                       "Error: %s\nIt keeps watching and sending email from memory, but if it restarts it will "
                       "have forgotten what changed since then." % clean_line(self.state.broken))
        if self.state.path == ":memory:":
            return
        try:
            st = os.statvfs(os.path.dirname(os.path.abspath(self.state.path)))
        except OSError:
            return
        used = 100 - st.f_bavail * 100 // max(st.f_blocks, 1)
        if used >= self.opt_int("disk_percent"):
            if self.once("disk"):
                self.alert("medium", "Disk almost full: %d%%" % used,
                           "When it fills up there's no room for evidence. If nothing explains it, someone "
                           "may be filling it on purpose.")
        elif used < self.opt_int("disk_percent") - 5:
            self._seen.discard("disk")

    def daily(self, up, fw):
        today = time.strftime("%Y-%m-%d")
        if self.opt_bool("heartbeat") and self.state.get("system.heartbeat") != today and \
                time.localtime().tm_hour >= self.opt_int("heartbeat_hour"):
            n = self.state.execute(
                "SELECT COUNT(*) FROM alerts WHERE ts >= datetime('now','localtime','-1 day')"
                " AND check_name <> 'system'").fetchone()[0]
            # Only marked as sent if it actually went out: if msmtp fails, or
            # the router was off at that hour, it goes out later in the day.
            if self.ctx.alerter.send_now(
                    "still alive", "Uptime: %d h\nFirmware: %s\nAlerts in the last 24 h: %d\n" % (
                        up // 3600, fw, n), timeout=30):
                self.state.set("system.heartbeat", today)
        # Daily pruning of old, already-notified alerts
        if self.state.get("system.pruned") != today:
            self.state.set("system.pruned", today)
            self.state.execute(
                "DELETE FROM alerts WHERE notified = 1 AND ts < datetime('now','localtime',?)",
                ("-%d days" % self.opt_int("alerts_keep_days"),))
            log("%s: old alerts pruned" % self.name)
