"""
system: overall state of the router and of the monitor itself.

  - reboot detected (boot_id changes)
  - firmware version changed
  - new kernel modules
  - packages installed or removed
  - integrity of the monitor itself (its files change while it runs)
  - daily heartbeat: a "still alive" email at the configured hour. If it
    stops arriving, the router or the monitor is down, or someone stopped them.
"""

import os
import sys
import time

from . import Check
from ..core import read_text, sha256_file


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
    return " ".join(parts)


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
        files += [os.path.join(dp, f) for f in fns if f.endswith(".py")]
    files.append(os.path.abspath(sys.argv[0]))
    return sorted(set(files))


class SystemCheck(Check):
    name = "system"
    desc = "reboots, firmware, modules, packages, self-integrity, heartbeat"
    default_interval = 300
    defaults = {
        "heartbeat_hour": "9",
        "heartbeat": "yes",
        "learn_hours": "24",        # kernel modules loaded on demand
        "alerts_keep_days": "180",  # already-notified alerts kept in the database
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        # The monitor's code and config: if they change while the daemon runs,
        # either it was you or someone is trying to disable it.
        files = own_files()
        if self.cfg.path:
            files.append(os.path.abspath(self.cfg.path))
        self.own = {f: sha256_file(f) for f in files}

    def run(self):
        # Reboot
        try:
            boot = read_text("/proc/sys/kernel/random/boot_id", 64).strip()
            up = float(read_text("/proc/uptime", 64).split()[0])
        except (OSError, ValueError):
            boot, up = "", 0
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
            mods = [l.split()[0] for l in read_text("/proc/modules").splitlines() if l.strip()]
        except OSError:
            mods = []
        new = self.grow("modules", mods)
        for m in new or ():
            self.alert("high", "New kernel module: %s" % m, "Loaded: %s" % m,
                       files=[("/proc/modules", "proc_modules")])
        # Packages
        d = self.baseline("packages", packages())
        if d and any(d):
            added, removed, changed = d
            self.alert("medium", "Packages changed: +%d -%d ~%d" % (len(added), len(removed), len(changed)),
                       "Installed: %s\nRemoved: %s\nUpgraded: %s" % (
                           " ".join(added) or "-", " ".join(removed) or "-", " ".join(changed) or "-"))
        # Integrity of the monitor itself
        for f, h in self.own.items():
            now = sha256_file(f)
            if now != h and self.once(("self", f, now)):
                self.alert("critical", "Monitor files modified: %s" % f,
                           "sha256 at startup: %s\nsha256 now: %s" % (h, now), files=[f])
        # Daily heartbeat
        if self.opt_bool("heartbeat"):
            today = time.strftime("%Y-%m-%d")
            if time.localtime().tm_hour == self.opt_int("heartbeat_hour") and \
                    self.state.get("system.heartbeat") != today:
                n = self.state.execute(
                    "SELECT COUNT(*) FROM alerts WHERE ts >= datetime('now','localtime','-1 day')"
                    " AND check_name <> 'system'").fetchone()[0]
                # Only marked as sent if it actually went out: if msmtp fails,
                # it's retried on the next pass within the same hour.
                if self.ctx.alerter.send_now(
                        "still alive", "Uptime: %d h\nFirmware: %s\nAlerts in the last 24 h: %d\n" % (
                            up // 3600, fw, n)):
                    self.state.set("system.heartbeat", today)
        # Daily pruning of old, already-notified alerts
        today = time.strftime("%Y-%m-%d")
        if self.state.get("system.pruned") != today:
            self.state.set("system.pruned", today)
            self.state.execute(
                "DELETE FROM alerts WHERE notified = 1 AND ts < datetime('now','localtime',?)",
                ("-%d days" % self.opt_int("alerts_keep_days"),))
