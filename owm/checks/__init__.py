"""
Common base for the checks, plus the registry.

Each check is a class with:
  name              its section in the config file
  default_interval  seconds between runs
  defaults          dict with the defaults for its section
  run()             one pass; raises alerts with self.alert()

Two kinds of detection:
  - absolute: something that should never be there (a process in /tmp, a
    known IoC). Always alerts, with in-memory deduplication.
  - baseline: learn what's there the first time, then alert on changes.
    The baseline goes to the database and is only rewritten when it changes.
"""

import time

from ..core import log, clean_line


class Check:
    name = "check"
    desc = ""
    default_interval = 60
    defaults = {}

    def __init__(self, ctx):
        self.ctx = ctx
        self.cfg = ctx.cfg
        self.state = ctx.state
        self.interval = max(5, self.cfg.getint(self.name, "interval", self.default_interval))
        self._seen = set()  # in-memory dedup for absolute detections
        self.learned = []   # what the last baseline() learned without alerting

    # Access to this check's own config section, with its defaults.
    def opt(self, key):
        return self.cfg.get(self.name, key, self.defaults.get(key, ""))

    def opt_list(self, key):
        d = self.defaults.get(key, "")
        return self.cfg.getlist(self.name, key, d.split() if isinstance(d, str) else d)

    def opt_lines(self, key):
        d = self.defaults.get(key, "")
        return self.cfg.getlines(self.name, key, d.splitlines() if isinstance(d, str) else d)

    def opt_int(self, key):
        return self.cfg.getint(self.name, key, int(self.defaults.get(key, 0)))

    def opt_bool(self, key):
        d = str(self.defaults.get(key, "")).strip().lower() in ("1", "yes", "true", "on")
        return self.cfg.getbool(self.name, key, d)

    def alert(self, severity, title, details="", **kw):
        self.ctx.alerter.alert(self.name, severity, title, details, **kw)

    def once(self, key):
        """True the first time 'key' is seen in this process."""
        if key in self._seen:
            return False
        if len(self._seen) > 20000:  # someone generating endless keys: don't grow forever
            self._seen.clear()
        self._seen.add(key)
        return True

    def baseline(self, key, current, scope=None):
        """
        Compare 'current' (a dict) with the stored baseline.
        First time: store it and return None (silent learning).
        After that: return (added, removed, changed) as lists of keys and
        store the new snapshot.

        scope: whatever decides what gets watched (patterns, ignore lists).
        When it changes, after an upgrade or an edit of the configuration,
        what appears or disappears is down to that, so it's learned and
        listed in a single notice instead of alerting on each item. Items
        that were already watched and changed still alert.
        """
        k = "%s.%s" % (self.name, key)
        self.learned = []
        new_scope = scope is not None and self.state.set(k + ".scope", scope)
        if not self.state.has(k):
            self.state.set(k, current)
            log("%s: baseline learned (%d items)" % (self.name, len(current)))
            return None
        old = self.state.get(k, {})
        added = sorted(set(current) - set(old))
        removed = sorted(set(old) - set(current))
        changed = sorted(x for x in set(current) & set(old) if current[x] != old[x])
        if added or removed or changed:
            self.state.set(k, current)
        if new_scope and (added or removed):
            self.learned = added
            self.alert("info", "%s: what's watched has changed" % self.name,
                       "The configuration or the version of the monitor changed, so these were learned "
                       "without checking them. Have a look if you didn't expect it.\n\nNow watched (%d):\n%s"
                       "\n\nNo longer watched (%d):\n%s" % (
                           len(added), "\n".join(clean_line(x) for x in added[:100]) or "-",
                           len(removed), "\n".join(clean_line(x) for x in removed[:100]) or "-"))
            added, removed = [], []
        return added, removed, changed

    def grow(self, key, items):
        """
        Grow-only baseline (ports, executables...). Returns the new items;
        None the first time. Avoids alerting every time something we already
        know comes and goes.
        """
        k = "%s.%s" % (self.name, key)
        items = set(items)
        if not self.state.has(k):
            self.state.set(k, sorted(items))
            self.state.set(k + ".since", int(time.time()))
            log("%s: baseline learned (%d items)" % (self.name, len(items)))
            return None
        old = set(self.state.get(k, []))
        new = sorted(items - old)
        if new:
            self.state.set(k, sorted(old | items))
            # During the first learn_hours, new items are learned silently:
            # on day one legit binaries and ports show up that are only used
            # now and then (firmware cron jobs, on-demand kernel modules...).
            learn = self.opt_int("learn_hours") * 3600
            age = time.time() - self.state.get(k + ".since", 0)
            # A negative age means the clock was ahead when learning started.
            # Taking that as "still learning" would mean learning forever.
            if learn and 0 <= age < learn:
                log("%s: learning %s" % (self.name, ", ".join(new)[:300]))
                return []
        return new

    def run(self):
        raise NotImplementedError

    def close(self):
        """Called when the daemon stops (child processes, etc.)."""


def all_checks():
    """Check classes, in the order they run."""
    from . import (arp, dns, firewall, integrity, ioc, logs, mounts, net, procs, remote,
                   system, tmpfs, users, vpn)
    return [
        system.SystemCheck, ioc.IocCheck, procs.ProcsCheck, tmpfs.TmpfsCheck,
        integrity.RomCheck, integrity.FilesCheck, users.UsersCheck,
        integrity.UciCheck, integrity.OverlayCheck, mounts.MountsCheck,
        remote.RemoteCheck, net.ListenCheck, net.OutboundCheck, net.ConntrackCheck,
        firewall.FirewallCheck, dns.DnsCheck,
        vpn.WireguardCheck, vpn.OpenvpnCheck, logs.LogsCheck, arp.ArpCheck,
    ]


__all__ = ["Check", "all_checks", "clean_line"]
