"""
arp: new devices on the network (the original ARPMonitor, now a module).

Sources, both in RAM:
  - /proc/net/arp: the kernel ARP table. On OpenWrt `arp` is a function in
    /etc/profile, not a binary, so it doesn't exist under procd.
  - /tmp/dhcp.leases: dnsmasq leases. Catches devices that come and go
    between reads and provides the hostname (chosen by the client, so it
    gets sanitized).

Only writes to the database on a new MAC or an IP change.

Anyone on the LAN can make up as many MAC addresses as they like, so there
are limits: many new ones at once make a single alert, and past MAX_HOSTS
they're no longer stored.
"""

import os
import re
import sqlite3
import time

from . import Check
from ..core import (clean_host, clean_iface, clean_ip, clean_mac, log, now_str,
                    read_text, run)

BURST = 10          # more new devices than this in one pass make a single alert
MAX_HOSTS = 5000

LINE_RE = re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*?"
                     r"(?P<mac>(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})")


def parse_arp(text):
    """{mac: (ip, iface)} from /proc/net/arp or `arp -n`. Flags 0x0 = unresolved."""
    found = {}
    for line in text.splitlines():
        m = LINE_RE.search(line)
        if not m:
            continue
        mac, ip = clean_mac(m.group("mac")), clean_ip(m.group("ip"))
        if mac is None or ip is None or "incomplete" in line.lower():
            continue
        cols = line.split()
        if len(cols) >= 3 and cols[2] == "0x0":
            continue
        found[mac] = (ip, clean_iface(cols[-1]))
    return found


def parse_leases(text, now=None):
    """{mac: (ip, hostname)} from the dnsmasq format. Skips expired leases."""
    now = now or time.time()
    leases = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or not (parts[0].isascii() and parts[0].isdigit()):
            continue
        if int(parts[0]) != 0 and int(parts[0]) < now:
            continue
        mac, ip = clean_mac(parts[1]), clean_ip(parts[2])
        if mac and ip:
            leases[mac] = (ip, clean_host(parts[3]))
    return leases


class ArpCheck(Check):
    name = "arp"
    desc = "new devices on the network (ARP and DHCP)"
    default_interval = 30
    defaults = {
        "arp_file": "/proc/net/arp",
        "leases": "/tmp/dhcp.leases",
        "legacy_db": "/root/arpmonitor.db",  # old ARPMonitor database, imported once
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self._import_legacy()
        self.known = {m: ip for m, ip in self.state.execute("SELECT mac, ip FROM hosts")}
        self.learning = not self.known

    def _import_legacy(self):
        """If there's an old ARPMonitor database and the new one is empty, copy the hosts."""
        path = self.opt("legacy_db")
        if not path or not os.path.exists(path):
            return
        if self.state.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]:
            return
        try:
            old = sqlite3.connect(path)
            rows = old.execute("SELECT mac, ip, first_seen, last_seen FROM hosts").fetchall()
            old.close()
        except sqlite3.Error as e:
            log("arp: couldn't import %s: %s" % (path, e))
            return
        for mac, ip, first, last in rows:
            mac, ip = clean_mac(mac), clean_ip(ip)
            if mac and ip:
                self.state.execute(
                    "INSERT OR IGNORE INTO hosts (mac, ip, iface, hostname, first_seen,"
                    " last_seen, notified) VALUES (?,?,?,?,?,?,1)",
                    (mac, ip, "?", "", first or now_str(), last or now_str()))
        self.state.commit()
        log("arp: imported %d hosts from %s" % (len(rows), path))

    def collect(self):
        try:
            text = read_text(self.opt("arp_file"))
        except OSError:
            text = run(["arp", "-n"])
        arp = parse_arp(text)
        try:
            leases = parse_leases(read_text(self.opt("leases")))
        except OSError:
            leases = {}
        merged = {}
        for mac, (ip, iface) in arp.items():
            merged[mac] = (ip, iface, leases.get(mac, ("", ""))[1])
        for mac, (ip, host) in leases.items():
            merged.setdefault(mac, (ip, "dhcp", host))
        return merged

    def run(self):
        seen = self.collect()
        now, new = now_str(), []
        for mac, (ip, iface, host) in seen.items():
            if mac not in self.known:
                if len(self.known) >= MAX_HOSTS:
                    if self.once("full"):
                        self.alert("high", "Over %d devices seen: no longer tracking new ones" % MAX_HOSTS,
                                   "Someone may be making up MAC addresses on the network.")
                    break
                self.state.execute(
                    "INSERT OR IGNORE INTO hosts (mac, ip, iface, hostname, first_seen, last_seen, notified)"
                    " VALUES (?,?,?,?,?,?,1)", (mac, ip, iface, host, now, now))
                self.known[mac] = ip
                new.append((mac, ip, host, iface))
            elif self.known[mac] != ip:
                self.state.execute(
                    "UPDATE hosts SET ip = ?, iface = ?, last_seen = ?,"
                    " hostname = CASE WHEN ? <> '' THEN ? ELSE hostname END WHERE mac = ?",
                    (ip, iface, now, host, host, mac))
                self.known[mac] = ip
        if not self.learning and len(new) > BURST:
            self.alert("high", "%d new devices at once on the network" % len(new),
                       "Could be someone making up MAC addresses.\n\n" +
                       "\n".join("%s  %s  %s  %s" % (m, i, h or "-", f) for m, i, h, f in new[:100]))
        elif not self.learning:
            for mac, ip, host, iface in new:
                self.alert("medium", "New device on the network: %s%s" % (mac, " (%s)" % host if host else ""),
                           "MAC: %s\nIP: %s\nHostname: %s\nInterface: %s" % (
                               mac, ip, host or "(unknown)", iface))
        if seen and self.learning:
            log("arp: baseline learned (%d hosts)" % len(seen))
            self.learning = False
