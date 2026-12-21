"""
The router's own network.

  listen     new listening ports (TCP and UDP, IPv4 and IPv6), read from
             /proc/net/*. A bind shell or an extra dropbear shows up here.
             Grow-only baseline.
  conntrack  connections (inbound or outbound) involving an IP from the
             [ioc] ips list. In November 2026 reverse shells to
             170.39.226.219 showed up on affected routers; GL.iNet later said
             those were its own investigation connections. The range ships
             as an IoC anyway: a router talking to it is worth knowing about.
"""

import ipaddress
import os
import re

from . import Check
from .ioc import DEFAULT_IPS, ioc_list
from ..core import log, read_text, run

TCP_LISTEN = "0A"
UDP_UNCONN = "07"
# Linux ephemeral range. A process's UDP socket in this range is usually a
# client (resolver, NTP), not a service. Kernel UDP sockets (inode 0:
# WireGuard, VXLAN...) always count, whatever their port.
EPHEMERAL = (32768, 60999)


def hex_addr(h):
    """'0100007F:0016' -> ('127.0.0.1', 22). Handles IPv4 and IPv6 from /proc/net."""
    addr, port = h.split(":")
    b = bytes.fromhex(addr)
    if len(b) == 4:
        ip = ipaddress.IPv4Address(b[::-1])
    else:
        # IPv6 in /proc comes as 4-byte groups in host byte order (little endian).
        ip = ipaddress.IPv6Address(b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4)))
    return str(ip), int(port, 16)


def scope(ip):
    a = ipaddress.ip_address(ip)
    if a.is_unspecified:
        return "any"
    if a.is_loopback:
        return "lo"
    if getattr(a, "ipv4_mapped", None):
        return scope(str(a.ipv4_mapped))
    return "lan" if a.is_private or a.is_link_local else "pub"


def inode_owners():
    """{inode: 'pid/name'} by walking /proc/*/fd. Only when there's an alert."""
    owners = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            name = read_text("/proc/%s/comm" % d, 64).strip()
            for fd in os.listdir("/proc/%s/fd" % d):
                link = os.readlink("/proc/%s/fd/%s" % (d, fd))
                if link.startswith("socket:["):
                    owners[link[8:-1]] = "%s/%s" % (d, name)
        except OSError:
            continue
    return owners


def listening(base="/proc/net"):
    """Return {key: (proto, ip, port, inode)} with keys like 'tcp/any:22'."""
    out = {}
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            lines = read_text(os.path.join(base, proto)).splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if len(f) < 10:
                continue
            st = f[3]
            try:
                ip, port = hex_addr(f[1])
                _, rport = hex_addr(f[2])
            except ValueError:
                continue
            if proto.startswith("tcp") and st != TCP_LISTEN:
                continue
            if proto.startswith("udp"):
                if st != UDP_UNCONN or rport != 0:
                    continue
                if EPHEMERAL[0] <= port <= EPHEMERAL[1] and f[9] != "0":
                    continue
            key = "%s/%s:%d" % (proto.rstrip("6"), scope(ip), port)
            out[key] = (proto, ip, port, f[9])
    return out


class ListenCheck(Check):
    name = "listen"
    desc = "new listening ports"
    default_interval = 60
    defaults = {"proc_net": "/proc/net", "learn_hours": "1"}

    def run(self):
        cur = listening(self.opt("proc_net"))
        new = self.grow("ports", cur.keys())
        if not new:
            return
        owners = inode_owners()
        for k in new:
            proto, ip, port, inode = cur[k]
            who = owners.get(inode, "kernel or unknown")
            pid = who.split("/")[0]
            files = [("/proc/%s/exe" % pid, "proc_%s_exe" % pid),
                     ("/proc/%s/cmdline" % pid, "proc_%s_cmdline" % pid)] if pid.isdigit() else []
            sev = "critical" if scope(ip) in ("any", "pub") else "high"
            self.alert(sev, "New listening port: %s %s:%d (%s)" % (proto, ip, port, who),
                       "Protocol: %s\nAddress: %s\nPort: %d\nProcess: %s" % (proto, ip, port, who),
                       files=files)


CT_SRC_DST = re.compile(r"src=(\S+) dst=(\S+)(?: sport=(\d+) dport=(\d+))?")


class ConntrackCheck(Check):
    name = "conntrack"
    desc = "connections involving IoC IPs"
    default_interval = 30
    defaults = {"file": "/proc/net/nf_conntrack"}

    def __init__(self, ctx):
        super().__init__(ctx)
        self.nets = []
        for n in ioc_list(self.cfg, "ips", DEFAULT_IPS):
            try:
                self.nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                log("conntrack: invalid network %r" % n)

    def bad(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.nets)

    def run(self):
        if not self.nets:
            return
        try:
            text = read_text(self.opt("file"), 16 << 20)
        except OSError:
            # Without CONFIG_NF_CONNTRACK_PROCFS the file doesn't exist: use the conntrack tool.
            text = run(["conntrack", "-L"], maxbytes=16 << 20)
            if not text:
                return
        for line in text.splitlines():
            m = CT_SRC_DST.search(line)
            if not m:
                continue
            src, dst, sport, dport = m.groups()
            hit = dst if self.bad(dst) else src if self.bad(src) else None
            if hit and self.once((src, dst, dport)):
                self.alert("critical", "Connection with an IoC IP: %s -> %s:%s" % (src, dst, dport or "?"),
                           "conntrack entry:\n%s" % line.strip()[:500])
