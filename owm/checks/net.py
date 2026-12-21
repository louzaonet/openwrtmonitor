"""
The router's own network.

  listen     new listening ports (TCP and UDP, IPv4 and IPv6), a known port
             that's now served by a different program, and programs that open
             a packet socket, which lets them see all the traffic. A bind
             shell, an extra dropbear or a sniffer show up here.
  outbound   programs on the router that start talking to the Internet for
             the first time. Whatever an implant is called, it has to phone
             home, and very few programs on a router do that.
  conntrack  connections (inbound or outbound) involving an IP from the
             [ioc] ips list. In November 2026 reverse shells to
             170.39.226.219 showed up on affected routers; GL.iNet later said
             those were its own investigation connections. The range ships
             as an IoC anyway: a router talking to it is worth knowing about.

listen and outbound use grow-only baselines.
"""

import ipaddress
import re

from . import Check
from .ioc import DEFAULT_IPS, ioc_list
from ..core import clean_line, log, read_text, run
from ..proc import packet_sockets, processes, socket_owners, sockets

TCP_LISTEN = "0A"
TCP_ACTIVE = ("01", "02")  # ESTABLISHED, SYN_SENT
UDP_UNCONN = "07"
# Linux ephemeral range. A process's UDP socket in this range is usually a
# client (resolver, NTP), not a service. Kernel UDP sockets (inode 0:
# WireGuard, VXLAN...) always count, whatever their port.
EPHEMERAL = (32768, 60999)


def scope(ip):
    a = ipaddress.ip_address(ip)
    if a.is_unspecified:
        return "any"
    if a.is_loopback:
        return "lo"
    return "lan" if a.is_private or a.is_link_local else "pub"


def listening(base="/proc/net"):
    """Return {key: (proto, ip, port, inode)} with keys like 'tcp/any:22'."""
    out = {}
    for proto, ip, port, _rip, rport, state, inode in sockets(base):
        if proto.startswith("tcp"):
            if state != TCP_LISTEN:
                continue
        elif state != UDP_UNCONN or rport != 0 or (
                EPHEMERAL[0] <= port <= EPHEMERAL[1] and inode != "0"):
            continue
        out["%s/%s:%d" % (proto.rstrip("6"), scope(ip), port)] = (proto, ip, port, inode)
    return out


def program(p):
    """'/bin/busybox (nc)': the executable, plus the name when it says something else."""
    return clean_line("%s (%s)" % (p.path, p.comm) if not p.path.endswith("/" + p.comm) else p.path)


class ListenCheck(Check):
    name = "listen"
    desc = "new listening ports, ports that change hands, sniffers"
    default_interval = 60
    defaults = {"proc_net": "/proc/net", "learn_hours": "1"}

    def run(self):
        base = self.opt("proc_net")
        cur = listening(base)
        owners = socket_owners(processes())
        new = self.grow("ports", cur) or ()
        for k in new:
            proto, ip, port, inode = cur[k]
            p = owners.get(inode)
            who = "%s, PID %d" % (program(p), p.pid) if p else "kernel or unknown"
            self.alert("critical" if scope(ip) in ("any", "pub") else "high",
                       "New listening port: %s %s:%d (%s)" % (proto, ip, port, who),
                       "Protocol: %s\nAddress: %s\nPort: %d\n%s" % (
                           proto, ip, port, p.info() if p else "Process: kernel or unknown"),
                       files=p.evidence() if p else [])

        served = {"%s %s" % (k, owners[v[3]].path): (k, owners[v[3]]) for k, v in cur.items() if v[3] in owners}
        for item in self.grow("served", served) or ():
            k, p = served[item]
            if k not in new:
                self.alert("high", "Port %s is now served by another program: %s" % (k, program(p)),
                           p.info(), files=p.evidence())

        sniffers = {owners[i].path + " " + owners[i].comm: owners[i] for i in packet_sockets(base) if i in owners}
        for item in self.grow("packet", sniffers) or ():
            p = sniffers[item]
            self.alert("high", "Program with access to all the traffic: %s" % program(p),
                       "It has opened a packet socket, like tcpdump does.\n%s" % p.info(), files=p.evidence())


class OutboundCheck(Check):
    name = "outbound"
    desc = "programs that connect to the Internet for the first time"
    default_interval = 30
    defaults = {"proc_net": "/proc/net", "allow": "", "learn_hours": "24"}

    def run(self):
        base = self.opt("proc_net")
        listen = {(p.startswith("tcp"), port) for p, _, port, _ in listening(base).values()}
        active = []
        for proto, _lip, lport, rip, rport, state, inode in sockets(base):
            if not proto.startswith("tcp") or state not in TCP_ACTIVE or (True, lport) in listen:
                continue  # a connection to one of our ports isn't outbound
            if ipaddress.ip_address(rip).is_global:
                active.append((inode, rip, rport))
        if not active and self.state.has("outbound.programs"):
            return
        owners = socket_owners(processes())
        cur = {program(owners[i]): (owners[i], rip, rport) for i, rip, rport in active if i in owners}
        allow = self.opt_list("allow")
        for prog in self.grow("programs", cur) or ():
            p, rip, rport = cur[prog]
            if p.path in allow:
                continue
            self.alert("medium", "New program connecting to the Internet: %s to %s:%d" % (prog, rip, rport),
                       "This program had never been seen connecting out.\nDestination: %s:%d\n%s" % (
                           rip, rport, p.info()), files=p.evidence(), evidence=True)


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
        # The router's own sockets too: with hardware offload or a NOTRACK
        # rule, a connection may never show up in conntrack.
        own = [(lip, rip, str(rport)) for _, lip, _, rip, rport, _, _ in sockets() if rport]
        flows = [(line, m.groups()) for line in text.splitlines() for m in [CT_SRC_DST.search(line)] if m]
        for line, (src, dst, _sport, dport) in flows + [("socket on the router", (s, d, "", p)) for s, d, p in own]:
            if (self.bad(dst) or self.bad(src)) and self.once((src, dst, dport)):
                self.alert("critical", "Connection with an IoC IP: %s -> %s:%s" % (src, dst, dport or "?"),
                           "Entry:\n%s" % clean_line(line.strip(), 500))
