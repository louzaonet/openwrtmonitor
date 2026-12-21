"""
VPN: new connections to the router's VPN servers.

  wireguard  `wg show all dump`. Interface lines are dropped because they
             carry the PRIVATE key: it never goes past parsing, and never
             reaches logs or email.
             Alerts when a peer goes from disconnected to connected (recent
             handshake), when it changes endpoint, and when a peer appears
             that wasn't there before (uci catches that too).
  openvpn    server 'status' files (formats 1, 2 and 3). Connections are
             also caught in the log (logs check).
"""

import glob
import time

from . import Check
from ..core import clean_line, match_any, read_text, run

# WireGuard only handshakes when there's traffic. A phone with the tunnel
# always on goes minutes without a handshake while idle; if 3 minutes of
# silence counted as a closed session, every time the phone sent something
# again you'd get a "new connection" alert.


def parse_wg_dump(text):
    """
    Return {(iface, pubkey): (endpoint, allowed_ips, handshake)} for peers only.
    Peer line (9 fields): iface pubkey psk endpoint allowed hs rx tx keepalive
    Interface line (5 fields): iface PRIVKEY pubkey port fwmark -> ignored.
    """
    peers = {}
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) != 9:
            continue
        iface, pub, _psk, ep, allowed, hs = f[:6]
        try:
            hs = int(hs)
        except ValueError:
            hs = 0
        peers[(clean_line(iface, 16), clean_line(pub, 64))] = (
            clean_line(ep, 64), clean_line(allowed, 200), hs)
    return peers


class WireguardCheck(Check):
    name = "wireguard"
    desc = "WireGuard connections, endpoints and peers"
    default_interval = 30
    defaults = {
        # Tunnels where the router is the client (wgclient*) connect on
        # their own at boot: alerting on that is noise.
        "ignore": "wgclient*",
        # Peer names: pubkey=name
        "names": "",
        # Seconds without a handshake before a session counts as closed.
        "session_timeout": "900",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.status = {}  # (iface, pub) -> (connected, endpoint)
        self.first = True
        # WireGuard keys are base64 and end in '=': split on the last '='
        # so "key=name" works.
        self.names = dict(x.rsplit("=", 1) for x in self.opt_list("names") if "=" in x)

    def label(self, iface, pub, allowed):
        return "%s/%s (%s)" % (iface, self.names.get(pub, pub[:8] + "..."), allowed)

    def run(self):
        peers = parse_wg_dump(run(["wg", "show", "all", "dump"]))
        if not peers:
            return
        ignore = self.opt_list("ignore")
        timeout = self.opt_int("session_timeout")
        now = time.time()
        known = {}
        for (iface, pub), (ep, allowed, hs) in peers.items():
            if match_any(iface, ignore):
                continue
            known["%s:%s" % (iface, pub)] = allowed
            up = hs > 0 and now - hs < timeout
            prev = self.status.get((iface, pub))
            self.status[(iface, pub)] = (up, ep)
            if self.first or prev is None:
                continue
            lab = self.label(iface, pub, allowed)
            if up and not prev[0]:
                self.alert("medium", "WireGuard connection: %s from %s" % (lab, ep),
                           "Interface: %s\nPeer: %s\nAllowed IPs: %s\nEndpoint: %s" % (
                               iface, pub, allowed, ep))
            elif up and prev[1] != ep and ep != "(none)":
                self.alert("medium", "WireGuard endpoint changed: %s now %s" % (lab, ep),
                           "Before: %s\nNow: %s" % (prev[1], ep))
        # An interface that's down takes its peers with it. Keep them as they
        # were: otherwise every restart of the VPN would report them all as
        # removed and then as new.
        present = {iface for iface, _ in peers}
        for k, allowed in self.state.get("wireguard.peers", {}).items():
            if k.split(":", 1)[0] not in present:
                known.setdefault(k, allowed)
        d = self.baseline("peers", known, scope=ignore)
        if d:
            for k in d[0]:
                self.alert("high", "New WireGuard peer: %s" % k[:60],
                           "Peer: %s\nAllowed IPs: %s" % (k, known[k]))
            for k in d[1]:
                self.alert("medium", "WireGuard peer removed: %s" % k[:60], "")
        self.first = False


def parse_ovpn_status(text):
    """Return {(cn, real_addr)} from status formats 1, 2 and 3."""
    out = set()
    in_list = False
    for line in text.splitlines():
        if line.startswith(("CLIENT_LIST,", "CLIENT_LIST\t")):
            f = line.replace("\t", ",").split(",")
            if len(f) >= 3:
                out.add((clean_line(f[1], 64), clean_line(f[2], 64)))
        elif line.startswith("Common Name,Real Address"):
            in_list = True
        elif line.startswith("ROUTING TABLE") or line.startswith("GLOBAL STATS"):
            in_list = False
        elif in_list:
            f = line.split(",")
            if len(f) >= 2:
                out.add((clean_line(f[0], 64), clean_line(f[1], 64)))
    return out


class OpenvpnCheck(Check):
    name = "openvpn"
    desc = "connections to the OpenVPN server"
    default_interval = 30
    defaults = {"status": "/tmp/openvpn*.status /var/run/openvpn*.status /tmp/ovpn*status*"}

    def __init__(self, ctx):
        super().__init__(ctx)
        self.prev = None

    def run(self):
        cur = set()
        for g in self.opt_list("status"):
            for p in glob.glob(g):
                try:
                    cur |= parse_ovpn_status(read_text(p))
                except OSError:
                    pass
        if self.prev is not None:
            for cn, addr in sorted(cur - self.prev):
                self.alert("medium", "OpenVPN connection: %s from %s" % (cn, addr),
                           "Common Name: %s\nReal address: %s" % (cn, addr))
        self.prev = cur
