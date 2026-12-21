"""
dns: who resolves names for your network.

Changing the DNS server is the classic thing to do with somebody else's
router: everything keeps working and the traffic goes wherever they want.
Changes in /etc/config are seen by the uci check. This one looks at what's
actually in use, which can be changed in /tmp without touching the settings:

  - nameservers in the resolv.conf files
  - server=, address= and similar lines in dnsmasq's configuration

Grow-only baseline: a server it already knows doesn't alert again.
"""

import glob
import re

from . import Check
from ..core import clean_line, read_text

NS_RE = re.compile(r"^\s{0,8}nameserver\s+(\S{1,64})", re.MULTILINE)
DNSMASQ_RE = re.compile(r"^\s{0,8}((?:server|address|local|alias|dhcp-script|conf-script|conf-file|conf-dir|"
                        r"addn-hosts|resolv-file|dhcp-option)(?:-\w+)?=\S{1,300})", re.MULTILINE)
BLOCKLIST = 200  # a file with more entries than this is an ad blocker's list


class DnsCheck(Check):
    name = "dns"
    desc = "new DNS servers and dnsmasq overrides in use"
    default_interval = 60
    defaults = {
        "resolv": "/tmp/resolv.conf /tmp/resolv.conf.auto /tmp/resolv.conf.d/* /tmp/resolv.conf.ppp /etc/resolv.conf",
        "dnsmasq": "/tmp/dnsmasq.d/* /tmp/dnsmasq.d.*/* /var/etc/dnsmasq.conf* /etc/dnsmasq.conf /etc/dnsmasq.d/*",
        "learn_hours": "1",
    }

    def collect(self):
        found = {}
        for patterns, rx, label in (("resolv", NS_RE, "nameserver "), ("dnsmasq", DNSMASQ_RE, "")):
            for path in sorted(set(sum((glob.glob(g) for g in self.opt_list(patterns)), []))):
                try:
                    items = rx.findall(read_text(path, 4 << 20))
                except OSError:
                    continue
                if len(items) <= BLOCKLIST:
                    for i in items:
                        found.setdefault(label + clean_line(i), path)
        return found

    def run(self):
        cur = self.collect()
        new = self.grow("entries", cur) or ()
        if new:
            self.alert("high", "DNS changed: %s%s" % (new[0], " and %d more" % (len(new) - 1) if len(new) > 1 else ""),
                       "New in the configuration in use:\n" +
                       "\n".join("%s  (%s)" % (n, clean_line(cur[n])) for n in new[:50]) +
                       "\n\nIf you haven't changed DNS, a VPN or your provider's settings, look into it.")
