"""
firewall: rules that give away remote access.

  - IoC: the SDWAN_IP_MAPPING chain or DNAT to 127.0.0.1, which is how the
    November implant exposed local services. Absolute.
  - New port forwards (DNAT/REDIRECT) in the nat table. Grow-only baseline.

The full ruleset isn't compared because it changes on its own (PPPoE IP,
banIP, GL's DPI lists): that would be constant noise. Firewall config
changes are caught by the uci check anyway.
"""

import re

from . import Check
from ..core import clean_line, log, run, which

DEFAULT_IOC = "\n".join([
    r"SDWAN_IP_MAPPING",
    r"DNAT.*--to-destination 127\.",
    r"dnat (ip )?to 127\.",
])
NAT_RE = re.compile(r"-j (DNAT|REDIRECT)|\b(dnat|redirect) (ip6? )?to\b")
PUB_IP_RE = re.compile(r"\b(?!10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}(/32)?\b")
COUNTERS_RE = re.compile(r"\[\d+:\d+\]|counter packets \d+ bytes \d+")


def ruleset():
    text = run(["iptables-save", "-t", "nat"]) + run(["ip6tables-save", "-t", "nat"])
    if which("nft"):
        text += run(["nft", "list", "ruleset"])
    return COUNTERS_RE.sub("", text)


class FirewallCheck(Check):
    name = "firewall"
    desc = "IoC rules and new port forwards"
    default_interval = 120
    defaults = {"ioc": DEFAULT_IOC, "learn_hours": "1"}

    def __init__(self, ctx):
        super().__init__(ctx)
        self.rx = []
        for p in self.opt_lines("ioc"):
            try:
                self.rx.append(re.compile(p))
            except re.error as e:
                log("firewall: invalid regex %r: %s" % (p, e))

    def run(self):
        text = ruleset()
        if not text.strip():
            return
        nat = {}
        for line in text.splitlines():
            line = line.strip()
            hit = False
            for rx in self.rx:
                if rx.search(line):
                    hit = True
                    if self.once(("ioc", line)):
                        self.alert("critical", "IoC firewall rule: %s" % clean_line(line, 150),
                                   "Rule: %s\nPattern: %s" % (line, rx.pattern),
                                   extra={"firewall_nat.txt": text})
            if NAT_RE.search(line) and not hit:
                # The PPPoE public IP changes: generalize it for the key.
                nat[PUB_IP_RE.sub("<public-ip>", line)] = line
        new = self.grow("nat", nat.keys())
        for k in new or ():
            self.alert("high", "New port forward: %s" % clean_line(nat[k], 150),
                       "Rule: %s" % nat[k], extra={"firewall_nat.txt": text})
