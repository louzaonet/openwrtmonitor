"""
firewall: rules that give away remote access.

  - IoC: the SDWAN_IP_MAPPING chain or DNAT to 127.0.0.1, which is how the
    November implant exposed local services. Absolute.
  - New port forwards (DNAT/REDIRECT) in the nat table. Grow-only baseline.
  - New rules that let connections into the router itself (ACCEPT in the
    input chains) and an input policy of ACCEPT. Grow-only baseline. A rule
    added with iptables doesn't go through /etc/config, so uci can't see it.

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
# Only the address the rule matches on, which for PPPoE changes with every
# reconnection. The address it sends traffic TO must stay: a forward that
# starts going somewhere else is a different forward.
PUB_IP_RE = re.compile(r"((?:-d|daddr) )(?!10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"
                       r"\d{1,3}(?:\.\d{1,3}){3}(?:/32)?\b")
INPUT_RE = re.compile(r"^-A (INPUT|input\w*|zone_\w+_input|\w+_input_rule)\b.* -j ACCEPT\b|^:INPUT ACCEPT\b")
NFT_CHAIN_RE = re.compile(r"^\s*chain (\S+) \{")
COUNTERS_RE = re.compile(r"\[\d+:\d+\]|counter packets \d+ bytes \d+")


def ruleset():
    text = "".join(run([cmd, "-t", table]) for cmd in ("iptables-save", "ip6tables-save")
                   for table in ("nat", "filter"))
    nft = run(["nft", "list", "ruleset"]) if which("nft") else ""
    # In nft a rule doesn't carry the name of its chain. Written the iptables
    # way, both go through the same patterns.
    chain = ""
    for line in nft.splitlines():
        m = NFT_CHAIN_RE.match(line)
        if m:
            chain = m.group(1)
        elif chain.startswith("input") and re.search(r"\baccept\b", line) and "ct state" not in line:
            text += "-A %s %s -j ACCEPT\n" % (chain, line.strip())
    return COUNTERS_RE.sub("", text + nft)


class FirewallCheck(Check):
    name = "firewall"
    desc = "IoC rules, new port forwards, router opened to the outside"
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
        nat, inputs = {}, {}
        for line in text.splitlines():
            line = line.strip()
            hit = False
            for rx in self.rx:
                if rx.search(line):
                    hit = True
                    if self.once(("ioc", line)):
                        self.alert("critical", "IoC firewall rule: %s" % clean_line(line, 150),
                                   "Rule: %s\nPattern: %s" % (clean_line(line, 500), rx.pattern),
                                   extra={"firewall_rules.txt": text})
            key = " ".join(PUB_IP_RE.sub(r"\1<public-ip>", line).split())
            if hit:
                continue
            if NAT_RE.search(line):
                nat[key] = line
            elif INPUT_RE.search(line):
                inputs[key] = line
        for k in self.grow("nat", nat) or ():
            self.alert("high", "New port forward: %s" % clean_line(nat[k], 150),
                       "Rule: %s" % clean_line(nat[k], 500), extra={"firewall_rules.txt": text})
        for k in self.grow("input", inputs) or ():
            self.alert("high", "Firewall now lets this into the router: %s" % clean_line(inputs[k], 150),
                       "Rule: %s" % clean_line(inputs[k], 500), extra={"firewall_rules.txt": text})
