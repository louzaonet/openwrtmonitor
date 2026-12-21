"""
remote: ways into the router from outside that are switched on.

GoodCloud was the way in during the November 2026 incident, and there are
reports of an upgrade switching it back on. So this check says which remote
access services are enabled or running, and tells you when one appears:

  - GoodCloud    gl-cloud.@cloud[0].enable, or its client running
  - AstroWarp    mptun.global.enable
  - rtty         the remote terminal GoodCloud opens. While it runs, someone
                 can have a root shell, so every start is reported
  - any program in 'procs': tunnels that make the router reachable

It alerts when something goes from off to on, not on every pass.
"""

import os
import re

from . import Check
from ..core import read_text
from ..proc import processes


def uci_get(text, section, option):
    """Value of an option in the first section of that type, or of that name."""
    inside = False
    for line in text.splitlines():
        f = line.split(None, 2)
        if len(f) >= 2 and f[0] == "config":
            names = [x.strip("'\"") for x in f[1:]]
            if inside:
                return None
            inside = section in names
        elif inside and len(f) == 3 and f[0] == "option" and f[1].strip("'\"") == option:
            return f[2].strip().strip("'\"")
    return None


class RemoteCheck(Check):
    name = "remote"
    desc = "GoodCloud, AstroWarp, rtty and tunnels switched on"
    default_interval = 60
    defaults = {
        "config_dir": "/etc/config",
        # name=file:section:option
        "uci": "GoodCloud=gl-cloud:cloud:enable AstroWarp=mptun:global:enable",
        "procs": "gl-cloud tailscaled zerotier-one cloudflared frpc ngrok nps npc",
    }

    def run(self):
        active = {}
        for item in self.opt_list("uci"):
            label, _, where = item.partition("=")
            parts = where.split(":")
            if len(parts) != 3:
                continue
            try:
                value = uci_get(read_text(os.path.join(self.opt("config_dir"), parts[0])), parts[1], parts[2])
            except OSError:
                continue
            if value in ("1", "on", "true", "yes", "enabled"):
                active["%s enabled in the settings" % label] = "%s.%s.%s = %s" % (*parts, value)
        wanted = set(self.opt_list("procs"))
        for p in processes():
            # Scripts run through an interpreter: the name is in the arguments.
            names = {os.path.basename(p.path), p.name, p.comm} | {
                os.path.basename(a) for a in p.argv[1:2] if re.match(r"^/\S+$", a)}
            for n in names & wanted:
                active["%s running" % n] = p.info()
            if "rtty" in names and self.once((p.id, "rtty")):
                self.alert("critical", "Remote terminal open: rtty is running",
                           "GoodCloud uses rtty to give someone outside a terminal on the router. "
                           "If it isn't you right now, cut it off.\n%s" % p.info(), files=p.evidence())
        before = set(self.state.get("remote.active", []))
        for k in sorted(set(active) - before):
            self.alert("high", "Remote access: %s" % k,
                       "%s\n\nIf you don't use it, switch it off: it's one less way in." % active[k])
        self.state.set("remote.active", sorted(active))
