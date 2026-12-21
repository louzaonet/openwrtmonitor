"""
logs: real-time syslog events via `logread -f` (the log lives in RAM).

Default rules:
  ssh_login    successful SSH login (dropbear), except from trusted networks
  ssh_fail     brute force: N failures from one IP within a window
  luci_login   LuCI login
  openvpn      'Peer Connection Initiated'
  dns_ioc      DNS query to a domain in [ioc] domains. Needs
               `uci set dhcp.@dnsmasq[0].logqueries=1`, which floods the log
               with queries; that's why it's separate and optional.

Add rules in [logs] with: rule_<name> = severity | regex
The regex may have groups; they're included, sanitized, in the alert.

Log lines are text partly controlled by whoever attacks (a made-up SSH
username, for instance): everything is sanitized and truncated.
"""

import ipaddress
import queue
import re
import subprocess
import threading
import time

from . import Check
from .ioc import DEFAULT_DOMAINS, ioc_list
from ..core import clean_line, log, stop

# name: (severity, regex, title with {0}, {1}... = sanitized groups)
# Regexes are anchored to the end of the line: the username is written by
# whoever connects, and without the anchor a username like
# "x' from 192.168.8.5" would make the captured IP the fake one (and it
# could fall inside trusted_nets).
DEFAULT_RULES = {
    "ssh_login": ("high", r"dropbear\[\d+\]: (Password|Pubkey) auth succeeded for '(.{0,64})' "
                          r"from ([0-9A-Fa-f.:\[\]]+):(\d+)\s*$",
                  "Successful SSH login: {1} from {2} ({0})"),
    "luci_login": ("high", r"luci: accepted login on \S* for (\S{1,64}) from (\S{1,64})\s*$",
                   "LuCI login: {0} from {1}"),
    "openvpn": ("medium", r"openvpn\S*\[\d+\]: (?:\S+ )?Peer Connection Initiated with (?:\[AF_INET6?\])?(\S+)\s*$",
                "OpenVPN connection from {0}"),
}
SSH_FAIL_RE = re.compile(r"dropbear\[\d+\]: (?:Bad password attempt for '.*'|Login attempt for nonexistent user(?: '.*')?)"
                         r" from ([0-9A-Fa-f.:\[\]]+):\d+\s*$")
# The monitor's own lines (procd tags them with the executable name).
# Filtered by tag, not by content: otherwise using "openwrtmonitor" as an
# SSH username would be enough to avoid the alert.
SELF_RE = re.compile(r"^\w{3} \w{3} +\d+ [\d:]{8} \d{4} \S+ openwrtmonitord\[\d+\]: ")
DUMP_WINDOW = 5  # seconds after starting logread during which the buffer dump arrives
DNS_RE = re.compile(r"dnsmasq\[\d+\]: query\[\w+\] (\S+) from (\S+)")
TS_RE = re.compile(r"^\w{3} (\w{3} +\d+ \d\d:\d\d:\d\d \d{4}) ")


class LogsCheck(Check):
    name = "logs"
    desc = "SSH/LuCI logins, brute force, OpenVPN, IoC DNS"
    default_interval = 5
    defaults = {
        "trusted_nets": "",          # e.g. 192.168.8.0/24: no login alerts from there
        "ssh_fail_threshold": "5",
        "ssh_fail_window": "600",
        "dns_ioc": "yes",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.q = queue.Queue(maxsize=5000)
        self.proc = None
        self.rules = []
        for name, (sev, rx, fmt) in DEFAULT_RULES.items():
            self.rules.append((name, sev, re.compile(rx), fmt))
        for key, val in self.cfg.items("logs"):
            if key.startswith("rule_") and "|" in val:
                sev, rx = (x.strip() for x in val.split("|", 1))
                try:
                    self.rules.append((key[5:], sev, re.compile(rx), None))
                except re.error as e:
                    log("logs: invalid regex in %s: %s" % (key, e))
        self.trusted = []
        for n in self.opt_list("trusted_nets"):
            try:
                self.trusted.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass
        self.domains = {d.lower().rstrip(".") for d in ioc_list(self.cfg, "domains", DEFAULT_DOMAINS)}
        self.fails = {}
        if not ctx.scan:
            threading.Thread(target=self._reader, name="logread", daemon=True).start()

    def _reader(self):
        """Thread: reads `logread -f` and queues lines. Restarts logread if it dies."""
        while not stop.is_set():
            try:
                p = subprocess.Popen(["logread", "-f"], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL)
            except OSError as e:
                log("logs: can't start logread: %s" % e)
                stop.wait(60)
                continue
            self.proc = p
            spawned = time.time()
            for raw in p.stdout:
                if stop.is_set():
                    break
                try:
                    # Record when logread was started: every time it starts it
                    # dumps the whole buffer, and that mustn't alert again.
                    self.q.put_nowait((raw.decode("utf-8", "replace").rstrip("\n"), spawned, time.time()))
                except queue.Full:
                    pass  # better to drop lines than to eat all the RAM
            p.kill()
            p.wait()
            stop.wait(5)

    @staticmethod
    def _old(line, spawned, read_at):
        """
        logread -f dumps the buffer first: during the first seconds after
        starting it, anything dated before the start is dropped. After that
        window the date isn't checked, so an NTP clock adjustment can't make
        new lines get ignored.
        """
        if read_at - spawned > DUMP_WINDOW:
            return False
        m = TS_RE.match(line)
        if not m:
            return True  # inside the dump with no readable date: better to drop it
        try:
            t = time.mktime(time.strptime(m.group(1), "%b %d %H:%M:%S %Y"))
        except ValueError:
            return True
        return t < spawned - 2

    def close(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()

    def _trusted(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.trusted)

    def run(self):
        while True:
            try:
                line, spawned, read_at = self.q.get_nowait()
            except queue.Empty:
                return
            if SELF_RE.match(line) or self._old(line, spawned, read_at):
                continue
            self.handle(line)

    def handle(self, line):
        safe = clean_line(line, 400)
        for name, sev, rx, fmt in self.rules:
            m = rx.search(line)
            if not m:
                continue
            groups = [clean_line(g or "", 64) for g in m.groups()]
            if name == "ssh_login" and self._trusted(groups[2].strip("[]")):
                continue
            try:
                title = fmt.format(*groups) if fmt else "%s: %s" % (name, " ".join(groups) or safe[:100])
            except (IndexError, KeyError):
                title = "%s: %s" % (name, safe[:100])
            self.alert(sev, title, "Line: %s" % safe)
        m = SSH_FAIL_RE.search(line)
        if m:
            ip = clean_line(m.group(1), 64)
            now = time.time()
            win = self.opt_int("ssh_fail_window")
            hits = [t for t in self.fails.get(ip, []) if now - t < win] + [now]
            self.fails[ip] = hits
            if len(hits) >= self.opt_int("ssh_fail_threshold") and self.once(("bf", ip, int(now // 3600))):
                self.alert("high", "Possible SSH brute force from %s" % ip,
                           "%d failures in %d s. Last line: %s" % (len(hits), win, safe))
            if len(self.fails) > 1000:
                self.fails.clear()
        if self.opt_bool("dns_ioc") and self.domains:
            m = DNS_RE.search(line)
            if m:
                q = m.group(1).lower().rstrip(".")
                if any(q == d or q.endswith("." + d) for d in self.domains) and self.once(("dns", q, m.group(2))):
                    self.alert("critical", "DNS query to an IoC domain: %s" % clean_line(q, 100),
                               "Source: %s\nLine: %s" % (clean_line(m.group(2), 64), safe))
