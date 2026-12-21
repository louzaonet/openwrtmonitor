"""
logs: real-time syslog events via `logread -f` (the log lives in RAM).

Default rules:
  ssh_login    successful SSH login (dropbear or OpenSSH), by password, by
               key or with an empty password, except from trusted networks
  ssh_fail     brute force: N failures from one IP within a window, or many
               spread over several IPs
  luci_login   LuCI login
  openvpn      'Peer Connection Initiated'
  dns_ioc      DNS query to a domain in [ioc] domains. Needs
               `uci set dhcp.@dnsmasq[0].logqueries=1`, which floods the log
               with queries; that's why it's separate and optional.

Add rules in [logs] with: rule_<name> = severity | regex
The regex may have groups; they're included, sanitized, in the alert.

If the log can't be read, or lines come in faster than they can be handled,
that's an alert too: flooding the log is a way to hide something in it.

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
from ..core import clean_line, log, stop, tools

# name: (severity, regex, title with the regex's named groups, sanitized)
# Regexes are anchored to the end of the line: the username is written by
# whoever connects, and without the anchor a username like
# "x' from 192.168.8.5" would make the captured IP the fake one (and it
# could fall inside trusted_nets).
#
# dropbear's texts, from its source (2020.81 to 2024.86):
#   Password auth succeeded for 'root' from 1.2.3.4:5
#   Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:... from 1.2.3.4:5
#   Auth succeeded with blank password for 'root' from 1.2.3.4:5
# any of them may end in ", extra auth required".
ADDR = r"(?P<ip>[0-9A-Fa-f.:\[\]]+):\d+"
DEFAULT_RULES = {
    "ssh_login": ("high", r"dropbear\[\d+\]: (?:PAM )?(?P<how>[Pp]assword|Pubkey) auth succeeded for "
                          r"'(?P<user>.{0,100})' (?:with .{0,300} )?from " + ADDR + r"(?:, extra auth required)?\s*$",
                  "Successful SSH login: {user} from {ip} ({how})"),
    "ssh_blank": ("critical", r"dropbear\[\d+\]: Auth succeeded with blank password for '(?P<user>.{0,100})' from "
                              + ADDR + r"\s*$",
                  "SSH login WITHOUT A PASSWORD: {user} from {ip}"),
    "ssh_openssh": ("high", r"sshd(?:-session)?\[\d+\]: Accepted (?P<how>\S{1,40}) for (?P<user>.{1,100}) "
                            r"from (?P<ip>\S{1,64}) port \d+(?: ssh2)?(?:: .{0,300})?\s*$",
                    "Successful SSH login: {user} from {ip} ({how})"),
    "luci_login": ("high", r"luci: accepted login on \S* for (?P<user>.{1,64}) from (?P<ip>\S{1,64})\s*$",
                   "LuCI login: {user} from {ip}"),
    "openvpn": ("medium", r"openvpn\S*\[\d+\]: (?:\S+ )?Peer Connection Initiated with "
                          r"(?:\[AF_INET6?\])?(?P<ip>\S+)\s*$",
                "OpenVPN connection from {ip}"),
}
TRUSTED_RULES = ("ssh_login", "ssh_openssh")  # the ones trusted_nets silences
# Up to 2022.83 dropbear doesn't say where a login with a nonexistent user
# comes from. It does when the connection opens, with the same process number.
SSH_CHILD_RE = re.compile(r"dropbear\[(\d+)\]: Child connection from " + ADDR + r"\s*$")
SSH_FAIL_RE = re.compile(r"dropbear\[(?P<pid>\d+)\]: (?:(?:Bad (?:PAM )?password attempt|Too-long password attempt|"
                         r"Pubkey auth bad signature) for '.*'(?: with key .{0,300})?|"
                         r"Login attempt for nonexistent user)(?: from " + ADDR + r")?\s*$|"
                         r"sshd(?:-session)?\[\d+\]: Failed \S{1,40} for .{1,120} from (?P<ip2>\S{1,64}) port \d+")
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
        "ssh_fail_total": "30",      # failures in the same window from all IPs together
        "dns_ioc": "yes",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.q = queue.Queue(maxsize=5000)
        self.proc = None
        self.lost = 0          # lines dropped because the queue was full
        self.started = 0       # times logread has been started
        self.errors = 0        # times it couldn't be started or read
        self.children = {}     # dropbear pid -> address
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
        self.thread = None

    def _reader(self):
        """Thread: reads `logread -f` and queues lines. Restarts logread if it dies."""
        while not stop.is_set():
            try:
                self._read()
            except Exception as e:  # whatever it is, this thread must not end
                self.errors += 1
                log("logs: reading the log failed: %s" % e)
                stop.wait(30)
            stop.wait(5)

    def _read(self):
        p = subprocess.Popen(["logread", "-f"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, executable=tools.pick("logread"))
        self.proc = p
        self.started += 1
        spawned, t0 = time.time(), time.monotonic()
        try:
            while not stop.is_set():
                raw = p.stdout.readline(8192)
                if not raw:
                    break
                try:
                    # Record when logread was started: every time it starts it
                    # dumps the whole buffer, and that mustn't alert again.
                    self.q.put_nowait((raw.decode("utf-8", "replace").rstrip("\n"),
                                       spawned, spawned + time.monotonic() - t0))
                except queue.Full:
                    self.lost += 1  # better to drop lines than to eat all the RAM
        finally:
            p.kill()
            p.wait()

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
        if not self.ctx.scan and (self.thread is None or not self.thread.is_alive()):
            self.thread = threading.Thread(target=self._reader, name="logread", daemon=True)
            self.thread.start()
        if self.lost:
            lost, self.lost = self.lost, 0
            self.alert("medium", "The log is being flooded: %d lines lost" % lost,
                       "Lines are coming in faster than they can be read. Something may be going "
                       "unnoticed among them.")
        # A log that can't be read is a blind spot, so say so.
        if (self.started > 20 or self.errors >= 3) and self.once("restarts"):
            self.alert("high", "The system log can't be read properly",
                       "logread has been started %d times and has failed %d. Logins may be going unnoticed." % (
                           self.started, self.errors))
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
            if fmt:
                g = {k: clean_line(v or "", 64) for k, v in m.groupdict().items()}
                if name in TRUSTED_RULES and self._trusted(g["ip"].strip("[]")):
                    continue
                title = fmt.format(**g)
            else:
                title = "%s: %s" % (name, " ".join(clean_line(g or "", 64) for g in m.groups()) or safe[:100])
            self.alert(sev, title, "Line: %s" % safe)
        self.failures(line, safe)
        if self.opt_bool("dns_ioc") and self.domains:
            m = DNS_RE.search(line)
            if m:
                q = m.group(1).lower().rstrip(".")
                if any(q == d or q.endswith("." + d) for d in self.domains) and self.once(("dns", q, m.group(2))):
                    self.alert("critical", "DNS query to an IoC domain: %s" % clean_line(q, 100),
                               "Source: %s\nLine: %s" % (clean_line(m.group(2), 64), safe))

    def failures(self, line, safe):
        """Count failed SSH logins, per address and altogether."""
        m = SSH_CHILD_RE.search(line)
        if m:
            if len(self.children) > 1000:
                self.children.clear()
            self.children[m.group(1)] = m.group("ip")
            return
        m = SSH_FAIL_RE.search(line)
        if not m:
            return
        ip = clean_line((m.group("ip") or m.group("ip2") or self.children.get(m.group("pid"), "unknown"))
                        .strip("[]"), 64)
        now, win = time.monotonic(), self.opt_int("ssh_fail_window")
        self.fails = {k: [t for t in v if now - t < win] for k, v in self.fails.items()}
        self.fails = {k: v[-1000:] for k, v in self.fails.items() if v}
        if len(self.fails) < 5000 or ip in self.fails:
            self.fails.setdefault(ip, []).append(now)
        hits = len(self.fails.get(ip, []))
        if hits >= self.opt_int("ssh_fail_threshold") and self.once(("bf", ip, int(now // 3600))):
            self.alert("high", "Possible SSH brute force from %s" % ip,
                       "%d failures in %d s. Last line: %s" % (hits, win, safe))
        total = sum(len(v) for v in self.fails.values())
        if len(self.fails) > 1 and total >= self.opt_int("ssh_fail_total") and \
                self.once(("bf-all", int(now // 3600))):
            worst = sorted(self.fails.items(), key=lambda x: -len(x[1]))[:20]
            self.alert("high", "SSH brute force from %d addresses at once" % len(self.fails),
                       "%d failures in %d s.\n%s" % (total, win, "\n".join(
                           "%4d  %s" % (len(v), k) for k, v in worst)))
