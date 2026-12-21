"""
procs: suspicious processes, read straight from /proc (no dependency on ps).

Absolute (always alerts):
  - executable on tmpfs (/tmp, /var, /dev/shm, /run) or in memory (memfd)
  - executable in a place no program should run from (/etc, /root, /www...)
  - executable deleted from disk while running (typical of implants)
  - known malware by hash, command line or environment ([ioc] section)
  - a shell whose input or output is a network socket: a reverse shell,
    whatever tool it was opened with
  - a shell or interpreter running a script from tmpfs
  - a process passing itself off as a kernel thread or as another program
Baseline:
  - an executable never seen running before
  - a library injected with LD_PRELOAD never seen before

Evidence includes a copy of /proc/<pid>/exe: you get the binary back even
if it was deleted from disk.
"""

import os
import re

from . import Check
from .ioc import DEFAULT_ENV, DEFAULT_PROCS, ioc_lines, ioc_list, known_sha256
from ..core import clean_line, log, match_any, read_bytes, sha256_file, which
from ..proc import fd_inode, processes, sockets

TMP_PREFIXES = ("/tmp/", "/var/", "/dev/shm/", "/run/")
ODD_PREFIXES = ("/etc/", "/root/", "/home/", "/www/", "/dev/", "/overlay/", "/proc/", "/sys/")
SHELLS = {"sh", "ash", "bash", "dash", "zsh", "ksh"}
INTERPRETERS = SHELLS | {"lua", "lua5.1", "luajit", "eco", "ucode", "perl", "php", "php-cli", "node", "ruby",
                         "python", "python3"}


def script_arg(argv):
    """The script an interpreter was given, or None (options, -c, interactive)."""
    for a in argv[1:]:
        if a == "-c":
            return None
        if not a.startswith("-"):
            return os.path.normpath(a)
    return None


class ProcsCheck(Check):
    name = "procs"
    desc = "processes: tmpfs, memory, reverse shells, disguised, IoC, new"
    default_interval = 15
    defaults = {
        # Deleted executables known to be legit (right after opkg upgrade).
        "deleted_allow": "",
        # Executables allowed in odd places, scripts allowed in tmpfs, and
        # programs allowed to run under another one's name (fnmatch patterns).
        "path_allow": "",
        "script_allow": "",
        "disguise_allow": "",
        "new_exe": "yes",
        # Hours learning executables without alerting (firmware cron jobs...)
        "learn_hours": "24",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.rx = []
        for p in ioc_lines(self.cfg, "procs", DEFAULT_PROCS):
            try:
                self.rx.append(re.compile(p))
            except re.error as e:
                log("procs: invalid regex %r: %s" % (p, e))
        self.env = [e.encode() for e in ioc_list(self.cfg, "env", DEFAULT_ENV)]
        self.hashes = known_sha256(self.cfg)
        self.me = os.getpid()

    def found(self, p, what, severity, title, extra=""):
        """One alert per process and reason."""
        if self.once((p.id, what)):
            self.alert(severity, title, p.info() + ("\n" + extra if extra else ""), files=p.evidence())

    def disguised(self, p):
        """
        What the process claims to be, if it isn't true. The November 2026
        implant overwrites its own command line to show up in ps as
        "crond -i /tmp/.log". The kernel's exe link can't be faked like that.
        """
        if not p.argv or not p.argv[0]:
            return None
        if re.match(r"^\[.+\]$", p.argv[0]):
            return "a kernel thread, %s" % p.argv[0]
        claimed = p.argv[0].split()[0].lstrip("-")
        path = claimed if claimed.startswith("/") else which(claimed)
        if not path or not os.path.isfile(path):
            return None  # daemons that write their status in argv[0], and so on
        real = os.path.realpath(path)
        if real in (p.path, os.path.realpath(p.path)):
            return None
        try:
            if read_bytes(real, 2) == b"#!":
                return None  # a script: the executable is its interpreter
            if os.path.samefile("/proc/%d/exe" % p.pid, real):
                return None  # hard links
        except OSError:
            return None
        return path

    def run(self):
        alive, exes, preload = set(), set(), {}
        deleted_allow = self.opt_list("deleted_allow")
        path_allow, script_allow = self.opt_list("path_allow"), self.opt_list("script_allow")
        disguise_allow = self.opt_list("disguise_allow")
        inet = None
        for p in processes():
            if p.pid == self.me:
                continue
            alive.add(p.id)
            shown = clean_line(p.path)

            in_tmp = p.path.startswith(TMP_PREFIXES)
            memfd = p.path.startswith("/memfd:")
            # The executable is part of these keys because a process can
            # exec() something else and keep its PID and start time.
            if (in_tmp or memfd or p.deleted) and self.once((p.id, "hash", p.exe)):
                h = sha256_file("/proc/%d/exe" % p.pid)
                if h in self.hashes:
                    self.found(p, "malware", "critical", "Known malware running: %s" % shown,
                               "%s\nsha256: %s" % (self.hashes[h], h))
            if memfd:
                # Running from memory with no file on disk: a classic "fileless"
                # malware technique. No OpenWrt service does this.
                self.found(p, "memfd", "critical", "Process running from memory (memfd): %s" % shown)
            elif in_tmp:
                self.found(p, "tmp", "critical", "Process running from tmpfs: %s" % shown)
            elif p.path.startswith(ODD_PREFIXES) and not match_any(p.path, path_allow):
                self.found(p, "odd", "high", "Process running from an unusual place: %s" % shown)
            if p.deleted and not memfd and p.path not in deleted_allow:
                self.found(p, "deleted", "high", "Process whose executable was deleted: %s" % shown,
                           "(Normal right after upgrading packages; suspicious otherwise.)")

            for rx in self.rx:
                if rx.search(p.raw):
                    self.found(p, rx.pattern, "critical", "Process matches an IoC: %s" % p.cmd[:120],
                               "Pattern: %s" % rx.pattern)
            what = self.disguised(p)
            if what and not match_any(p.path, disguise_allow):
                self.found(p, "disguise", "critical",
                           "Process disguised as %s: it's really %s" % (clean_line(what, 80), shown))

            base = os.path.basename(p.path)
            if SHELLS & {p.name, p.comm, base}:
                for fd in "012":
                    inode = fd_inode(p.pid, fd)
                    if inode is None:
                        continue
                    if inet is None:
                        inet = {s[6]: s for s in sockets()}
                    s = inet.get(inode)
                    if s:
                        self.found(p, "netshell", "critical",
                                   "Shell connected to the network: %s:%d" % (s[3], s[4]),
                                   "File descriptor %s of this shell is a network socket (%s, local %s:%d). "
                                   "That's a remote shell." % (fd, s[0], s[1], s[2]))
                        break
            if INTERPRETERS & {p.name, p.comm, base}:
                script = script_arg(p.argv)
                if script and script.startswith(TMP_PREFIXES) and not match_any(script, script_allow):
                    self.found(p, "script", "high", "Script running from tmpfs: %s" % clean_line(script))

            for var in p.environ() if self.once((p.id, "environ", p.exe)) else ():
                if var.startswith(b"LD_PRELOAD=") and len(var) > 11:
                    preload[var[11:].decode("utf-8", "replace")] = p
                elif any(var.startswith(e) for e in self.env):
                    self.found(p, "env", "critical", "Known malware marker in the environment of %s" % shown,
                               "Variable: %s" % clean_line(var[:100]))
            if not memfd:
                exes.add(p.path)

        if self.opt_bool("new_exe"):
            for e in self.grow("exes", exes) or ():
                self.alert("medium", "New executable running: %s" % clean_line(e),
                           "Never seen running before: %s" % clean_line(e))
        for lib in self.grow("preload", preload) or ():
            self.alert("high", "Library injected with LD_PRELOAD: %s" % clean_line(lib),
                       preload[lib].info(), files=preload[lib].evidence())
        # Forget dead processes so this doesn't grow forever.
        self._seen = {k for k in self._seen if k[0] in alive}
