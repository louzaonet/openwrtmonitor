"""
procs: suspicious processes, read straight from /proc (no dependency on ps).

Absolute (always alerts):
  - executable on tmpfs (/tmp, /var, /dev/shm, /run) or in memory (memfd)
  - command line matching an IoC pattern ([ioc] procs)
  - executable deleted from disk while running (typical of implants)
Baseline:
  - an executable never seen running before

Evidence includes a copy of /proc/<pid>/exe: you get the binary back even
if it was deleted from disk.
"""

import os
import re

from . import Check
from .ioc import DEFAULT_PROCS, ioc_lines
from ..core import clean_line, log, read_bytes

TMP_PREFIXES = ("/tmp/", "/var/", "/dev/shm/", "/run/")


def list_procs():
    """Yield (pid, exe, cmdline) for user processes (not kernel threads)."""
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            exe = os.readlink("/proc/%s/exe" % d)
        except OSError:
            continue  # kernel thread or process already gone
        try:
            raw = read_bytes("/proc/%s/cmdline" % d, 4096)
        except OSError:
            continue
        cmd = clean_line(raw.replace(b"\x00", b" ").strip(), 512)
        yield int(d), exe, cmd


class ProcsCheck(Check):
    name = "procs"
    desc = "processes from tmpfs or memory, deleted, IoC or new"
    default_interval = 15
    defaults = {
        # Deleted executables known to be legit (right after opkg upgrade).
        "deleted_allow": "",
        "new_exe": "yes",
        # Hours learning executables without alerting (firmware cron jobs...)
        "learn_hours": "24",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        pats = ioc_lines(self.cfg, "procs", DEFAULT_PROCS)
        self.rx = []
        for p in pats:
            try:
                self.rx.append(re.compile(p))
            except re.error as e:
                log("procs: invalid regex %r: %s" % (p, e))
        self.me = os.getpid()

    def _evidence(self, pid):
        return [("/proc/%d/exe" % pid, "proc_%d_exe" % pid),
                ("/proc/%d/cmdline" % pid, "proc_%d_cmdline" % pid),
                ("/proc/%d/environ" % pid, "proc_%d_environ" % pid),
                ("/proc/%d/status" % pid, "proc_%d_status" % pid)]

    def run(self):
        alive, exes = set(), set()
        deleted_allow = self.opt_list("deleted_allow")
        for pid, exe, cmd in list_procs():
            if pid == self.me:
                continue
            alive.add(pid)
            deleted = exe.endswith(" (deleted)")
            path = exe[:-10] if deleted else exe
            exes.add(path)
            info = "PID: %d\nExecutable: %s\nCommand: %s" % (pid, clean_line(exe), cmd)
            if path.startswith("/memfd:"):
                # Running from memory with no file on disk: a classic "fileless"
                # malware technique. No OpenWrt service does this.
                if self.once((pid, "memfd")):
                    self.alert("critical", "Process running from memory (memfd): %s" % clean_line(path),
                               info, files=self._evidence(pid))
                continue
            if path.startswith(TMP_PREFIXES) and self.once((pid, "tmp")):
                self.alert("critical", "Process running from tmpfs: %s" % clean_line(path),
                           info, files=self._evidence(pid))
            for rx in self.rx:
                if rx.search(cmd) and self.once((pid, "ioc", rx.pattern)):
                    self.alert("critical", "Process matches an IoC: %s" % cmd[:120],
                               info + "\nPattern: %s" % rx.pattern, files=self._evidence(pid))
            if deleted and path not in deleted_allow and self.once((pid, "deleted")):
                self.alert("high", "Process whose executable was deleted: %s" % clean_line(path),
                           info + "\n(Normal right after upgrading packages; suspicious otherwise.)",
                           files=self._evidence(pid))
        if self.opt_bool("new_exe"):
            new = self.grow("exes", exes)
            for e in new or ():
                self.alert("medium", "New executable running: %s" % clean_line(e),
                           "Never seen running before: %s" % clean_line(e))
        # Forget dead PIDs so this doesn't grow forever.
        self._seen = {k for k in self._seen if not isinstance(k[0], int) or k[0] in alive}
