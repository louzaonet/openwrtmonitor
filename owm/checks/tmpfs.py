"""
tmpfs: executables, scripts, FIFOs and hidden files in /tmp and /dev/shm.

On OpenWrt /var is a symlink to /tmp, so /var/run is covered too.
The November 2026 implant used /tmp/.log and the reverse shell used the
FIFO /tmp/f; the older backdoor dropped its second stage in /tmp/ujaild.

No baseline: tmpfs is wiped on every boot. Anything not allowlisted alerts,
once per path for the life of the process (ELF files and scripts also when
their content changes, up to 3 times). To tune the allowlist:
openwrtmonitord --scan.

Doesn't cross into other filesystems: a USB drive mounted under /tmp isn't walked.
"""

import os
import stat

from . import Check
from ..core import match_any, read_bytes, sha256_file

ELF_MAGIC = b"\x7fELF"
MAX_REALERTS = 3  # content changes alerted per path


def classify(path, st):
    """Return the suspicious type of the path, or None for an ordinary file."""
    if stat.S_ISFIFO(st.st_mode):
        return "fifo"
    if not stat.S_ISREG(st.st_mode):
        return None
    try:
        # No symlink following and no blocking: the file may change type
        # between the lstat and the read.
        head = read_bytes(path, 4, follow=False)
    except OSError:
        return None
    if head == ELF_MAGIC:
        return "elf"
    if head[:2] == b"#!":
        return "script"
    if st.st_mode & 0o111:
        return "executable"
    return None


class TmpfsCheck(Check):
    name = "tmpfs"
    desc = "ELF, scripts, FIFOs and hidden files in /tmp and /dev/shm"
    default_interval = 15
    defaults = {
        "paths": "/tmp /dev/shm",
        # Legit paths seen on a freshly reset GL-MT5000 running 4.9.2.
        # fnmatch patterns; '*' also matches across '/'.
        "allow": "/tmp/.uci /tmp/.uci/*",
        "max_entries": "20000",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.realerts = {}

    def walk(self):
        """
        Walk the paths without leaving their filesystem and without visiting
        the same directory twice (/dev/shm is often a symlink to /tmp/shm).
        Yields (path, lstat, is_dir).
        """
        visited = set()
        for root in self.opt_list("paths"):
            try:
                rst = os.stat(root)  # the root itself may be a symlink: follow it
            except OSError:
                continue
            dev = rst.st_dev
            stack = [root]
            while stack:
                d = stack.pop()
                try:
                    dst = os.stat(d) if d == root else os.lstat(d)
                except OSError:
                    continue
                if (dst.st_dev, dst.st_ino) in visited or dst.st_dev != dev:
                    continue
                visited.add((dst.st_dev, dst.st_ino))
                try:
                    names = os.listdir(d)
                except OSError:
                    continue
                for n in names:
                    full = os.path.join(d, n)
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    isdir = stat.S_ISDIR(st.st_mode)
                    yield full, st, isdir
                    if isdir:
                        stack.append(full)

    def run(self):
        allow = self.opt_list("allow")
        budget = self.opt_int("max_entries")
        for full, st, isdir in self.walk():
            budget -= 1
            if budget < 0:
                # Flooding /tmp with junk so the walk never reaches the
                # implant is a technique too: alert on it.
                if self.once("budget"):
                    self.alert("high", "Too many entries in tmpfs: scan incomplete",
                               "Over %d entries. Could be an attempt to hide something; "
                               "check /tmp by hand." % self.opt_int("max_entries"))
                return
            name = os.path.basename(full)
            if match_any(full, allow):
                continue
            if isdir:
                if name.startswith(".") and self.once(("dir", full)):
                    self.alert("high", "Hidden directory in tmpfs: %s" % full, "Path: %s" % full)
                continue
            kind = classify(full, st)
            if kind is None and name.startswith(".") and stat.S_ISREG(st.st_mode):
                kind = "hidden"
            if kind is None:
                continue
            if kind in ("fifo", "hidden"):
                # Once per path: a hidden log that keeps growing shouldn't alert every 15 s.
                if not self.once((full, kind)):
                    continue
                digest = sha256_file(full, follow=False) if kind == "hidden" else ""
            else:
                digest = sha256_file(full, follow=False) or ""
                if not self.once((full, kind, digest)):
                    continue
                n = self.realerts.get(full, 0) + 1
                self.realerts[full] = n
                if n > MAX_REALERTS:
                    continue
            sev = "critical" if kind in ("elf", "fifo") else "high"
            self.alert(sev, "Suspicious file in tmpfs (%s): %s" % (kind, full),
                       "Path: %s\nType: %s\nSize: %d\nMode: %o\nsha256: %s" % (
                           full, kind, st.st_size, st.st_mode, digest or "-"),
                       files=[full] if kind != "fifo" else [])
        if len(self.realerts) > 5000:
            self.realerts.clear()
