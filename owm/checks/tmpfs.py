"""
tmpfs: executables, scripts, FIFOs and hidden files in /tmp, /dev and /dev/shm.

On OpenWrt /var is a symlink to /tmp, so /var/run is covered too.
The November 2026 implant used /tmp/.log and the reverse shell used the
FIFO /tmp/f; the older backdoor dropped its second stage in /tmp/ujaild.

/dev should only hold devices, so any ordinary file in it is reported.

Two allowlists: 'allow' is for hidden files and folders, 'allow_exec' for
programs and scripts. They're separate so that allowing a folder with data
doesn't turn it into a place to hide a binary. An entry in allow_exec can be
limited to one type, as in executable:/tmp/x.json: if a real program or a
script turns up at that path, it still alerts.

No baseline: tmpfs is wiped on every boot. Anything not allowlisted alerts,
once per path for the life of the process (ELF files and scripts also when
their content changes, up to 3 times). To tune the allowlist:
openwrtmonitord --scan.

Doesn't cross into other filesystems: a USB drive mounted under /tmp isn't walked.
"""

import os
import stat

from . import Check
from .ioc import known_sha256
from ..core import clean_line, match_any, read_bytes, sha256_file

ELF_MAGIC = b"\x7fELF"
LUA_MAGIC = b"\x1bLua"  # compiled Lua: what the older backdoor's loader is made of
LUCI_CACHE = "/tmp/luci-modulecache/"  # LuCI keeps compiled Lua here
RUNNABLE = ("elf", "lua", "script", "executable")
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
    if head == LUA_MAGIC and not path.startswith(LUCI_CACHE):
        return "lua"
    if head[:2] == b"#!":
        return "script"
    if st.st_mode & 0o111:
        return "executable"
    return None


def allowed_as(path, kind, entries):
    """True if an entry covers this path: 'pattern' (programs and scripts) or 'type:pattern'."""
    for e in entries:
        want, sep, pattern = e.partition(":")
        if e.startswith("/") or not sep:
            want, pattern = "", e
        if (want == kind or (not want and kind in RUNNABLE)) and match_any(path, [pattern]):
            return True
    return False


class TmpfsCheck(Check):
    name = "tmpfs"
    desc = "programs, scripts, FIFOs and hidden files in /tmp and /dev"
    default_interval = 15
    defaults = {
        "paths": "/tmp /dev /dev/shm",
        # Legit paths seen on a freshly reset GL-MT5000 running 4.9.2.
        # fnmatch patterns; '*' also matches across '/'.
        "allow": "/tmp/.uci /tmp/.uci/*",
        "allow_exec": "",
        # What GL's own firmware leaves there, by type. Kept apart from
        # allow_exec so that it also applies with an older configuration file.
        # 'executable' is a data file that happens to have the x bit.
        "allow_firmware": "executable:/tmp/run/modem/operator-config.json "
                          "executable:/tmp/run/modem/apns-full-conf-*.json.gz "
                          "executable:/tmp/lock/throttle_dnsmasq_reload.lock "
                          "executable:/tmp/gl_crontabs/crontabs.d/* "  # contents watched by 'files'
                          "script:/tmp/run/vpn_tmp_dir/vpn_hotplug.ipt "
                          "fifo:/tmp/gl_nas/pipe_disk_remove fifo:/tmp/gl_nas/pipe_disk_safe_remove "
                          "fifo:/tmp/gl_nas/pipe_disk_add_remove",
        "max_entries": "20000",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.realerts = {}
        self.hashes = known_sha256(self.cfg)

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
        allow_exec = self.opt_list("allow_exec") + self.opt_list("allow_firmware")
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
            allowed = match_any(full, allow)
            if isdir:
                if name.startswith(".") and not allowed and self.once(("dir", full)):
                    self.alert("high", "Hidden directory in tmpfs: %s" % full, "Path: %s" % clean_line(full))
                continue
            kind = classify(full, st)
            if kind and allowed_as(full, kind, allow_exec):
                continue
            if kind is None and stat.S_ISREG(st.st_mode) and not allowed:
                if name.startswith("."):
                    kind = "hidden"
                elif full.startswith("/dev/") and not full.startswith("/dev/shm/"):
                    kind = "file in /dev"
            if kind is None or (kind == "fifo" and allowed):
                continue
            if kind in ("fifo", "hidden", "file in /dev"):
                # Once per path: a hidden log that keeps growing shouldn't alert every 15 s.
                if not self.once((full, kind)):
                    continue
                digest = sha256_file(full, follow=False) if kind != "fifo" else ""
            else:
                digest = sha256_file(full, follow=False) or ""
                if not self.once((full, kind, digest)):
                    continue
                n = self.realerts.get(full, 0) + 1
                self.realerts[full] = n
                if n > MAX_REALERTS:
                    continue
            sev = "critical" if kind in ("elf", "lua", "fifo") else "high"
            title = "Suspicious file in tmpfs (%s): %s" % (kind, full)
            known = self.hashes.get(digest)
            if known:
                sev, title = "critical", "Known malware: %s" % full
            self.alert(sev, title, "%sPath: %s\nType: %s\nSize: %d\nMode: %o\nsha256: %s" % (
                known + "\n" if known else "", clean_line(full), kind, st.st_size, st.st_mode, digest or "-"),
                files=[full] if kind != "fifo" else [])
        if len(self.realerts) > 5000:
            self.realerts.clear()
