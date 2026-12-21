"""
Filesystem integrity.

  rom      files that must be identical to the firmware copy in /rom.
           The older backdoor added lines to /etc/init.d/urandom_seed and
           /lib/upgrade/keep.d/netifd: this would have caught it on day one.
  files    persistence files (cron, init, rc.local, SSH keys,
           sysupgrade.conf, keep.d...). Hash baseline, diff as evidence.
  users    users added or removed, extra UID 0, shell and password changes.
  uci      /etc/config/*. Diff with secrets masked.
  overlay  everything changed on top of the firmware ends up in
           /overlay/upper. New or changed files in executable areas. GL's
           firmware already writes there, hence the baseline.

To show a diff we need the previous version: a copy (redacted if it holds
secrets) is kept in snapshot_dir, written only when it changes.
"""

import difflib
import glob
import hashlib
import os
import re

from . import Check
from ..core import HashCache, clean_line, log, match_any, read_bytes, read_text

TEXT_MAX = 64 << 10  # larger files aren't copied for diffing

# UCI options whose values must never show up in logs, diffs or email.
SECRET_OPT_RE = re.compile(
    r"^(\s*(?:option|list)\s+['\"]?[\w.-]*(?:key|pass|secret|token|psk|pin|auth|cred)[\w.-]*['\"]?\s+).*$",
    re.IGNORECASE | re.MULTILINE)


def redact_uci(text):
    return SECRET_OPT_RE.sub(r"\1'***'", text)


def is_text(data):
    return b"\x00" not in data[:4096]


class Snapshots:
    """Copies of small text files so we can diff them later."""

    def __init__(self, ctx):
        self.dir = ctx.cfg.get("general", "snapshot_dir", "/root/openwrtmonitor/snap")
        self.dry = ctx.scan  # --scan writes nothing to disk

    def _path(self, key):
        return os.path.join(self.dir, hashlib.sha256(key.encode()).hexdigest()[:32])

    def get(self, key):
        try:
            return read_text(self._path(key), TEXT_MAX)
        except OSError:
            return None

    def put(self, key, text):
        if self.dry or self.get(key) == text:
            return
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            with open(self._path(key), "w", encoding="utf-8") as f:
                f.write(text)
        except OSError as e:
            log("snapshot %s: %s" % (key, e))

    def drop(self, key):
        if self.dry:
            return
        try:
            os.unlink(self._path(key))
        except OSError:
            pass


def unified(old, new, name):
    return "".join(difflib.unified_diff(
        (old or "").splitlines(True), (new or "").splitlines(True),
        "before/" + name.lstrip("/"), "now/" + name.lstrip("/"), n=2))


def expand(patterns):
    """Expand globs (with recursive **). Existing paths only."""
    out = set()
    for p in patterns:
        out.update(glob.glob(p, recursive=True))
    return sorted(out)


class RomCheck(Check):
    name = "rom"
    desc = "files that must match /rom"
    default_interval = 300
    defaults = {
        "rom_dir": "/rom",
        "root": "",  # prefix for the live system (tests only)
        "must_match": "/etc/init.d/urandom_seed /lib/upgrade/keep.d/netifd",
    }

    def run(self):
        rom = self.opt("rom_dir")
        if not os.path.isdir(rom):
            return
        for rel in self.opt_list("must_match"):
            ref, path = rom + rel, self.opt("root") + rel
            if not os.path.exists(ref):
                continue
            try:
                same = read_bytes(ref, 4 << 20) == read_bytes(path, 4 << 20, follow=False)
            except OSError:
                same = False
            if same:
                self._seen.discard(path)
                continue
            if not self.once(path):
                continue
            try:
                diff = unified(read_text(ref), read_text(path), path)
            except OSError:
                diff = "(missing or unreadable)"
            self.alert("critical", "File differs from the original firmware: %s" % path,
                       "The file doesn't match its copy in %s.\n\n%s" % (rom, diff[:4000]),
                       files=[path, (ref, "rom" + path)], extra={"diff.txt": diff})


class FilesCheck(Check):
    name = "files"
    desc = "cron, init, rc.local, SSH keys, keep.d..."
    default_interval = 120
    defaults = {
        "watch": " ".join([
            "/etc/rc.local", "/etc/profile", "/etc/shells", "/etc/hosts",
            "/etc/sysupgrade.conf", "/lib/upgrade/keep.d/*",
            "/etc/crontabs/*", "/tmp/gl_crontabs/**",
            "/etc/dropbear/*", "/root/.ssh/*",
            "/etc/init.d/*", "/etc/rc.d/*", "/etc/hotplug.d/**",
            "/etc/uci-defaults/*", "/etc/nginx/**",
        ]),
        # Hash is watched, content is never copied.
        "secret": "/etc/dropbear/*host_key* /root/.ssh/id_*",
        "ignore": "",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.cache = HashCache()
        self.snaps = Snapshots(ctx)

    def run(self):
        ignore, secret = self.opt_list("ignore"), self.opt_list("secret")
        current = {}
        for p in expand(self.opt_list("watch")):
            if match_any(p, ignore):
                continue
            e = self.cache.entry(p)
            if e and e != "d":
                current[p] = e
        diff = self.baseline("hashes", current)
        if diff is None:
            for p in current:
                self._snap(p, secret)
            return
        added, removed, changed = diff
        for p in added + changed:
            what = "new" if p in added else "modified"
            sev = "critical" if re.search(r"crontab|authorized_keys|rc\.local|keep\.d|sysupgrade|init\.d|rc\.d", p) else "high"
            extra, body = {}, "File %s: %s\nFingerprint: %s" % (what, p, current[p])
            if not match_any(p, secret):
                new = self._read(p)
                if new is not None:
                    d = unified(self.snaps.get(p), new, p)
                    extra["diff.txt"] = d
                    body += "\n\n" + d[:3000]
            self.alert(sev, "Persistence file %s: %s" % (what, p), body,
                       files=[] if match_any(p, secret) else [p], extra=extra)
            self._snap(p, secret)
        for p in removed:
            self.alert("high", "Watched file deleted: %s" % p, "No longer exists: %s" % p)
            self.snaps.drop(p)

    def _read(self, p):
        try:
            data = read_bytes(p, TEXT_MAX + 1, follow=False)
        except OSError:
            return None
        if len(data) > TEXT_MAX or not is_text(data):
            return None
        return data.decode("utf-8", "replace")

    def _snap(self, p, secret):
        if match_any(p, secret):
            return
        t = self._read(p)
        if t is not None:
            self.snaps.put(p, t)


class UsersCheck(Check):
    name = "users"
    desc = "users, groups, UID 0 and passwords"
    default_interval = 60
    defaults = {"passwd": "/etc/passwd", "group": "/etc/group", "shadow": "/etc/shadow"}

    @staticmethod
    def parse(text, n):
        out = {}
        for line in text.splitlines():
            f = line.split(":")
            if len(f) >= n and f[0]:
                out[clean_line(f[0], 64)] = f
        return out

    def run(self):
        try:
            pw = self.parse(read_text(self.opt("passwd")), 7)
            gr = self.parse(read_text(self.opt("group")), 4)
        except OSError:
            return
        # UID 0 other than root: absolute, always alerts.
        for u, f in pw.items():
            if f[2] == "0" and u != "root" and self.once(("uid0", u)):
                self.alert("critical", "User with UID 0 other than root: %s" % u,
                           "Line: %s" % clean_line(":".join(f)), files=[self.opt("passwd")])
        users = {u: "%s:%s:%s" % (f[2], f[5], f[6]) for u, f in pw.items()}  # uid:home:shell
        d = self.baseline("passwd", users)
        if d:
            added, removed, changed = d
            for u in added:
                self.alert("critical", "New user: %s" % u, "uid:home:shell = %s" % users[u],
                           files=[self.opt("passwd")])
            for u in removed:
                self.alert("high", "User deleted: %s" % u, "")
            for u in changed:
                self.alert("high", "User modified: %s" % u, "uid:home:shell = %s" % users[u],
                           files=[self.opt("passwd")])
        groups = {g: "%s:%s" % (f[2], f[3]) for g, f in gr.items()}  # gid:members
        d = self.baseline("group", groups)
        if d and (d[0] or d[2]):
            self.alert("high", "Groups changed", "New: %s\nModified: %s" % (
                ", ".join(d[0]) or "-", ", ".join("%s=%s" % (g, groups[g]) for g in d[2]) or "-"),
                files=[self.opt("group")])
        # Passwords: only a hash of the field is stored, never the field itself.
        try:
            sh = self.parse(read_text(self.opt("shadow")), 2)
        except OSError:
            return
        pwd = {u: hashlib.sha256(f[1].encode()).hexdigest()[:16] for u, f in sh.items()}
        d = self.baseline("shadow", pwd)
        if d and d[2]:
            self.alert("high", "Password changed: %s" % ", ".join(d[2]),
                       "Password hash changed for: %s" % ", ".join(d[2]))


class UciCheck(Check):
    name = "uci"
    desc = "/etc/config changes with secrets masked"
    default_interval = 120
    defaults = {"dir": "/etc/config", "ignore": ""}

    def __init__(self, ctx):
        super().__init__(ctx)
        self.snaps = Snapshots(ctx)

    def run(self):
        base = self.opt("dir")
        ignore = self.opt_list("ignore")
        current, texts = {}, {}
        try:
            names = sorted(os.listdir(base))
        except OSError:
            return
        for n in names:
            p = os.path.join(base, n)
            if not os.path.isfile(p) or match_any(n, ignore) or match_any(p, ignore):
                continue
            try:
                raw = read_text(p, 4 << 20)
            except OSError:
                continue
            current[p] = hashlib.sha256(raw.encode()).hexdigest()
            texts[p] = redact_uci(raw)
        d = self.baseline("hashes", current)
        if d is None:
            for p, t in texts.items():
                self.snaps.put("uci:" + p, t)
            return
        added, removed, changed = d
        for p in added + changed:
            old = self.snaps.get("uci:" + p)
            diff = unified(old, texts[p], p)
            body = diff[:4000] if diff else "Only the value of a secret option changed (key, password...)."
            self.alert("high", "Config %s: %s" % ("added" if p in added else "modified", p),
                       body, extra={"diff.txt": diff or body})
            self.snaps.put("uci:" + p, texts[p])
        for p in removed:
            self.alert("high", "Config deleted: %s" % p, "")
            self.snaps.drop("uci:" + p)


class OverlayCheck(Check):
    name = "overlay"
    desc = "new or changed files in /overlay/upper"
    default_interval = 600
    defaults = {
        "upper": "/overlay/upper",
        # Executable or boot areas, relative to upper.
        "areas": "bin sbin lib usr www etc/init.d etc/rc.d etc/hotplug.d etc/uci-defaults "
                 "etc/rc.local etc/profile etc/crontabs etc/sysupgrade.conf root",
        # The monitor's own data and known noise.
        "ignore": "*/root/openwrtmonitor* */root/arpmonitor.db* */__pycache__/* *.pyc "
                  "*/root/.ash_history */root/.viminfo */root/.lesshst",
        "max_entries": "50000",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.cache = HashCache()

    def run(self):
        upper = self.opt("upper")
        if not os.path.isdir(upper):
            return
        ignore = self.opt_list("ignore")
        budget = self.opt_int("max_entries")
        current = {}
        for area in self.opt_list("areas"):
            top = os.path.join(upper, area)
            if os.path.isfile(top) or os.path.islink(top):
                paths = [top]
            elif os.path.isdir(top):
                paths = []
                for dp, dns, fns in os.walk(top, followlinks=False):
                    paths.extend(os.path.join(dp, x) for x in fns)
                    paths.extend(os.path.join(dp, x) for x in dns if os.path.islink(os.path.join(dp, x)))
                    if len(paths) > budget:
                        break
            else:
                continue
            for p in paths:
                if match_any(p, ignore):
                    continue
                e = self.cache.entry(p)
                if e:
                    current[p[len(upper):] or "/"] = e
        d = self.baseline("entries", current)
        if not d:
            return
        added, removed, changed = d
        items = [("new", p) for p in added] + [("modified", p) for p in changed]
        # Lots of changes at once (package upgrade): a single alert.
        if len(items) > 20:
            self.alert("high", "Overlay: %d new or changed files" % len(items),
                       "\n".join("%s %s" % x for x in items[:200]),
                       files=[upper + p for _, p in items[:10]])
            return
        for what, p in items:
            e = current[p]
            sev = "critical" if e == "w" or re.match(r"^/(s?bin|usr/s?bin|etc/init\.d|etc/rc\.d)/", p) else "high"
            title = ("Firmware file deleted (whiteout): %s" % p) if e == "w" else \
                    ("Overlay: %s file %s" % (what, p))
            self.alert(sev, title, "Path: %s\nFingerprint: %s" % (p, e),
                       files=[upper + p] if e.startswith("f:") else [])
        for p in removed:
            log("overlay: gone %s" % p)
