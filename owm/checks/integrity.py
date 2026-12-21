"""
Filesystem integrity.

  rom      files that must be identical to the firmware copy in /rom.
           The older backdoor added lines to /etc/init.d/urandom_seed and
           /lib/upgrade/keep.d/netifd: this would have caught it on day one.
           The November 2026 implant replaces /bin/netstat, so the tools
           people use to look for an intruder are on the list too.
  files    persistence files (cron, init, rc.local, SSH keys,
           sysupgrade.conf, keep.d...). Hash baseline, diff as evidence.
  uci      /etc/config/*. Diff with secrets masked.
  overlay  everything changed on top of the firmware ends up in
           /overlay/upper. New or changed files in executable areas. GL's
           firmware already writes there, hence the baseline.

To show a diff we need the previous version: a copy (redacted if it holds
secrets) is kept in snapshot_dir, written only when it changes. Files that
are a secret in themselves, such as private keys, are never copied.
"""

import difflib
import glob
import hashlib
import os
import re

from . import Check
from ..core import (SECRET_WORD, URL_SECRET_RE, HashCache, absolute_link, clean_line, is_secret, log,
                    match_any, read_bytes, read_text, tools)

TEXT_MAX = 64 << 10  # larger files aren't copied for diffing

# UCI options whose values must never show up in logs, diffs or email. A
# quoted value can go on for several lines (certificates, keys), so the match
# runs up to the closing quote, not to the end of the line.
SECRET_OPT_RE = re.compile(
    r"^([ \t]*(?:option|list)[ \t]+['\"]?[\w.-]{0,64}(?:key|pass|secret|token|psk|pin|auth|cred)[\w.-]{0,64}['\"]?[ \t]+)"
    r"(?:'[^']*'|\"[^\"]*\"|[^\n]*)[^\n]*",
    re.IGNORECASE | re.MULTILINE)
PEM_RE = re.compile(r"-----BEGIN ([A-Z ]*PRIVATE KEY)-----.*?(?:-----END \1-----|\Z)", re.DOTALL)
# password = something, in scripts and in configuration files that aren't UCI
ASSIGN_RE = re.compile(r"(?i)^([^#]*?\b[\w.-]{0,64}%s[\w.-]{0,64}[\"']?[ \t]{0,64}[:=][ \t]{0,64})([\"']?)[^\s\"']{3,}\2" % SECRET_WORD)
WORD_RE = re.compile("(?i)" + SECRET_WORD)
LONG_LINE = 2000


def redact_uci(text):
    text = PEM_RE.sub(r"[\1 ***]", SECRET_OPT_RE.sub(r"\1'***'", text))
    return URL_SECRET_RE.sub(r"\1***@", text)


def redact_text(text):
    out = []
    for line in PEM_RE.sub(r"[\1 ***]", text or "").splitlines(True):
        if WORD_RE.search(line):
            line = ASSIGN_RE.sub(r"\1***", line) if len(line) < LONG_LINE else "[long line withheld]\n"
        out.append(line)
    return URL_SECRET_RE.sub(r"\1***@", "".join(out))


def is_text(data):
    return b"\x00" not in data[:4096]


class Snapshots:
    """Copies of small text files so we can diff them later."""

    def __init__(self, ctx):
        self.dir = ctx.cfg.get("general", "snapshot_dir", "/root/openwrtmonitor/snap")
        self.dry = ctx.scan  # --scan writes nothing to disk

    def _path(self, key):
        return os.path.join(self.dir, hashlib.sha256(os.fsencode(key)).hexdigest()[:32])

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
            tmp = self._path(key) + ".new"
            with open(tmp, "w", encoding="utf-8", errors="replace") as f:
                f.write(text)
            os.replace(tmp, self._path(key))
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


def shorten(text, limit):
    """
    Cut a diff that's too long for an email, and say so: a line added at the
    end of a script is exactly what would fall outside.
    """
    if len(text) <= limit:
        return text
    kept = text[:limit].rsplit("\n", 1)[0]
    return "%s\n[cut here: %d more lines. The whole diff is in diff.txt, in the evidence]\n" % (
        kept, text[len(kept) + 1:].count("\n"))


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
        "must_match": "/etc/init.d/urandom_seed /lib/upgrade/keep.d/netifd "
                      "/bin/busybox /bin/netstat /bin/ps /bin/login /bin/ash /bin/sh /usr/bin/top "
                      "/usr/bin/lsof /sbin/procd /sbin/init /sbin/logd /sbin/logread /usr/sbin/logread "
                      "/usr/sbin/dropbear /usr/sbin/crond /usr/bin/lua",
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self.cache = HashCache()

    @staticmethod
    def _text(path):
        try:
            data = read_bytes(path, TEXT_MAX)
        except OSError:
            return None
        return data.decode("utf-8", "replace") if is_text(data) else None

    def run(self):
        rom = self.opt("rom_dir")
        if not os.path.isdir(rom):
            return
        for rel in self.opt_list("must_match"):
            ref, path = rom + rel, self.opt("root") + rel
            want, have = self.cache.entry(ref), self.cache.entry(path)
            if want is None or absolute_link(rel, want) == absolute_link(rel, have):
                self._seen = {k for k in self._seen if k[0] != path}
                continue
            if not self.once((path, have)):
                continue
            old, new = self._text(ref), self._text(path)
            diff = unified(old, new, path) if old is not None and new is not None else ""
            self.alert("critical", "File differs from the original firmware: %s" % path,
                       "Firmware (%s): %s\nNow: %s\n\n%s" % (
                           ref, clean_line(want), clean_line(have or "missing"), shorten(redact_text(diff), 4000)),
                       files=[p for p in (path, (ref, "rom" + rel)) if have or p != path],
                       extra={"diff.txt": redact_text(diff)} if diff else None)
        # Tools the monitor itself refused to run (see Tools in core.py).
        for path, why in sorted(tools.tampered.items()):
            if self.once((path, "tool")):
                self.alert("critical", "Replaced system tool: %s" % path,
                           "%s. The monitor used the firmware copy instead. Don't run it by hand: a replaced "
                           "tool can start the malware again.\nIf you upgraded that package yourself, add it "
                           "to trusted_tools in [general]." % clean_line(why), files=[path])


class FilesCheck(Check):
    name = "files"
    desc = "cron, init, rc.local, SSH keys, keep.d..."
    default_interval = 120
    defaults = {
        "watch": " ".join([
            # Start-up
            "/etc/rc.local", "/etc/inittab", "/etc/preinit", "/lib/preinit/*",
            "/etc/init.d/*", "/etc/rc.d/*", "/etc/uci-defaults/*", "/etc/rc.button/*",
            "/etc/modules.d/*", "/etc/modules-boot.d/*", "/etc/sysctl.conf", "/etc/sysctl.d/*",
            # Things that run on an event: an interface up, a new lease, a login
            "/etc/hotplug.d/**", "/etc/hotplug.json", "/etc/udhcpc.user", "/etc/udhcpc.user.d/*",
            "/etc/firewall.user", "/etc/firewall.d/**", "/usr/share/nftables.d/**",
            "/etc/ppp/ip-up*", "/etc/ppp/ip-up.d/*", "/etc/ppp/ip-down.d/*", "/etc/ppp/options*",
            "/etc/openvpn/scripts/*", "/etc/openvpn.user", "/etc/mwan3.user",
            "/etc/profile", "/etc/profile.d/*", "/etc/shinit", "/root/.profile", "/root/.ashrc",
            "/etc/shells", "/etc/crontabs/*", "/tmp/gl_crontabs/**",
            # Remote access
            "/etc/dropbear/*", "/root/.ssh/*", "/etc/ssh/*", "/etc/rtty_conf",
            # Surviving an upgrade, and where packages come from
            "/etc/sysupgrade.conf", "/lib/upgrade/keep.d/*",
            "/etc/opkg.conf", "/etc/opkg/*.conf", "/etc/opkg/keys/*",
            # Names, web server
            "/etc/hosts", "/etc/dnsmasq.conf", "/etc/dnsmasq.d/*", "/etc/dnsproxy/*",
            "/etc/nginx/**", "/etc/uhttpd.*",
        ]),
        # Hash is watched, content is never copied. Private keys and password
        # files are recognized on their own; this is for anything else.
        "secret": "/etc/dropbear/*host_key* /root/.ssh/id_* /etc/uhttpd.key",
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
            if not e or e == "d":
                continue
            current[p] = e
            if e.startswith("l:"):
                # For a link, the link itself never changes: watch where it goes.
                real = os.path.realpath(p)
                if os.path.isfile(real) and not match_any(real, ignore):
                    current[real] = self.cache.entry(real) or "?"
        diff = self.baseline("hashes", current, scope=[self.opt_list("watch"), ignore])
        for p in current if diff is None else self.learned:
            self._snap(p, secret)
        if diff is None:
            return
        added, removed, changed = diff
        for p in added + changed:
            what = "new" if p in added else "modified"
            sev = "critical" if re.search(
                r"crontab|authorized_keys|rc\.local|keep\.d|sysupgrade|init\.d|rc\.d|inittab|preinit"
                r"|udhcpc\.user|firewall\.user|/opkg", p) else "high"
            extra, body = {}, "File %s: %s\nFingerprint: %s" % (what, clean_line(p), clean_line(current[p]))
            new = self._read(p, secret)
            if new is not None:
                # The stored copy may predate the masking, so it's masked again.
                d = unified(redact_text(self.snaps.get(p)), new, p)
                extra["diff.txt"] = d
                body += "\n\n" + shorten(d, 3000)
            self.alert(sev, "Persistence file %s: %s" % (what, p), body,
                       files=[] if match_any(p, secret) else [p], extra=extra)
            self._snap(p, secret)
        for p in removed:
            self.alert("high", "Watched file deleted: %s" % p, "No longer exists: %s" % clean_line(p))
            self.snaps.drop(p)

    def _read(self, p, secret):
        """Text to show in a diff, with passwords masked, or None if it can't be shown."""
        if match_any(p, secret):
            return None
        try:
            data = read_bytes(p, TEXT_MAX + 1, follow=False)
        except OSError:
            return None
        if len(data) > TEXT_MAX or not is_text(data) or is_secret(p, data):
            return None
        return redact_text(data.decode("utf-8", "replace"))

    def _snap(self, p, secret):
        t = self._read(p, secret)
        if t is not None:
            self.snaps.put(p, t)
        else:
            self.snaps.drop(p)  # versions before 0.3.0 could have copied a private key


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
            current[p] = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
            texts[p] = redact_uci(raw)
        d = self.baseline("hashes", current, scope=[base, ignore])
        for p in texts if d is None else self.learned:
            self.snaps.put("uci:" + p, texts[p])
        if d is None:
            return
        added, removed, changed = d
        for p in added + changed:
            old = redact_uci(self.snaps.get("uci:" + p) or "")
            diff = unified(old, texts[p], p)
            body = shorten(diff, 4000) if diff else "Only the value of a secret option changed (key, password...)."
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
        # The monitor's own data and known noise, relative to upper. Exact on
        # purpose: anything ignored here is a place to hide in. *.pyc isn't
        # listed because Python runs it: OpenWrt ships its library that way.
        "ignore": "/root/openwrtmonitor/openwrtmonitor.db* /root/openwrtmonitor/evidence/*.tar* "
                  "/root/openwrtmonitor/snap/* /root/arpmonitor.db* "
                  "/root/.ash_history /root/.viminfo /root/.lesshst",
        "max_entries": "50000",
        "rom_dir": "/rom",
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
        current, seen = {}, 0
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
            seen += len(paths)
            if seen > budget:
                # Stopping halfway would make the baseline change on its own,
                # and saying nothing would make this a way to hide files.
                if self.once("budget"):
                    self.alert("high", "Too many files in the overlay: not checked",
                               "Over %d files. Raise max_entries in [overlay] if that's normal here." % budget)
                return
            for p in paths:
                rel = p[len(upper):] or "/"
                if match_any(rel, ignore) or match_any(p, ignore):
                    continue
                e = self.cache.entry(p)
                if e:
                    current[rel] = e
        d = self.baseline("entries", current, scope=[self.opt_list("areas"), ignore])
        if d is None:
            self.report_changed(current)
            return
        added, removed, changed = d

        def severity(p):
            serious = current[p] == "w" or current[p].endswith("+suid") or re.match(
                r"^/(s?bin|usr/s?bin|etc/init\.d|etc/rc\.d|lib/(preinit|upgrade|netifd))/", p)
            return "critical" if serious else "high"

        items = [("new", p) for p in added] + [("modified", p) for p in changed]
        items.sort(key=lambda x: severity(x[1]) != "critical")  # the serious ones first
        # Lots of changes at once (package upgrade): a single alert, as serious
        # as the worst of them. Twenty junk files mustn't dilute a new /bin/x.
        if len(items) > 20:
            listing = ["%s %s" % (what, clean_line(p)) for what, p in items]
            self.alert(severity(items[0][1]), "Overlay: %d new or changed files" % len(items),
                       "\n".join(listing[:150]), files=[upper + p for _, p in items[:10]],
                       extra={"list.txt": "\n".join("%s %s" % (x, current[p[1]]) for x, p in
                                                     zip(listing, items)) + "\n"})
            return
        for what, p in items:
            e = current[p]
            title = ("Firmware file deleted (whiteout): %s" % p) if e == "w" else \
                    ("Overlay: %s file %s" % (what, p))
            self.alert(severity(p), title, "Path: %s\nFingerprint: %s%s" % (
                clean_line(p), clean_line(e), "\nIt runs with its owner's privileges (setuid)."
                if e.endswith("+suid") else ""), files=[upper + p] if e.startswith("f:") else [])
        for p in removed:
            log("overlay: gone %s" % p)

    def report_changed(self, current):
        """
        First run: a baseline taken on a router that's already compromised
        learns the intruder as normal. What can be checked at that point is
        the firmware itself, so list the original programs and scripts that
        no longer match /rom and let a person decide.
        """
        rom = self.opt("rom_dir")
        if not os.path.isdir(rom):
            return
        diff, detail, first_boot = [], [], 0
        for p, e in sorted(current.items()):
            ref = self.cache.entry(rom + p)
            if not ref or ref == "d" or not re.match(r"^/(s?bin|usr|lib|www|etc)/", p):
                continue
            if e == "w":
                # These run once on the first boot and OpenWrt deletes them.
                if p.startswith("/etc/uci-defaults/"):
                    first_boot += 1
                else:
                    diff.append("deleted %s" % clean_line(p))
            elif absolute_link(p, ref) != absolute_link(p, e):
                links = " (%s, was %s)" % (e, ref) if "l:" in (e[:2], ref[:2]) else ""
                diff.append("changed %s%s" % (clean_line(p), clean_line(links)))
                if e.startswith("f:") and ref.startswith("f:") and not p.startswith("/usr/lib/opkg/"):
                    detail.append(self._diff(rom + p, self.opt("upper") + p, p))
        if diff:
            total = len(diff)
            full = "\n".join(x for x in detail if x)
            if first_boot:
                diff.append("(and %d first-boot scripts gone from /etc/uci-defaults, which is normal)" % first_boot)
            self.alert("medium", "%d firmware files had already been changed when the baseline was taken" % total,
                       "From now on these count as normal. Settings and upgraded packages show up here too, "
                       "but a program or a start-up script you haven't touched shouldn't.\n\n" +
                       "\n".join(diff[:200]) + "\n\n" + (full if self.ctx.scan else shorten(full, 12000)),
                       extra={"diff.txt": full} if full else None)

    @staticmethod
    def _diff(ref, path, name):
        """What changed in a script, so there's no need to log in to find out. Empty if it can't be shown."""
        try:
            old, new = (read_bytes(x, TEXT_MAX + 1, follow=False) for x in (ref, path))
        except OSError:
            return ""
        if any(len(x) > TEXT_MAX or not is_text(x) or is_secret(name, x) for x in (old, new)):
            return ""
        return unified(redact_text(old.decode("utf-8", "replace")),
                       redact_text(new.decode("utf-8", "replace")), name)
