"""
openwrtmonitor core: configuration, state, sanitizing, evidence and email.

Copyright (C) 2026 Jorge Louzao Penalva
License: GNU AGPL v3. See LICENSE.

Written for Python 3.9 (OpenWrt 21.02), using only what python3-light,
python3-email, python3-urllib (email needs it) and python3-sqlite3 ship.

Rules the whole codebase follows:
  - Nothing is written to the eMMC unless something changed: new state, a new
    alert or new evidence. Everything else lives in memory.
  - Everything coming from outside (files, processes, logs, leases) is
    untrusted and gets sanitized before it reaches logs, the database or email.
  - A failing check never takes the daemon down.
  - An alert is never lost because something around it failed: if evidence
    can't be saved or the disk is full, the alert still goes out by email.
  - No program that differs from the firmware's own copy is ever run.
"""

import configparser
import errno
import fnmatch
import glob
import hashlib
import io
import json
import os
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import tarfile
import threading
import time
from email.message import EmailMessage

VERSION = "0.3.2"

# Set on SIGTERM/SIGINT. Long loops check it so they can exit quickly.
stop = threading.Event()

SEVERITIES = ("info", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def log(msg):
    """procd sends stderr to syslog (logread -e openwrtmonitord)."""
    print(clean_text(msg, 1000), file=sys.stderr, flush=True)


# --- Sanitizing --------------------------------------------------------------

# ASCII/C1 control chars plus invisible and direction (bidi) characters: with
# those, a name can look different in an email from what it really is.
CTRL_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
SURROGATE_RE = re.compile("[\ud800-\udfff]")
MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9._@-]{1,15}$")  # IFNAMSIZ = 16 including NUL
HOST_BAD_RE = re.compile(r"[^A-Za-z0-9._-]")
HOST_MAX = 63  # max length of a DNS label
IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


def clean_text(value, maxlen=4000):
    """Multi-line text without control characters (except \\n and \\t), truncated."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    # File names that aren't valid UTF-8 reach us as lone surrogates, and
    # those can't be stored in SQLite or put in an email: a file called
    # "\xff" was enough to make its own alert blow up. Show them escaped.
    value = SURROGATE_RE.sub(lambda m: "\\x%02x" % (ord(m.group()) & 0xff), str(value))
    return CTRL_RE.sub("?", value)[:maxlen]


def clean_line(value, maxlen=300):
    """A single line: no line breaks or control chars. For subjects and short fields."""
    return clean_text(value, maxlen).replace("\n", " ").replace("\t", " ")


# Names whose value is a secret, on command lines and in environments.
# "bypass" and "passthrough" aren't: masking them hid harmless lines of GL's scripts.
SECRET_WORD = (r"(?:password|passwd|passphrase|(?<!\bby)(?<!_by)pass(?!through)|secret|token|psk|api_?key|private_?key|auth_?key)")
# Every repetition is bounded: with an open-ended one, a crafted line can keep
# the regex engine busy for minutes, and the monitor with it.
CMD_SECRET_RE = re.compile(r"(?i)(?<![\w])((?:--?)?[\w.-]{0,64}%s)(\s+|=)(\"[^\"]*\"|'[^']*'|\S+)" % SECRET_WORD)
URL_SECRET_RE = re.compile(r"(://[^/\s:@]{1,256}:)[^@\s/]{1,256}@")
ENV_SECRET_RE = re.compile(r"(?i)^([\w.-]{0,64}(?:pass|secret|token|psk|key|cred|auth)[\w.-]{0,64})=.*$", re.MULTILINE)


def redact_cmd(text):
    """Command line with passwords masked. pppd, for one, gets the ISP password as an argument."""
    text = CMD_SECRET_RE.sub(r"\1\2***", text)
    return URL_SECRET_RE.sub(r"\1***@", text)


def redact_env(data):
    """/proc/<pid>/environ as text, one variable per line, secrets masked."""
    text = data.replace(b"\x00", b"\n").decode("utf-8", "replace")
    return URL_SECRET_RE.sub(r"\1***@", ENV_SECRET_RE.sub(r"\1=***", text))


# Files whose content never leaves the place where it is: not into evidence,
# not into diffs, not into snapshots. By name, and by what's inside.
SECRET_PATHS = ("*/dropbear/*host_key*", "*/.ssh/id_*", "*/shadow", "*/shadow-", "*.key",
                "*/msmtprc", "*/.msmtprc", "*/chap-secrets", "*/pap-secrets", "*/rtty.ini", "*/rtty_conf")
SECRET_DATA_RE = re.compile(rb"PRIVATE KEY-----|openssh-key-v1|(?m:^[ \t]{0,64}(?:PrivateKey|PresharedKey)[ \t]{0,64}=)")


def is_secret(path, data=b""):
    return match_any(path, SECRET_PATHS) or bool(SECRET_DATA_RE.search(data))


def clean_mac(value):
    """Lowercase MAC as aa:bb:cc:dd:ee:ff, or None if invalid."""
    mac = (value or "").strip().lower()
    if not MAC_RE.match(mac) or mac in IGNORED_MACS:
        return None
    return mac


def clean_ip(value):
    """Canonical IPv4 (no leading zeros, octets 0-255), or None."""
    value = (value or "").strip()
    parts = value.split(".")
    if len(parts) != 4:
        return None
    for p in parts:
        if not p.isascii() or not p.isdigit() or len(p) > 3:
            return None
        if (len(p) > 1 and p[0] == "0") or int(p) > 255:
            return None
    return value


def clean_iface(value):
    """Valid Linux interface name, or '?' if it isn't one."""
    return value if IFACE_RE.match(value or "") else "?"


def clean_host(value):
    """Hostname safe for logs and email: [A-Za-z0-9._-], 63 chars max."""
    if not value or value == "*":
        return ""
    return HOST_BAD_RE.sub("_", value)[:HOST_MAX]


# --- System helpers ----------------------------------------------------------

MAX_READ = 1 << 20  # default 1 MiB when reading text files


def open_regular(path, follow=True):
    """
    Open a file only if it is a regular file. With O_NONBLOCK, opening a FIFO
    doesn't block, and the fstat that follows rejects it. Without this,
    anyone swapping a file for a FIFO between our lstat and open would hang
    the daemon forever. follow=False refuses symlinks (O_NOFOLLOW).
    /proc files are regular as far as fstat is concerned, so they work too.
    """
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    if not follow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def read_bytes(path, maxbytes=MAX_READ, follow=True):
    with open_regular(path, follow) as f:
        return f.read(maxbytes)


def read_text(path, maxbytes=MAX_READ, follow=True):
    """Read text without choking on the encoding. Raises OSError if it can't."""
    return read_bytes(path, maxbytes, follow).decode("utf-8", "replace")


def run(cmd, timeout=20, maxbytes=4 * MAX_READ):
    """
    Run a command and return its stdout as text. Never raises: if the
    command is missing or fails, returns "". No shell, always an argv list.
    """
    try:
        out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, timeout=timeout,
                             executable=tools.pick(cmd[0]))
        return out.stdout[:maxbytes].decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def which(name):
    for d in os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").split(":"):
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def sha256_file(path, maxbytes=64 << 20, follow=True):
    """Hex sha256, or None if unreadable. Huge files: only the beginning."""
    h = hashlib.sha256()
    try:
        with open_regular(path, follow) as f:
            left = maxbytes
            while left > 0:
                chunk = f.read(min(1 << 16, left))
                if not chunk:
                    break
                h.update(chunk)
                left -= len(chunk)
    except OSError:
        return None
    return h.hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


class HashCache:
    """
    Avoids rehashing: if (inode, size, mtime, ctime, mode) hasn't changed,
    return the previous hash. Lives in memory.
    """

    def __init__(self):
        self._c = {}

    def entry(self, path):
        """
        Return a stable fingerprint of the path:
          'f:<sha256>'  regular file ('+suid' at the end if setuid or setgid)
          'l:<target>'  symlink
          'd'           directory
          'w'           overlayfs whiteout (a file from /rom was deleted)
          'p' / 's' / 'c' / 'b'  fifo, socket, device
        None if it no longer exists.
        """
        try:
            st = os.lstat(path)
        except OSError:
            self._c.pop(path, None)
            return None
        mode = st.st_mode
        if stat.S_ISLNK(mode):
            try:
                return "l:" + os.readlink(path)
            except OSError:
                return None
        if stat.S_ISDIR(mode):
            return "d"
        if stat.S_ISFIFO(mode):
            return "p"
        if stat.S_ISSOCK(mode):
            return "s"
        if stat.S_ISCHR(mode):
            return "w" if st.st_rdev == 0 else "c"
        if stat.S_ISBLK(mode):
            return "b"
        # ctime is what matters here: mtime can be set back with touch, so a
        # file patched in place (same size, same inode) with its old date
        # restored would look untouched. ctime can't be set by hand.
        fp = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, mode)
        old = self._c.get(path)
        if old and old[0] == fp:
            return old[1]
        h = sha256_file(path, follow=False)
        if h is None:
            return None
        val = "f:" + h
        if mode & (stat.S_ISUID | stat.S_ISGID):
            val += "+suid"
        self._c[path] = (fp, val)
        return val


def absolute_link(path, entry):
    """
    A link fingerprint with its target made absolute, as seen from 'path'.
    The firmware ships /bin/login -> busybox and opkg rewrites it as
    /bin/login -> /bin/busybox: the same link, written another way.
    """
    if entry and entry.startswith("l:"):
        return "l:" + os.path.normpath(os.path.join(os.path.dirname(path), entry[2:]))
    return entry


class Tools:
    """
    Decides which binary to run for a command.

    The November 2026 implant replaces /bin/netstat with a script, and
    running that script starts the malware again. So before running anything
    we compare it with the firmware's read-only copy in /rom. If it differs,
    the copy in /rom is what gets run, and the difference is reported.

    Programs that aren't in the firmware (msmtp, or anything else installed
    with opkg) can't be compared and are run as they are. If you upgraded a
    firmware package on purpose, list it in [general] trusted_tools.
    """

    def __init__(self, rom="/rom"):
        self.rom = rom
        self.trusted = set()
        self.tampered = {}  # path -> why; the rom check turns these into alerts
        self._hash = HashCache()

    def _links(self, path, root=""):
        """The path and every symlink hop after it, resolved inside 'root'."""
        hops = [path]
        for _ in range(8):
            try:
                target = os.readlink(root + hops[-1])
            except OSError:
                break
            hops.append(os.path.normpath(os.path.join(os.path.dirname(hops[-1]), target)))
        return hops

    def check(self, path):
        """None if the tool is as shipped or can't be compared; otherwise, what's wrong."""
        if self.rom and os.path.lexists(self.rom + path):
            for hop in self._links(path, self.rom):
                ref = absolute_link(hop, self._hash.entry(self.rom + hop))
                live = absolute_link(hop, self._hash.entry(hop))
                if ref is not None and ref != live:
                    return "%s differs from %s%s" % (hop, self.rom, hop)
        return None

    def pick(self, name):
        path = name if "/" in name else which(name)
        if not path:
            return name  # not found: let subprocess raise
        why = self.check(path)
        if why is None or path in self.trusted or os.path.basename(path) in self.trusted:
            return path
        if path not in self.tampered:
            self.tampered[path] = why
            log("not running %s: %s. Using the firmware copy" % (path, why))
        return self.rom + self._links(path, self.rom)[-1]


tools = Tools()


def match_any(path, patterns):
    return any(fnmatch.fnmatchcase(path, p) for p in patterns)


def now_str():
    return time.strftime("%Y-%m-%d %H:%M:%S")


# --- Configuration -----------------------------------------------------------

class Config:
    """
    INI file. Each check has its own section with 'enabled' and 'interval'.
    Defaults come from each check; the file only overrides them.
    """

    def __init__(self, path=None):
        self.cp = configparser.ConfigParser(interpolation=None)
        self.cp.optionxform = str  # keep key case as written
        self.path = path
        if path:
            with open(path, encoding="utf-8") as f:
                self.cp.read_file(f)

    def get(self, section, key, default=""):
        try:
            return self.cp.get(section, key)
        except (configparser.NoSectionError, configparser.NoOptionError):
            return default

    def getint(self, section, key, default):
        try:
            return int(self.get(section, key, str(default)))
        except ValueError:
            return default

    def getbool(self, section, key, default):
        v = self.get(section, key, "").strip().lower()
        if not v:
            return default
        return v in ("1", "yes", "true", "on")

    def getlist(self, section, key, default=()):
        """List separated by spaces, commas or newlines."""
        v = self.get(section, key, None)
        if v is None:
            return list(default)
        return [x for x in re.split(r"[\s,]+", v) if x]

    def getlines(self, section, key, default=()):
        """One entry per line (for regexes that contain spaces)."""
        v = self.get(section, key, None)
        if v is None:
            return list(default)
        return [x.strip() for x in v.splitlines() if x.strip()]

    def items(self, section):
        try:
            return self.cp.items(section)
        except configparser.NoSectionError:
            return []


# --- Persistent state --------------------------------------------------------

class State:
    """
    SQLite on the eMMC. JSON key/value store with an in-memory cache: set()
    only writes if the value changed and commit() only if something is pending.
    Alerts are stored with a 'notified' flag so email can be retried.

    Writes never raise. If the eMMC is full or the database breaks, the
    checks keep working from memory and alerts still go out: filling the disk
    must not be a way to blind the monitor.
    """

    def __init__(self, path):
        self.path = path
        self.recovered = ""   # where a broken database was moved, if any
        self.broken = ""      # last write error, cleared when a commit works
        self._cache, self._dirty, self._retry = {}, False, set()
        try:
            self._open()
        except sqlite3.DatabaseError as e:
            # Power cut in the middle of a write, or someone tampering.
            # Dying here would burn procd's respawns and leave nothing running.
            if path == ":memory:":
                raise
            self.recovered = "%s.broken-%d" % (path, int(time.time()))
            log("database unusable (%s): moved to %s" % (e, self.recovered))
            try:
                self.db.close()
                os.replace(path, self.recovered)
            except OSError:
                self.path = ":memory:"
            self._open()

    def _open(self):
        self.db = sqlite3.connect(self.path)
        self.db.execute("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS alerts (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts TEXT NOT NULL, check_name TEXT NOT NULL, severity TEXT NOT NULL,
                   title TEXT NOT NULL, body TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '',
                   notified INTEGER NOT NULL DEFAULT 0)"""
        )
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS hosts (
                   mac TEXT PRIMARY KEY, ip TEXT NOT NULL, iface TEXT,
                   hostname TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL,
                   last_seen TEXT NOT NULL, notified INTEGER NOT NULL DEFAULT 1)"""
        )
        self.db.commit()
        self._cache = {k: v for k, v in self.db.execute("SELECT key, value FROM kv")}

    def _failed(self, e):
        if not self.broken:
            log("can't write to %s: %s" % (self.path, e))
        self.broken = str(e)

    def has(self, key):
        return key in self._cache

    def get(self, key, default=None):
        raw = self._cache.get(key)
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except ValueError:
            return default

    def set(self, key, value):
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"))
        if self._cache.get(key) == raw:
            return False
        self._cache[key] = raw
        if self.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (key, raw)) is None:
            self._retry.add(key)  # written again on the next commit()
        return True

    def execute(self, sql, args=()):
        """Returns the cursor, or None if a write failed. Reads do raise."""
        if sql.lstrip().upper().startswith("SELECT"):
            return self.db.execute(sql, args)
        try:
            cur = self.db.execute(sql, args)
        except sqlite3.Error as e:
            self._failed(e)
            return None
        self._dirty = True
        return cur

    def commit(self):
        """True if everything pending is on disk."""
        if not self._dirty and not self._retry:
            return True
        try:
            for key in list(self._retry):
                self.db.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
                                (key, self._cache[key]))
            self.db.commit()
        except sqlite3.Error as e:
            self._failed(e)
            return False
        self._dirty, self.broken = False, ""
        self._retry.clear()
        return True

    def close(self):
        self.commit()
        self.db.close()


# --- Evidence ----------------------------------------------------------------

class Evidence:
    """
    Packs what you need to analyze an alert into a .tar.gz: metadata, a copy
    of the files involved and a system snapshot (processes, sockets, log,
    firewall, conntrack). Built in memory and written to the eMMC in one go.

    So an attacker can't fill the eMMC by triggering alerts, there's an
    hourly limit and a total quota with rotation (oldest files go first).

    Files holding secrets (private keys, password files) are never copied:
    evidence also travels by email. Not even their hash, because with it a
    weak password can be guessed.
    """

    FILE_MAX = 8 << 20    # cap per copied file
    TOTAL_MAX = 32 << 20  # cap per archive, since it's built in memory

    def __init__(self, cfg):
        self.dir = cfg.get("general", "evidence_dir", "/root/openwrtmonitor/evidence")
        self.max_mb = cfg.getint("general", "evidence_max_mb", 200)
        self.per_hour = cfg.getint("general", "evidence_per_hour", 30)
        self.per_check = cfg.getint("general", "evidence_per_check_hour", 6)
        self.enabled = cfg.getbool("general", "evidence", True)
        self._recent = []  # (monotonic time, check) of recent evidence
        self._seq = 0
        self._snap = (None, "")  # (when, name of the archive holding the snapshot)

    def _allowed(self, check):
        """Global and per-check limit: a burst from one check can't use up the rest."""
        # Monotonic clock in every limit: with the wall clock, setting the date
        # forward and back again would leave a limit closed for years.
        now = time.monotonic()
        self._recent = [(t, c) for t, c in self._recent if now - t < 3600]
        return (len(self._recent) < self.per_hour and
                sum(1 for _, c in self._recent if c == check) < self.per_check)

    @staticmethod
    def _add(tar, name, data):
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mtime = int(time.time())
        info.mode = 0o600
        tar.addfile(info, io.BytesIO(data))

    def snapshot(self):
        """
        System snapshot at alert time. Processes and sockets are read from
        /proc, not from ps and netstat: those are the first tools an implant
        replaces, and running a replaced one can start it again.
        """
        from . import proc
        snap = {
            "ps.txt": proc.ps_text(),
            "sockets.txt": proc.sockets_text(),
            "logread.txt": run(["logread"]),
            "firewall.txt": run(["iptables-save"]) + run(["ip6tables-save"]) +
            (run(["nft", "list", "ruleset"]) if which("nft") else ""),
        }
        for name, path in (("uptime.txt", "/proc/uptime"), ("nf_conntrack.txt", "/proc/net/nf_conntrack"),
                           ("mountinfo.txt", "/proc/self/mountinfo"), ("modules.txt", "/proc/modules")):
            try:
                snap[name] = read_text(path, 512 << 10)
            except OSError:
                pass
        return snap

    def _copy(self, src):
        """(data to store, sha256 of the original, note). Secrets are replaced by a note."""
        st = os.lstat(src)
        info = "%s mode=%o uid=%d gid=%d size=%d mtime=%s ctime=%s\n" % (
            clean_line(src), st.st_mode, st.st_uid, st.st_gid, st.st_size,
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_ctime)))
        data = b""
        if src.startswith("/proc/"):
            data = read_bytes(src, self.FILE_MAX)  # works for deleted exes too
            if src.endswith("/environ"):
                data = redact_env(data).encode("utf-8", "replace")
            elif src.endswith("/cmdline"):
                data = redact_cmd(data.replace(b"\x00", b" ").decode("utf-8", "replace")).encode("utf-8", "replace")
        elif stat.S_ISREG(st.st_mode):
            data = read_bytes(src, self.FILE_MAX, follow=False)
        elif stat.S_ISLNK(st.st_mode):
            data = os.fsencode(os.readlink(src))
        digest = hashlib.sha256(data).hexdigest()
        if not src.startswith("/proc/") and is_secret(src, data):
            data, digest = b"[content withheld: this file holds a secret]\n", "withheld"
        return data, digest, info

    def collect(self, check, title, details, files=(), extra=None):
        """
        files: list of (source_path, name_in_archive) or bare paths.
        extra: dict name -> text with check-specific data (diffs...).
        Returns (archive path, sha256 of the archive), or ("", "") if it
        couldn't or shouldn't be saved.
        """
        if not self.enabled:
            return "", ""
        if not self._allowed(check):
            log("evidence skipped, hourly limit reached: %s" % title)
            return "", ""
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        prefix, name = time.strftime("%Y%m%d-%H%M%S"), re.sub(r"[^a-z0-9_-]", "_", check.lower())
        base = ""
        while not base or glob.glob(os.path.join(glob.escape(self.dir), base + ".*")):
            self._seq = (self._seq + 1) % 1000
            base = "%s-%03d-%s" % (prefix, self._seq, name)
        buf = io.BytesIO()
        try:
            import zlib  # noqa: F401  (without it, uncompressed tar)
            mode, ext = "w:gz", ".tar.gz"
        except ImportError:
            mode, ext = "w", ".tar"
        hashes, total, now = [], 0, time.monotonic()
        with tarfile.open(fileobj=buf, mode=mode) as tar:
            meta = "check: %s\ntime: %s\nhost: %s\ntitle: %s\n\n%s\n" % (
                check, now_str(), socket.gethostname(), clean_line(title), clean_text(details))
            self._add(tar, base + "/meta.txt", meta)
            for item in files:
                src, name = (item, item) if isinstance(item, str) else item
                name = "files/" + re.sub(r"[^A-Za-z0-9._-]", "_", name.strip("/"))
                try:
                    data, digest, info = self._copy(src)
                except OSError as e:
                    self._add(tar, base + "/" + name + ".error", str(e))
                    continue
                hashes.append("%s  %s" % (digest, clean_line(src)))
                self._add(tar, base + "/" + name + ".stat", info)
                total += len(data)
                if total > self.TOTAL_MAX:
                    self._add(tar, base + "/" + name + ".error", "left out: archive too big")
                    continue
                self._add(tar, base + "/" + name, data)
            if hashes:
                self._add(tar, base + "/sha256sums.txt", "\n".join(hashes) + "\n")
            for name, text in (extra or {}).items():
                self._add(tar, base + "/" + name, text)
            # The system snapshot (processes, log, firewall...) is heavy: in a
            # burst of alerts only the first archive carries it and the rest
            # point to it.
            when, owner = self._snap
            fresh = when is None or now - when >= 60
            if fresh:
                for name, text in self.snapshot().items():
                    if text:
                        self._add(tar, base + "/system/" + name, text)
            else:
                self._add(tar, base + "/system/SEE.txt",
                          "The system snapshot for this moment is in %s\n" % owner)
        path = os.path.join(self.dir, base + ext)
        blob = buf.getvalue()
        # A single write to the eMMC.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
        except OSError:
            os.unlink(path)  # disk full: don't leave half a file behind
            raise
        if fresh:
            self._snap = (now, base + ext)
        self._recent.append((now, check))
        self._rotate()
        return path, hashlib.sha256(blob).hexdigest()

    def _rotate(self):
        """Delete the oldest evidence when over quota."""
        try:
            files = [os.path.join(self.dir, f) for f in os.listdir(self.dir)]
            files = [(os.path.getmtime(f), os.path.getsize(f), f) for f in files if os.path.isfile(f)]
        except OSError:
            return
        files.sort()
        total = sum(s for _, s, _ in files)
        limit = self.max_mb << 20
        while files and total > limit:
            _, size, f = files.pop(0)
            try:
                os.unlink(f)
                total -= size
                log("evidence quota: deleted %s" % f)
            except OSError:
                break


# --- Alerts and email --------------------------------------------------------

class Alerter:
    """
    Takes alerts from the checks, saves evidence and keeps them pending in
    the database. flush() groups them into one email per cycle, worst first,
    with a limit on emails per hour: whatever doesn't fit stays pending and
    goes out later.

    alert() never raises. By the time it's called the check has already
    noted the change in its baseline, so an alert lost here is an alert lost
    for good.
    """

    COLS = "id, ts, check_name, severity, title, body, evidence"

    def __init__(self, cfg, state, dry_run=False):
        self.cfg = cfg
        self.state = state
        self.dry = dry_run
        self.to = clean_line(cfg.get("general", "mail_to", ""), 500)
        self.attach_max = cfg.getint("general", "attach_max_kb", 512) << 10
        self.max_mails = cfg.getint("general", "max_mails_per_hour", 12)
        self.max_alerts = cfg.getint("general", "max_alerts_per_check_hour", 60)
        self.min_sev = cfg.get("general", "min_severity", "info")
        self.evidence = Evidence(cfg)
        self._sent = []       # monotonic times of recent emails
        self._mem = []        # alerts that couldn't be stored in the database
        self._done = set()    # ids emailed but not yet marked in the database
        self._rate = {}       # (check, critical?) -> [window start, count]
        # If msmtp fails (no network, server not answering), don't retry on
        # every loop iteration: each attempt can take up to the timeout and
        # would stall every check. Growing delay, up to 10 min.
        self._fails = 0
        self._retry_at = 0.0  # monotonic

    def _limited(self, check, severity):
        """
        Per-check hourly limit, separate for critical alerts. Without it,
        anyone on the LAN making up MAC addresses could bury a real alert and
        wear out the eMMC. Returns "" (go ahead), "last" or "drop".
        """
        key, now = (check, severity == "critical"), time.monotonic()
        win = self._rate.get(key)
        if win is None or now - win[0] >= 3600:
            win = self._rate[key] = [now, 0]
        win[1] += 1
        if win[1] < self.max_alerts:
            return ""
        return "last" if win[1] == self.max_alerts else "drop"

    def alert(self, check, severity, title, details="", files=(), extra=None, evidence=None):
        """
        Record an alert. evidence=None: evidence is saved for high and
        critical. True/False to force it either way.
        """
        severity = severity if severity in SEV_RANK else "medium"
        title = clean_line(title, 200)
        details = clean_text(details, 8000)
        if self.dry:
            print("[%s] %s: %s\n%s\n" % (severity.upper(), check, title, details))
            return
        limited = self._limited(check, severity)
        if limited == "drop":
            log("ALERT (not mailed, over the hourly limit) %s %s: %s" % (severity, check, title))
            return
        if limited == "last":
            details += ("\n\nThat's %d alerts of this kind from '%s' in an hour. Until the hour is over, "
                        "the rest only go to the system log (logread -e openwrtmonitord)."
                        % (self.max_alerts, check))
        if evidence is None:
            evidence = SEV_RANK[severity] >= SEV_RANK["high"]
        path = ""
        if evidence:
            try:
                path, digest = self.evidence.collect(check, title, details, files, extra)
                if path:
                    # The hash travels in the email: if the copy on the router
                    # is altered later, it shows.
                    details += "\n\nEvidence sha256: %s" % digest
            except Exception as e:
                log("can't save evidence for '%s': %s" % (title, e))
                details += "\n\nEvidence couldn't be saved: %s" % clean_line(e)
        row = (now_str(), check, severity, title, details, path)
        cur = self.state.execute(
            "INSERT INTO alerts (ts, check_name, severity, title, body, evidence, notified)"
            " VALUES (?,?,?,?,?,?,0)", row)
        if cur is None:
            self._mem = (self._mem + [(None,) + row])[-500:]
        else:
            self.state.commit()
        log("ALERT %s %s: %s" % (severity, check, title))

    def _mail_allowed(self, critical):
        """Critical alerts get a second quota of their own, so noise can't use it up."""
        now = time.monotonic()
        self._sent = [t for t in self._sent if now - t < 3600]
        return len(self._sent) < self.max_mails * (2 if critical else 1)

    def _pending(self):
        order = " ".join("WHEN '%s' THEN %d" % (s, -r) for s, r in SEV_RANK.items())
        try:
            rows = self.state.execute(
                "SELECT %s FROM alerts WHERE notified = 0 ORDER BY CASE severity %s ELSE 0 END, id"
                " LIMIT %d" % (self.COLS, order, 50 + len(self._done))).fetchall()
        except sqlite3.Error as e:
            log("can't read pending alerts: %s" % e)
            rows = []
        return self._mem[:50] + [r for r in rows if r[0] not in self._done][:50]

    def flush(self):
        """Send pending alerts in a single email."""
        if self.dry or not self.to:
            return
        rows = self._pending()
        low = [r for r in rows if SEV_RANK.get(r[3], 1) < SEV_RANK.get(self.min_sev, 0)]
        if low:
            self._mark(low)  # stored, but not worth an email
            rows = [r for r in rows if r not in low]
        if not rows or time.monotonic() < self._retry_at:
            return
        if not self._mail_allowed(any(r[3] == "critical" for r in rows)):
            return
        try:
            self.send(rows)
        except Exception as e:  # msmtp down, no network...: retried later
            self.mail_failed(e)
            return
        self._fails = 0
        self._sent.append(time.monotonic())
        self._mark(rows)

    def mail_failed(self, e):
        self._fails += 1
        wait = min(600, 30 * 2 ** min(self._fails - 1, 10))
        self._retry_at = time.monotonic() + wait
        err = getattr(e, "stderr", None)
        log("email failed, retrying in %d s: %s %s" % (wait, clean_line(e), clean_line(err or "")))

    def _mark(self, rows):
        self._mem = [m for m in self._mem if m not in rows]
        # Remembered in memory until they're really marked: if the database
        # can't be written, the same email must not go out on every cycle.
        self._done.update(r[0] for r in rows if r[0] is not None)
        written = [i for i in self._done
                   if self.state.execute("UPDATE alerts SET notified = 1 WHERE id = ?", (i,)) is not None]
        if self.state.commit():
            self._done.difference_update(written)

    def send(self, rows, subject=None, timeout=60):
        host = clean_line(socket.gethostname(), 64)
        top = max(rows, key=lambda r: SEV_RANK.get(r[3], 0))
        if subject is None:
            n = len(rows)
            subject = "[openwrtmonitor] %s: %s%s" % (
                host, "[%s] " % top[3].upper() if top[3] != "info" else "",
                top[4] if n == 1 else "%d alerts, worst: %s" % (n, top[4]))
        msg = EmailMessage()
        msg["To"] = self.to
        msg["Subject"] = clean_line(subject, 250)
        parts = []
        for _id, ts, check, sev, title, body, ev in rows:
            parts.append("[%s] %s  %s\n%s\n%s%s" % (
                sev.upper(), ts, check, title, body.rstrip() + "\n" if body else "",
                "Evidence: %s\n" % ev if ev else ""))
        msg.set_content("openwrtmonitor %s on %s\n\n%s" % (VERSION, host, "\n".join(parts)))
        size = 0
        for r in rows:
            ev = r[6]
            if not ev:
                continue
            try:
                data = read_bytes(ev, self.attach_max + 1)
            except OSError:
                continue
            if size + len(data) > self.attach_max:
                continue
            size += len(data)
            msg.add_attachment(data, maintype="application",
                               subtype="gzip" if ev.endswith(".gz") else "x-tar",
                               filename=os.path.basename(ev))
        # -t: recipients from the headers; no -a: msmtp default account.
        subprocess.run(["msmtp", "-t"], input=msg.as_bytes(), check=True, timeout=timeout,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def send_now(self, subject, body, timeout=60):
        """Direct email, bypassing the database (stop, heartbeat). True if sent."""
        if self.dry or not self.to:
            return False
        try:
            self.send([(None, now_str(), "system", "info", clean_line(subject), clean_text(body), "")],
                      subject="[openwrtmonitor] %s: %s" % (socket.gethostname(), subject),
                      timeout=timeout)
            return True
        except Exception as e:
            log("direct email failed: %s %s" % (clean_line(e), clean_line(getattr(e, "stderr", None) or "")))
            return False
