"""
openwrtmonitor core: configuration, state, sanitizing, evidence and email.

Copyright (C) 2026 Jorge Louzao Penalva
License: GNU AGPL v3. See LICENSE.

Written for Python 3.9 (OpenWrt 21.02), using only what python3-light,
python3-email and python3-sqlite3 ship.

Rules the whole codebase follows:
  - Nothing is written to the eMMC unless something changed: new state, a new
    alert or new evidence. Everything else lives in memory.
  - Everything coming from outside (files, processes, logs, leases) is
    untrusted and gets sanitized before it reaches logs, the database or email.
  - A failing check never takes the daemon down.
"""

import configparser
import errno
import fnmatch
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

VERSION = "0.2.0"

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
    return CTRL_RE.sub("?", str(value))[:maxlen]


def clean_line(value, maxlen=300):
    """A single line: no line breaks or control chars. For subjects and short fields."""
    return clean_text(value, maxlen).replace("\n", " ").replace("\t", " ")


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
                             timeout=timeout)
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
    Avoids rehashing: if (inode, size, mtime, mode) hasn't changed, return
    the previous hash. Lives in memory.
    """

    def __init__(self):
        self._c = {}

    def entry(self, path):
        """
        Return a stable fingerprint of the path:
          'f:<sha256>'  regular file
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
        fp = (st.st_ino, st.st_size, st.st_mtime_ns, mode)
        old = self._c.get(path)
        if old and old[0] == fp:
            return old[1]
        h = sha256_file(path, follow=False)
        if h is None:
            return None
        val = "f:" + h
        self._c[path] = (fp, val)
        return val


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
    """

    def __init__(self, path):
        self.db = sqlite3.connect(path)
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
        self._dirty = False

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
        self.db.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (key, raw))
        self._dirty = True
        return True

    def execute(self, sql, args=()):
        cur = self.db.execute(sql, args)
        if not sql.lstrip().upper().startswith("SELECT"):
            self._dirty = True
        return cur

    def commit(self):
        if self._dirty:
            self.db.commit()
            self._dirty = False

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
    """

    FILE_MAX = 8 << 20  # cap per copied file

    def __init__(self, cfg):
        self.dir = cfg.get("general", "evidence_dir", "/root/openwrtmonitor/evidence")
        self.max_mb = cfg.getint("general", "evidence_max_mb", 200)
        self.per_hour = cfg.getint("general", "evidence_per_hour", 30)
        self.per_check = cfg.getint("general", "evidence_per_check_hour", 6)
        self.enabled = cfg.getbool("general", "evidence", True)
        self._recent = []  # (timestamp, check) of recent evidence
        self._seq = 0
        self._snap = (0.0, "")  # (when, name of the archive holding the snapshot)

    def _allowed(self, check):
        """Global and per-check limit: a burst from one check can't use up the rest."""
        now = time.time()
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
        """System snapshot at alert time."""
        snap = {
            "ps.txt": run(["ps", "w"]),
            "netstat.txt": run(["netstat", "-tunap"]) or run(["netstat", "-tuna"]),
            "logread.txt": run(["logread"]),
            "uptime.txt": run(["uptime"]),
        }
        fw = run(["iptables-save"]) + run(["ip6tables-save"])
        if which("nft"):
            fw += run(["nft", "list", "ruleset"])
        snap["firewall.txt"] = fw
        try:
            snap["nf_conntrack.txt"] = read_text("/proc/net/nf_conntrack", 512 << 10)
        except OSError:
            pass
        return snap

    def collect(self, check, title, details, files=(), extra=None):
        """
        files: list of (source_path, name_in_archive) or bare paths.
        extra: dict name -> text with check-specific data (diffs...).
        Returns the archive path, or "" if it couldn't or shouldn't be saved.
        """
        if not self.enabled:
            return ""
        if not self._allowed(check):
            log("evidence skipped, hourly limit reached: %s" % title)
            return ""
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
        except OSError as e:
            log("can't create %s: %s" % (self.dir, e))
            return ""
        ts = time.strftime("%Y%m%d-%H%M%S")
        self._seq = (self._seq + 1) % 1000
        base = "%s-%03d-%s" % (ts, self._seq, re.sub(r"[^a-z0-9_-]", "_", check.lower()))
        buf = io.BytesIO()
        try:
            import zlib  # noqa: F401  (without it, uncompressed tar)
            mode, ext = "w:gz", ".tar.gz"
        except ImportError:
            mode, ext = "w", ".tar"
        hashes = []
        with tarfile.open(fileobj=buf, mode=mode) as tar:
            meta = "check: %s\ntime: %s\nhost: %s\ntitle: %s\n\n%s\n" % (
                check, now_str(), socket.gethostname(), clean_line(title), clean_text(details))
            self._add(tar, base + "/meta.txt", meta)
            for item in files:
                src, name = (item, item) if isinstance(item, str) else item
                name = "files/" + re.sub(r"[^A-Za-z0-9._-]", "_", name.strip("/"))
                try:
                    st = os.lstat(src)
                    info = "%s mode=%o uid=%d gid=%d size=%d mtime=%s\n" % (
                        src, st.st_mode, st.st_uid, st.st_gid, st.st_size,
                        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)))
                    data = b""
                    if src.startswith("/proc/"):
                        data = read_bytes(src, self.FILE_MAX)  # works for deleted exes too
                    elif stat.S_ISREG(st.st_mode):
                        data = read_bytes(src, self.FILE_MAX, follow=False)
                    elif stat.S_ISLNK(st.st_mode):
                        data = os.readlink(src).encode()
                    self._add(tar, base + "/" + name, data)
                    self._add(tar, base + "/" + name + ".stat", info)
                    hashes.append("%s  %s" % (hashlib.sha256(data).hexdigest(), src))
                except OSError as e:
                    self._add(tar, base + "/" + name + ".error", str(e))
            if hashes:
                self._add(tar, base + "/sha256sums.txt", "\n".join(hashes) + "\n")
            for name, text in (extra or {}).items():
                self._add(tar, base + "/" + name, text)
            # The system snapshot (ps, log, firewall...) is heavy: in a burst of
            # alerts only the first archive carries it and the rest point to it.
            when, owner = self._snap
            if time.time() - when < 60 and owner:
                self._add(tar, base + "/system/SEE.txt",
                          "The system snapshot for this moment is in %s\n" % owner)
            else:
                for name, text in self.snapshot().items():
                    if text:
                        self._add(tar, base + "/system/" + name, text)
                self._snap = (time.time(), base + ext)
        path = os.path.join(self.dir, base + ext)
        try:
            # A single write to the eMMC.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(buf.getvalue())
        except OSError as e:
            log("can't save evidence %s: %s" % (path, e))
            return ""
        self._recent.append((time.time(), check))
        self._rotate()
        return path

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
    the database. flush() groups them into one email per cycle, with a limit
    on emails per hour: whatever doesn't fit stays pending and goes out
    later, nothing is lost.
    """

    def __init__(self, cfg, state, dry_run=False):
        self.cfg = cfg
        self.state = state
        self.dry = dry_run
        self.to = cfg.get("general", "mail_to", "")
        self.attach_max = cfg.getint("general", "attach_max_kb", 512) << 10
        self.max_mails = cfg.getint("general", "max_mails_per_hour", 12)
        self.min_sev = cfg.get("general", "min_severity", "info")
        self.evidence = Evidence(cfg)
        self._sent = []
        # If msmtp fails (no network, server not answering), don't retry on
        # every loop iteration: each attempt can take up to the timeout and
        # would stall every check. Growing delay, up to 10 min.
        self._fails = 0
        self._retry_at = 0.0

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
        if evidence is None:
            evidence = SEV_RANK[severity] >= SEV_RANK["high"]
        ev = self.evidence.collect(check, title, details, files, extra) if evidence else ""
        self.state.execute(
            "INSERT INTO alerts (ts, check_name, severity, title, body, evidence, notified)"
            " VALUES (?,?,?,?,?,?,0)", (now_str(), check, severity, title, details, ev))
        self.state.commit()
        log("ALERT %s %s: %s" % (severity, check, title))

    def _mail_allowed(self):
        now = time.time()
        self._sent = [t for t in self._sent if now - t < 3600]
        return len(self._sent) < self.max_mails

    def flush(self):
        """Send pending alerts in a single email."""
        if self.dry or not self.to:
            return
        rows = self.state.execute(
            "SELECT id, ts, check_name, severity, title, body, evidence FROM alerts"
            " WHERE notified = 0 ORDER BY id LIMIT 50").fetchall()
        # Below min_severity: mark as notified without sending (_mark returns False).
        rows = [r for r in rows if SEV_RANK.get(r[3], 1) >= SEV_RANK.get(self.min_sev, 0)
                or self._mark([r[0]])]
        if not rows or not self._mail_allowed() or time.time() < self._retry_at:
            return
        try:
            self.send(rows)
        except Exception as e:  # msmtp down, no network...: retried later
            self._failed(e)
            return
        self._fails = 0
        self._sent.append(time.time())
        self._mark([r[0] for r in rows])

    def _failed(self, e):
        self._fails += 1
        wait = min(600, 30 * 2 ** (self._fails - 1))
        self._retry_at = time.time() + wait
        log("email failed, retrying in %d s: %s" % (wait, clean_line(e)))

    def _mark(self, ids):
        for i in ids:
            self.state.execute("UPDATE alerts SET notified = 1 WHERE id = ?", (i,))
        self.state.commit()
        return False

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
            self.send([(0, now_str(), "system", "info", subject, body, "")],
                      subject="[openwrtmonitor] %s: %s" % (socket.gethostname(), subject),
                      timeout=timeout)
            return True
        except Exception as e:
            log("direct email failed: %s" % clean_line(e))
            return False
