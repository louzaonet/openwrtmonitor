"""
ioc: known indicators of compromise.

Defaults come from the November 2026 GoodCloud incident and from the older
backdoor documented by RemoteToHome
(github.com/RemoteToHome-io/gl-security-incident-2026). Lists can be
extended in the [ioc] section of the config file; other checks (procs,
conntrack, logs, firewall) read their patterns from there.

Last checked against that repository: 15 December 2026.

This check looks at:
  - files and folders that shouldn't exist
  - known hashes of tampered files
  - keep.d / sysupgrade.conf entries that preserve executables across
    upgrades (the backdoor's trick to survive)
"""

import glob
import os

from . import Check
from ..core import clean_line, read_text, sha256_file

DEFAULT_FILES = " ".join([
    "/bin/ulogd", "/usr/bin/monitord", "/var/run/monitord.pid",
    "/tmp/ujaild", "/usr/sbin/ujaild", "/tmp/f", "/tmp/.log",
    "/etc/mp_ip_mapping_info",
    "/etc/config/.gl", "/etc/glinet/.cache", "/etc/gl_nas/.cache",
    "/userdata/.gl", "/overlay/.gl", "/tmp/.gl", "/tmp/.dg",
])

DEFAULT_PROCS = "\n".join([
    r"crond\s+-i",
    r"(^|/)mkfifo\b",
    r"(^|\s|/)nc\s+\d",
    r"(^|/)(ba|a)?sh\s+-i\b",
    r"(^|/)(monitord|ujaild|dropbeard|nftd|mwan3rtmond)(\s|$)",
    r"cat\s+/tmp/f\b",
    r"SDWAN_IP_MAPPING",
    r"(^|[/\s])gl-helper(\s|$)",
    r"/(config/\.gl|glinet/\.cache|gl_nas/\.cache|overlay/\.gl|userdata/\.gl)/",
])

# Environment variables that give a program away. __DAEMON_STAGE is set by the
# Go library the older backdoor's second stage uses to go into the background.
DEFAULT_ENV = "__DAEMON_STAGE="

# 170.39.226.219: root shells of 20-21 November. GL.iNet says they were its own.
# 66.245.219.252 and 65.20.71.131: servers used by the KVM implant.
DEFAULT_IPS = "170.39.226.0/24 66.245.219.252 65.20.71.131"

# Whole domains: any name under them matches.
DEFAULT_DOMAINS = " ".join([
    "adguardns.com", "adguardns.org", "lede-openproject.org", "adxinsight.com",
    "openwrt-project.org", "adsanalypro.com", "gl-inet.top",
])

# Second stage of the older backdoor: builds A and B for each CPU type.
KNOWN_SHA256 = {
    "311b5767e7d63e7dbdc1476c36608b8d7ef729c8bbcc64ded63b9470396351d6": "ujaild, build A",
    "8b82de563ab5d15c43e8663ba5d0103f31580676e627074a992eee48cac43020": "dropbeard, build A",
    "36d6184afa43cce0ecd6fcefbc557a2ccdd16af71813a851bb07f9b5dee52f1b": "nftd, build A",
    "7e336e2d295fad83eb86fde1197de3ec5e16d6ba3b61973aec3bcf90c8cc8a68": "mwan3rtmond, build A",
    "53736d5db721a358bec5b9ddf6056df73b36fc5330300342c42f866a05191432": "ujaild, build B",
    "6edd6cfa430d62f25a31425414210e4cb28701b6f734da2849f5ab635f8d70bd": "dropbeard, build B",
    "1f09fd3d5c5ce8c7105533487b525cd77681bb28ca5b6535210454c15569d3ec": "nftd, build B",
    "b696bd3f7a0d6fc4203486849afd3fa22edc7346e58505c5ab3661e60eb55430": "mwan3rtmond, build B",
}

# urandom_seed as modified by the older backdoor.
DEFAULT_BAD_HASHES = "/etc/init.d/urandom_seed=3265f27feb954744581cdea2373b88ceae9d85b67e90487353fd48902cf4fc19"


def ioc_list(cfg, key, default):
    return cfg.getlist("ioc", key, default.split())


def ioc_lines(cfg, key, default):
    return cfg.getlines("ioc", key, default.splitlines())


def known_sha256(cfg):
    """{sha256: name} of known malware, plus whatever [ioc] sha256 adds."""
    out = {h: "Second stage of the older GL.iNet backdoor (%s)" % n for h, n in KNOWN_SHA256.items()}
    for h in cfg.getlist("ioc", "sha256"):
        out[h.lower()] = "Listed in [ioc] sha256"
    return out


def under(path, entries):
    """True if path is one of the entries or lives inside one of them."""
    return any(path == e.rstrip("/") or path.startswith(e.rstrip("/") + "/") for e in entries)


class IocCheck(Check):
    name = "ioc"
    desc = "known IoC files, hashes and keep.d entries"
    default_interval = 60
    defaults = {
        "files": DEFAULT_FILES,
        "bad_hashes": DEFAULT_BAD_HASHES,
        "keep_files": "/etc/sysupgrade.conf /lib/upgrade/keep.d/*",
        # Executable prefixes that shouldn't be preserved across upgrades.
        "keep_exec_prefixes": "/bin/ /sbin/ /usr/bin/ /usr/sbin/ /usr/lib/lua/ /etc/init.d/ /etc/rc.d/ /lib/",
        # Our own entries, which install.sh adds to sysupgrade.conf.
        "keep_allow": "/usr/bin/openwrtmonitord /etc/init.d/openwrtmonitor /usr/lib/openwrtmonitor",
    }

    def run(self):
        for p in self.opt_list("files"):
            if os.path.lexists(p) and self.once(("file", p)):
                inside = sorted(glob.glob(p + "/*") + glob.glob(p + "/.*")) if os.path.isdir(p) else []
                self.alert("critical", "Known IoC: %s exists" % p,
                           "Path associated with known compromises of GL.iNet routers." +
                           ("\n\nInside:\n" + "\n".join(clean_line(x) for x in inside[:50]) if inside else ""),
                           files=[x for x in [p] + inside[:20] if os.path.isfile(x)])
        for item in self.opt_list("bad_hashes"):
            path, _, h = item.partition("=")
            if path and h and sha256_file(path) == h.lower() and self.once(("hash", path)):
                self.alert("critical", "Known IoC: %s has a malicious hash" % path,
                           "sha256 %s matches a known tampered version." % h, files=[path])
        prefixes = tuple(self.opt_list("keep_exec_prefixes"))
        allow = self.opt_list("keep_allow")
        for kf in sorted(set(sum((glob.glob(g) for g in self.opt_list("keep_files")), []))):
            try:
                lines = read_text(kf).splitlines()
            except OSError:
                continue
            for line in lines:
                entry = line.split("#", 1)[0].strip()
                if not entry.startswith(prefixes) or under(entry.rstrip("/"), allow):
                    continue
                if self.once(("keep", kf, entry)):
                    self.alert("critical", "Executable preserved across upgrades: %s" % entry,
                               "%s contains '%s'. That's how the urandom_seed backdoor survived "
                               "upgrades that keep settings." % (kf, entry),
                               files=[kf, entry] if os.path.isfile(entry) else [kf])
