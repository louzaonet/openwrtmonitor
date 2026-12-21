"""
ioc: known indicators of compromise.

Defaults come from the November 2026 GoodCloud incident and from the older
backdoor documented by RemoteToHome
(github.com/RemoteToHome-io/gl-security-incident-2026). Lists can be
extended in the [ioc] section of the config file; other checks (procs,
conntrack, logs, firewall) read their patterns from there.

This check looks at:
  - files that shouldn't exist
  - known hashes of tampered files
  - keep.d / sysupgrade.conf entries that preserve executables across
    upgrades (the backdoor's trick to survive)
"""

import glob
import os

from . import Check
from ..core import read_text, sha256_file

DEFAULT_FILES = " ".join([
    "/bin/ulogd", "/usr/bin/monitord", "/var/run/monitord.pid",
    "/tmp/ujaild", "/usr/sbin/ujaild", "/tmp/f", "/tmp/.log",
    "/etc/mp_ip_mapping_info",
    "/etc/config/.gl", "/etc/glinet/.cache", "/etc/gl_nas/.cache",
])

DEFAULT_PROCS = "\n".join([
    r"crond\s+-i",
    r"(^|/)mkfifo\b",
    r"(^|\s|/)nc\s+\d",
    r"(^|/)(ba|a)?sh\s+-i\b",
    r"(^|/)(monitord|ujaild|dropbeard|nftd|mwan3rtmond)(\s|$)",
    r"cat\s+/tmp/f\b",
    r"SDWAN_IP_MAPPING",
])

DEFAULT_IPS = "170.39.226.0/24"

DEFAULT_DOMAINS = " ".join([
    "cdn.adguardns.com", "cdn.adguardns.org", "cdn.lede-openproject.org",
    "cdn.adxinsight.com", "cdn.openwrt-project.org",
    "up.adguardns.com", "up.adguardns.org", "up.adsanalypro.com",
])

# urandom_seed as modified by the older backdoor.
DEFAULT_BAD_HASHES = "/etc/init.d/urandom_seed=3265f27feb954744581cdea2373b88ceae9d85b67e90487353fd48902cf4fc19"


def ioc_list(cfg, key, default):
    return cfg.getlist("ioc", key, default.split())


def ioc_lines(cfg, key, default):
    return cfg.getlines("ioc", key, default.splitlines())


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
                self.alert("critical", "Known IoC: %s exists" % p,
                           "Path associated with known compromises of GL.iNet routers.",
                           files=[p] if os.path.isfile(p) else [])
        for item in self.opt_list("bad_hashes"):
            path, _, h = item.partition("=")
            if path and h and sha256_file(path) == h.lower() and self.once(("hash", path)):
                self.alert("critical", "Known IoC: %s has a malicious hash" % path,
                           "sha256 %s matches a known tampered version." % h, files=[path])
        prefixes = tuple(self.opt_list("keep_exec_prefixes"))
        allow = tuple(self.opt_list("keep_allow"))
        for kf in sorted(set(sum((glob.glob(g) for g in self.opt_list("keep_files")), []))):
            try:
                lines = read_text(kf).splitlines()
            except OSError:
                continue
            for line in lines:
                entry = line.split("#", 1)[0].strip()
                if not entry or not entry.startswith(prefixes) or entry.startswith(allow):
                    continue
                if self.once(("keep", kf, entry)):
                    self.alert("critical", "Executable preserved across upgrades: %s" % entry,
                               "%s contains '%s'. That's how the urandom_seed backdoor survived "
                               "upgrades that keep settings." % (kf, entry),
                               files=[kf, entry] if os.path.isfile(entry) else [kf])
