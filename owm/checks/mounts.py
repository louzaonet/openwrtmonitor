"""
mounts: new mounts on the router.

A bind mount puts another file on top of an existing one without touching
it: the original is intact on disk, /overlay/upper shows nothing and a hash
of the path gives the new file. It's a clean way around an integrity check,
so mounts are watched separately. A USB drive being plugged in shows up too.

Grow-only baseline.
"""

from . import Check
from ..core import clean_line, read_text

SYSTEM = ("/bin", "/sbin", "/usr", "/lib", "/etc", "/www", "/root", "/overlay", "/rom", "/proc", "/sys")


def parse_mountinfo(text):
    """{key: (mount point, source)}. Format: see proc(5), /proc/[pid]/mountinfo."""
    out = {}
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        f, r = left.split(), right.split()
        if not sep or len(f) < 6 or len(r) < 2:
            continue
        root, point = (x.replace("\\040", " ") for x in (f[3], f[4]))
        # The root inside the filesystem is what gives a bind mount away.
        out["%s %s %s" % (point, r[0], root)] = (point, "%s %s (%s)" % (r[0], r[1], root))
    return out


class MountsCheck(Check):
    name = "mounts"
    desc = "new mounts, including files mounted over system ones"
    default_interval = 60
    defaults = {"file": "/proc/self/mountinfo", "learn_hours": "1"}

    def run(self):
        try:
            cur = parse_mountinfo(read_text(self.opt("file")))
        except OSError:
            return
        for k in self.grow("mounts", cur) or ():
            point, source = cur[k]
            system = point == "/" or any(point == s or point.startswith(s + "/") for s in SYSTEM)
            self.alert("critical" if system else "medium",
                       "New mount%s: %s" % (" over the system" if system else "", clean_line(point)),
                       "Mount point: %s\nSource: %s%s" % (
                           clean_line(point), clean_line(source),
                           "\n\nWhat's mounted hides whatever was there before. The file you see at that path "
                           "isn't the one on disk." if system else ""))
