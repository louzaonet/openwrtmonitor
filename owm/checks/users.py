"""
users: accounts on the router.

  - users added, deleted or modified; new or changed groups
  - UID 0 for anyone other than root
  - password changes, in /etc/shadow and also in /etc/passwd: a hash written
    straight into passwd works just as well and is easy to miss
  - accounts with an empty password that can log in
  - the same user twice: login takes the first line, so a duplicate can
    replace root's password while the original line still looks fine
"""

import hashlib

from . import Check
from ..core import clean_line, read_text


def parse(text, fields):
    """[(name, fields)] in file order, duplicates included."""
    out = []
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= fields and f[0]:
            out.append((clean_line(f[0], 64), f))
    return out


def first(rows):
    """{name: fields}, keeping the first line of each name like the C library does."""
    out = {}
    for name, f in rows:
        out.setdefault(name, f)
    return out


def digest(value):
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


class UsersCheck(Check):
    name = "users"
    desc = "users, groups, UID 0 and passwords"
    default_interval = 60
    defaults = {"passwd": "/etc/passwd", "group": "/etc/group", "shadow": "/etc/shadow"}

    def no_hashes(self, path):
        """The file for evidence, with any password hash masked."""
        try:
            lines = [line.split(":") for line in read_text(self.opt(path)).splitlines()]
        except OSError:
            return {}
        return {path + ".txt": "\n".join(
            ":".join(f[:1] + ["***" if len(f[1]) > 3 else f[1]] + f[2:]) if len(f) > 1 else ":".join(f)
            for f in lines) + "\n"}

    def run(self):
        try:
            rows = parse(read_text(self.opt("passwd")), 7)
            groups = first(parse(read_text(self.opt("group")), 4))
        except OSError:
            return
        try:
            shadow_rows = parse(read_text(self.opt("shadow")), 2)
        except OSError:
            shadow_rows = []
        pw, sh = first(rows), first(shadow_rows)

        for path, names in (("passwd", [n for n, _ in rows]), ("shadow", [n for n, _ in shadow_rows])):
            for u in sorted({n for n in names if names.count(n) > 1}):
                if self.once(("dup", path, u)):
                    self.alert("critical", "User %s appears more than once in %s" % (u, self.opt(path)),
                               "Only the first line counts when logging in. This is a way to change a "
                               "password without touching the original line.", extra=self.no_hashes(path))
        for u, f in pw.items():
            # "0" can also be written "00".
            if f[2].strip().isdigit() and int(f[2]) == 0 and u != "root" and self.once(("uid0", u)):
                self.alert("critical", "User with UID 0 other than root: %s" % u,
                           "uid:home:shell = %s:%s:%s" % tuple(clean_line(x) for x in (f[2], f[5], f[6])),
                           extra=self.no_hashes("passwd"))
            # An "x" in passwd sends you to shadow.
            secret = sh[u][1] if f[1] == "x" and u in sh else f[1]
            shell = f[6].strip()
            if secret == "" and not shell.endswith(("/false", "/nologin")) and self.once(("empty", u)):
                self.alert("high", "User without a password: %s" % u,
                           "Anyone who reaches a login prompt gets in as %s." % u)

        users = {u: "%s:%s:%s" % (f[2], f[5], f[6]) for u, f in pw.items()}  # uid:home:shell
        d = self.baseline("passwd", users)
        if d:
            added, removed, changed = d
            for u in added:
                self.alert("critical", "New user: %s" % u, "uid:home:shell = %s" % clean_line(users[u]),
                           extra=self.no_hashes("passwd"))
            for u in removed:
                self.alert("high", "User deleted: %s" % u, "")
            for u in changed:
                self.alert("high", "User modified: %s" % u, "uid:home:shell = %s" % clean_line(users[u]),
                           extra=self.no_hashes("passwd"))
        members = {g: "%s:%s" % (f[2], f[3]) for g, f in groups.items()}  # gid:members
        d = self.baseline("group", members)
        if d and (d[0] or d[2]):
            self.alert("high", "Groups changed", "New: %s\nModified: %s" % (
                ", ".join(d[0]) or "-",
                ", ".join(clean_line("%s=%s" % (g, members[g])) for g in d[2]) or "-"))
        # Passwords: only a hash of the field is stored, never the field itself.
        for key, source in (("shadow", sh), ("passwd_field", pw)):
            d = self.baseline(key, {u: digest(f[1]) for u, f in source.items()})
            # A user new in passwd already alerts as a new user.
            who = ", ".join(sorted(d[2] + (d[0] if key == "shadow" else []))) if d else ""
            if who:
                self.alert("high", "Password changed: %s" % who,
                           "The password field changed in %s for: %s" % (
                               self.opt("shadow" if key == "shadow" else "passwd"), who))
