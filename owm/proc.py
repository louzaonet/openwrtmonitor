"""
Processes and sockets, read straight from /proc.

Nothing here runs ps or netstat. Those are the first tools an implant
replaces, both to hide and to get itself started again when someone looks.
"""

import ipaddress
import os
import re

from .core import clean_line, read_bytes, read_text, redact_cmd

DELETED = " (deleted)"
TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
              "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
              "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


class Proc:
    """One user process. Kernel threads have no executable and aren't listed."""

    __slots__ = ("pid", "start", "exe", "path", "deleted", "argv", "raw", "comm")

    @property
    def id(self):
        # The PID alone isn't enough: they get reused, and a new process with
        # the PID of one we already alerted on would go unnoticed.
        return (self.pid, self.start)

    @property
    def cmd(self):
        """Command line for alerts: cleaned and with passwords masked."""
        return clean_line(redact_cmd(self.raw), 512)

    @property
    def name(self):
        """What the process says it's called: basename of argv[0], without a login shell's dash."""
        words = self.argv[0].split() if self.argv else []
        return os.path.basename(words[0]).lstrip("-") if words else self.comm

    def info(self):
        return "PID: %d\nExecutable: %s\nCommand: %s" % (self.pid, clean_line(self.exe), self.cmd)

    def evidence(self):
        """Copying /proc/<pid>/exe recovers the binary even if it was deleted from disk."""
        return [("/proc/%d/%s" % (self.pid, f), "proc_%d_%s" % (self.pid, f))
                for f in ("exe", "cmdline", "environ", "status", "maps")]

    def environ(self):
        try:
            return read_bytes("/proc/%d/environ" % self.pid, 64 << 10).split(b"\x00")
        except OSError:
            return []


def processes():
    """List of Proc. A process that ends while we look at it is skipped."""
    out = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        base = "/proc/" + d
        try:
            exe = os.readlink(base + "/exe")
            raw = read_bytes(base + "/cmdline", 8192)
            stat = read_text(base + "/stat", 4096)
        except OSError:
            continue
        p = Proc()
        p.pid, p.exe = int(d), exe
        p.deleted = exe.endswith(DELETED)
        p.path = exe[:-len(DELETED)] if p.deleted else exe
        p.argv = raw.decode("utf-8", "replace").rstrip("\x00").split("\x00") if raw else []
        p.raw = " ".join(p.argv)
        # The name in parentheses may contain spaces and parentheses.
        p.comm = stat[stat.find("(") + 1:stat.rfind(")")]
        fields = stat[stat.rfind(")") + 1:].split()
        p.start = fields[19] if len(fields) > 19 else ""
        out.append(p)
    return out


def hex_addr(h):
    """'0100007F:0016' -> ('127.0.0.1', 22). Handles IPv4 and IPv6 from /proc/net."""
    addr, port = h.split(":")
    b = bytes.fromhex(addr)
    if len(b) == 4:
        ip = ipaddress.IPv4Address(b[::-1])
    else:
        # IPv6 in /proc comes as 4-byte groups in host byte order (little endian).
        ip = ipaddress.IPv6Address(b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4)))
        ip = ip.ipv4_mapped or ip
    return str(ip), int(port, 16)


def sockets(base="/proc/net"):
    """Yield (proto, local ip, local port, remote ip, remote port, state, inode)."""
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            lines = read_text(os.path.join(base, proto), 8 << 20).splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if len(f) < 10:
                continue
            try:
                lip, lport = hex_addr(f[1])
                rip, rport = hex_addr(f[2])
            except ValueError:
                continue
            yield proto, lip, lport, rip, rport, f[3], f[9]


def packet_sockets(base="/proc/net"):
    """Inodes of AF_PACKET sockets: whoever holds one sees all the traffic."""
    try:
        lines = read_text(os.path.join(base, "packet")).splitlines()[1:]
    except OSError:
        return set()
    return {line.split()[-1] for line in lines if line.split()}


def fd_inode(pid, fd):
    """Socket inode behind a file descriptor, or None if it isn't a socket."""
    try:
        m = re.match(r"socket:\[(\d+)\]$", os.readlink("/proc/%d/fd/%s" % (pid, fd)))
    except OSError:
        return None
    return m.group(1) if m else None


def socket_owners(procs=None):
    """{inode: Proc} by walking every process's file descriptors."""
    owners = {}
    for p in processes() if procs is None else procs:
        try:
            fds = os.listdir("/proc/%d/fd" % p.pid)
        except OSError:
            continue
        for fd in fds:
            inode = fd_inode(p.pid, fd)
            if inode:
                owners.setdefault(inode, p)
    return owners


def ps_text():
    """Process list for evidence, with the real executable next to the claimed name."""
    rows = ["%7s %-45s %s" % ("PID", "EXECUTABLE", "COMMAND")]
    for p in sorted(processes(), key=lambda x: x.pid):
        rows.append("%7d %-45s %s" % (p.pid, clean_line(p.exe), clean_line(redact_cmd(p.raw), 2000)))
    return "\n".join(rows) + "\n"


def sockets_text():
    """Socket list for evidence."""
    owners = socket_owners()
    rows = []
    for proto, lip, lport, rip, rport, state, inode in sockets():
        p = owners.get(inode)
        rows.append("%-5s %-45s %-45s %-12s %s" % (
            proto, "%s:%d" % (lip, lport), "%s:%d" % (rip, rport),
            TCP_STATES.get(state, state) if proto.startswith("tcp") else "-",
            "%d %s" % (p.pid, clean_line(p.path)) if p else "-"))
    return "\n".join(rows) + "\n"
