# openwrtmonitor

openwrtmonitor is a daemon for OpenWrt routers that watches for signs of compromise and emails you as soon as it sees something off: executables in `/tmp`, reverse shells, new users, cron entries, altered firmware files, new listening ports, programs that start calling home, SSH logins, VPN connections and new devices on the network. For every alert it keeps evidence on the router for later analysis.

It started as ARPMonitor, which only alerted on new MACs. That's still here as one more module (`arp`).

## Why

In November 2026 someone ran commands as root on GL.iNet routers through GoodCloud, the vendor's remote management service. On top of that, an older backdoor turned up, with files dated back to September 2025, that hooked into the boot process and survived firmware upgrades. Details in the [GL.iNet notice](https://www.gl-inet.com/en-us/blogs/blog/glinet-security-notice-2026-11-20) and in [RemoteToHome's write-up](https://github.com/RemoteToHome-io/gl-security-incident-2026).

ARPMonitor saw none of that. This one does: the IoCs from both incidents ship by default, and most of the rest is meant to catch the next variant, not just this one.

I wrote it for my GL.iNet Brume 3 (GL-MT5000, firmware 4.9.2 on OpenWrt 21.02, 1 GB RAM, 8 GB eMMC). It should work on any OpenWrt with Python 3.9 or later.

## What it watches

| Module | What | Every |
|---|---|---|
| `ioc` | Files, folders, hashes and `keep.d` entries from known compromises (`/bin/ulogd`, `/tmp/.log`, `/etc/config/.gl`...) | 60 s |
| `procs` | Processes running from `/tmp`, from memory (memfd) or from odd places like `/etc`; shells connected to a network socket (a reverse shell, whatever it was opened with); processes passing themselves off as a kernel thread or as another program; scripts run from `/tmp`; binaries deleted while running; known malware by hash, command line or environment; libraries injected with `LD_PRELOAD`; executables never seen before | 15 s |
| `tmpfs` | ELF files, compiled Lua, scripts, FIFOs and hidden files in `/tmp` and `/dev/shm`, and any ordinary file in `/dev` | 15 s |
| `rom` | Files that must match their copy in `/rom`: `urandom_seed`, `keep.d/netifd`, busybox, `netstat`, `ps`, `logread`, dropbear and the like | 5 min |
| `files` | Everything that runs on its own: cron (including `/tmp/gl_crontabs`), `init.d`, `rc.local`, `inittab`, `preinit`, `hotplug.d`, `udhcpc.user.d`, `firewall.user`, `ppp/ip-up.d`, `profile.d`... plus SSH keys, opkg feeds and keys, `sysupgrade.conf`, `keep.d`, dnsmasq, nginx | 2 min |
| `users` | New users and groups, UID 0 other than root, shell and password changes (in `shadow` and in `passwd`), duplicate users, accounts without a password | 1 min |
| `uci` | Changes in `/etc/config/*`, with a diff and secrets masked | 2 min |
| `overlay` | New, changed or deleted (whiteout) files in the executable areas of `/overlay/upper` | 10 min |
| `mounts` | New mounts. One placed over a system file hides it without changing it, so no hash notices | 1 min |
| `remote` | GoodCloud, AstroWarp or a tunnel (Tailscale, ZeroTier, cloudflared, frp...) going from off to on, and every start of `rtty`, GoodCloud's remote terminal | 1 min |
| `listen` | New listening ports, TCP and UDP, with the owning process; a known port now served by another program; programs that can see all the traffic (packet sockets) | 1 min |
| `outbound` | Programs on the router that connect to the Internet for the first time. An implant can be called anything, but it has to phone home | 30 s |
| `conntrack` | Connections to IoC IPs (`170.39.226.0/24`, `66.245.219.252`, `65.20.71.131`) | 30 s |
| `firewall` | `SDWAN_IP_MAPPING` chain, DNAT to `127.0.0.1`, new port forwards, and new rules that let connections into the router itself | 2 min |
| `dns` | DNS servers and dnsmasq overrides actually in use, which can be changed in `/tmp` without touching the settings | 1 min |
| `wireguard` | Peers connecting, endpoint changes and new peers | 30 s |
| `openvpn` | New clients from the `status` files | 30 s |
| `logs` | Real time: SSH logins (password, key or no password), LuCI logins, SSH brute force from one address or spread over many, OpenVPN connections, DNS queries to IoC domains, and the log being flooded or unreadable | continuous |
| `arp` | New devices on the network (ARP and DHCP leases) | 30 s |
| `system` | Reboots, firmware change, new kernel modules and packages, the monitor being killed, its files or msmtp's settings changing (also while it's stopped), disk almost full, and a daily heartbeat | 5 min |

A note on `170.39.226.0/24`: reverse shells to `170.39.226.219` showed up on affected routers in November, and GL.iNet later said those were its own investigation connections. I keep the range as an IoC anyway. A router of mine talking to it is something I want to hear about, whoever is on the other end.

There are two kinds of detection:

- **Absolute**: things that should never exist, like a process running from `/tmp` or a connection to an IoC IP. Always alerts. If you restart the monitor and the thing is still there, it alerts again, which is what I want.
- **Baseline**: the first run learns what's there, then it alerts on changes. That way you don't get an email for every file GL's firmware drops in `/overlay`.

`listen`, `outbound`, `procs`, `mounts`, `dns` and the firewall rules use a grow-only baseline: a port it already knows doesn't alert again even if it closes and reopens a hundred times.

Some modules also have a learning period (`learn_hours`): 24 hours for `procs`, `outbound` and kernel modules, one hour for `listen`, `mounts`, `dns` and the firewall. During that time anything new is recorded without alerting, because on day one legit binaries and ports show up that the firmware only uses now and then. Absolute detections work from the first second.

When the baseline is taken, you also get a list of firmware files that already differ from `/rom`. Changed settings will be there, and upgraded packages. A program or a start-up script you haven't touched shouldn't be.

## The eMMC

Idle, it writes nothing. It reads `/proc`, `/tmp` and the log, which live in RAM, and compares against what it holds in memory. It only touches the eMMC when the baseline changes, when there's an alert, or when it saves evidence.

## Evidence

Every high or critical alert saves a `.tar.gz` in `/root/openwrtmonitor/evidence/` with:

- `meta.txt`: what happened and when.
- A copy of the files involved, with `stat` and sha256. For processes I copy `/proc/<pid>/exe`, so you get the binary back even if it was deleted from disk.
- The diff, if it's a text or config file.
- A system snapshot: processes, sockets, `logread`, firewall rules, mounts and conntrack. In a burst of alerts only the first archive carries it and the rest point to it, so the same thing isn't stored twenty times.

The archive is built in memory and written in one go. There's a quota (200 MB) with rotation, plus an hourly limit, global and per module. Without that, someone with access could fill your eMMC just by triggering alerts.

I read processes and sockets straight from `/proc`. The November implant replaces `netstat` with a script, and running it starts the malware again, so calling `ps` and `netstat` to collect evidence is a bad idea. The few external tools I do need (`logread`, `iptables-save`, `wg`) are compared with the copy in `/rom` first. If one differs, I run the firmware's and tell you.

Evidence is also attached to the email if it fits (512 KB by default). This matters: someone with root can wipe what's on the router, but not what's already in your inbox. The email also carries the archive's sha256, so if the copy on the router gets altered later, it shows.

## When things go wrong

An alert that doesn't reach you is worth nothing, so:

- If the disk is full or the database breaks, alerts go out from memory. A damaged database is set aside and a new one started.
- If a check fails, you get an email saying it's not seeing what it should.
- The worst alerts go first, and critical ones have an email quota of their own, so noise can't hold them back.
- Past 60 alerts an hour from one check, the rest only go to syslog. Anyone on the LAN can make up MAC addresses all day long.

## Secrets

- **WireGuard**: from `wg show all dump` I drop the interface lines, which carry the private key. Only peer lines are read.
- **UCI**: in diffs, any option with `key`, `pass`, `secret`, `token`, `psk`, `pin` or `auth` in its name shows up as `'***'`. If only a secret changed, the alert says so without showing it.
- **`/etc/shadow`**: I store a hash of the password field, never the field.
- **Private keys and files with passwords** (SSH, dropbear, nginx, WireGuard, `msmtprc`): watched, but the content is never copied. They're recognized by name and by what's inside.
- **Command lines and environments**: passwords masked. `pppd`, for one, gets your ISP password as an argument.

Everything that comes from outside (DHCP hostnames, usernames in log lines, command lines) is sanitized before it reaches the database, the log or the email. That includes invisible and bidi Unicode characters, so a hostname can't look like something else in your inbox.

## Requirements

- OpenWrt with `opkg` and procd
- `python3-light`, `python3-email`, `python3-urllib`, `python3-sqlite3`
- `msmtp` set up with a `default` account
- `wg` if you use WireGuard (GL ships it)

About 30 MB of RAM (measured on x86_64 with Python 3.9; ARM should be similar).

## Install

Copy the repo to the router. From your machine, with `-O` because dropbear has no SFTP:

```sh
scp -O -r openwrtmonitor root@192.168.8.1:/tmp/
```

On the router:

```sh
cd /tmp/openwrtmonitor
sh install.sh
vi /etc/openwrtmonitor.conf      # mail_to
openwrtmonitord --test-mail
openwrtmonitord --scan
/etc/init.d/openwrtmonitor enable
/etc/init.d/openwrtmonitor start
rm -rf /tmp/openwrtmonitor       # its scripts would show up as suspicious
```

`install.sh` installs the packages, copies the code to `/usr/lib/openwrtmonitor`, the daemon to `/usr/bin/openwrtmonitord` and the init script to `/etc/init.d/openwrtmonitor`. It also adds everything to `/etc/sysupgrade.conf`. It won't touch your config if one already exists. The daemon refuses to start while `mail_to` is still the example address.

To upgrade the monitor, do the same: copy it and run `sh install.sh`. It stops the running one, replaces it and starts it again. You'll get an alert saying its own files have changed, which this time is true and it was you. Whatever the new version watches that the old one didn't is learned and listed in a single notice.

After a firmware upgrade the Python packages are gone even if you keep settings, because `sysupgrade` keeps files, not packages. The monitor won't start until you run `sh install.sh` again (or `opkg install python3-light python3-email python3-urllib python3-sqlite3 msmtp`). Expect alerts about packages, firmware and overlay that day.

If you were running ARPMonitor, stop it first (`/etc/init.d/arpmonitor disable && /etc/init.d/arpmonitor stop`). Hosts from `/root/arpmonitor.db` are imported automatically on first start.

## msmtp

Sample `/etc/msmtprc`:

```
defaults
auth           on
tls            on
tls_trust_file /etc/ssl/certs/ca-certificates.crt
syslog         LOG_MAIL

account        alert
host           smtp.example.com
port           587
from           router@example.com
user           router@example.com
password       change-me

account default : alert
```

`chmod 600 /etc/msmtprc`. I use `syslog` instead of `logfile` so nothing gets written to the eMMC.

If the mail server stops answering, the monitor backs off (30 s, then doubling up to 10 minutes) instead of retrying every few seconds, so the checks keep running. Pending alerts go out once mail works again.

## Tuning before leaving it running

```sh
openwrtmonitord --scan
```

Does one pass and shows what it would alert on, without saving anything or sending mail. Mostly useful for `/tmp`: a legitimate hidden file goes in `allow` in `[tmpfs]`, a legitimate script or program in `allow_exec`. Add the type in front (`executable:/tmp/x.json`, `fifo:/tmp/y`) to allow just that at that path. What firmware 4.9.2 leaves in `/tmp` on my Brume 3 is already allowed.

The first run also lists the firmware files that had already changed, with a diff of the scripts. Read that one: from then on they count as normal.

Every allowlist is a place to hide in, so keep them narrow. Allowing a folder in `allow` doesn't allow programs inside it.

Same goes for `[uci] ignore` if some file in `/etc/config` changes on its own and gets noisy.

## Configuration

Everything lives in `/etc/openwrtmonitor.conf`, with comments. The useful bits:

| Section | Option | What for |
|---|---|---|
| `[general]` | `mail_to` | recipient |
| `[general]` | `min_severity` | below this it's stored but not mailed |
| `[general]` | `max_mails_per_hour` | what doesn't fit stays pending and goes out in the next mail. Critical alerts have a second quota of the same size |
| `[general]` | `trusted_tools` | tools you've upgraded with `opkg` and so differ from `/rom` |
| `[logs]` | `trusted_nets` | networks whose SSH logins don't alert (empty: always alert) |
| `[logs]` | `rule_<name>` | your own rules: `severity \| regex` |
| `[wireguard]` | `names` | a name for each peer: `<public key>=phone`. The key already ends in `=`, so you get `...==phone` |
| `[wireguard]` | `session_timeout` | seconds without a handshake before a session counts as closed (900). WireGuard doesn't handshake without traffic; with less, an idle phone would alert every time it wakes up |
| `[wireguard]` | `ignore` | interfaces to skip (`wgclient*` by default: when the router is the client, it connects on its own at boot) |
| `[procs]` | `script_allow`, `path_allow`, `disguise_allow` | exceptions for scripts in `/tmp`, programs in odd places and programs that run under another name |
| `[procs]`, `[outbound]`, `[listen]`, `[mounts]`, `[dns]`, `[firewall]`, `[system]` | `learn_hours` | initial learning period for grow-only baselines |
| `[system]` | `heartbeat_hour` | time of the daily "still alive" mail |
| `[ioc]` | `files`, `ips`, `domains`, `procs`, `env`, `bad_hashes` | the IoCs. Setting one replaces the default list |
| `[ioc]` | `sha256` | more malware hashes, on top of the known ones |

Every section takes `enabled = no` and `interval = <seconds>`.

The DNS module needs dnsmasq query logging. Heads up, it floods the RAM log and pushes other lines out sooner:

```sh
uci set dhcp.@dnsmasq[0].logqueries=1 && uci commit dhcp && /etc/init.d/dnsmasq restart
```

## Usage

```sh
logread -e openwrtmonitord                 # what it's doing
openwrtmonitord --list                     # modules
sqlite3 /root/openwrtmonitor/openwrtmonitor.db \
  'SELECT ts, severity, check_name, title FROM alerts ORDER BY id DESC LIMIT 20'
tar tzf /root/openwrtmonitor/evidence/<file>.tar.gz
```

`sqlite3` needs `opkg install sqlite3-cli`.

## Tests

No router needed:

```sh
python3 -m unittest discover -s tests -v
```

Each one covers a bug I've come across: reads that could hang on a FIFO, a file name that broke its own alert, log lines that never matched, a full disk that swallowed alerts, regexes that could be stalled. One of them checks that the daemon starts with only the Python packages `install.sh` installs.

## Limitations

This is the most important part of the README.

- **Anyone with root can turn it off.** They can kill the process, edit the code or wipe the evidence. That's why there are some safety nets: an email when the daemon is stopped, another when it comes back after being killed, an alert if its code, its config or msmtp's changes (editing them yourself triggers it too, that's expected), and the daily heartbeat. If one day the "still alive" mail doesn't show up, something's wrong. Ideally you watch that heartbeat from outside, for example with a Pi that complains when it's missing.
- **It detects, it doesn't block.** It's an alarm, not a firewall.
- **It looks every few seconds, not all the time.** A process that starts and exits between two passes won't show in `procs`, nor a short connection in `outbound`, although whatever they leave on disk or on the network usually shows up in another module.
- **A rootkit in the kernel can lie to it**, like to any program that asks the kernel. New modules do alert.
- **UDP services on ports 32768 to 60999** aren't reported unless they belong to the kernel, like WireGuard: programs open client sockets there all the time.
- **The baseline is only as good as the moment you take it.** If the router was already compromised, the monitor learns the bad stuff as normal. Install it on freshly flashed firmware without keeping settings. The same goes for the learning period: anything new during those first hours is learned, not reported.
- **IPv4** for ARP. Conntrack handles IPv6, but the default IoC list only has IPv4 networks. Ports and outbound connections cover both.
- **The IoC lists are from 15 December 2026.** RemoteToHome keeps updating theirs.
- **GL firmware process and log names** may change between versions. Log rules for GL's web UI aren't included because I couldn't confirm their format; add them with `rule_<name>` if you need them.
- **Random MACs**: phones with rotating private MACs show up as new devices every time they rotate.

## License

GNU Affero General Public License v3.0. See [LICENSE](LICENSE).
