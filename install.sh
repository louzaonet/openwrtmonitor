#!/bin/sh
# openwrtmonitor installer. Run it on the router, from the repo folder:
#   sh install.sh
# Copyright (C) 2026 Jorge Louzao Penalva. License: GNU AGPL v3.
set -e

cd "$(dirname "$0")"

echo "== packages"
opkg update
# python3-urllib: Python's email module needs it, and python3-email doesn't pull it in
opkg install python3-light python3-email python3-urllib python3-sqlite3 msmtp ca-bundle

# Upgrading: stop it cleanly before changing its files under its feet
WAS_RUNNING=0
if [ -x /etc/init.d/openwrtmonitor ] && pgrep -f /usr/bin/openwrtmonitord >/dev/null 2>&1; then
	WAS_RUNNING=1
	echo "== stopping the running monitor (you'll get an email saying so)"
	/etc/init.d/openwrtmonitor stop
fi

echo "== files"
mkdir -p /usr/lib/openwrtmonitor
rm -rf /usr/lib/openwrtmonitor/owm
cp -r owm /usr/lib/openwrtmonitor/
rm -rf /usr/lib/openwrtmonitor/owm/__pycache__ /usr/lib/openwrtmonitor/owm/checks/__pycache__
cp openwrtmonitord.py /usr/bin/openwrtmonitord && chmod 0755 /usr/bin/openwrtmonitord
cp openwrtmonitor.init /etc/init.d/openwrtmonitor && chmod 0755 /etc/init.d/openwrtmonitor
if [ ! -f /etc/openwrtmonitor.conf ]; then
	cp openwrtmonitor.conf /etc/openwrtmonitor.conf && chmod 0600 /etc/openwrtmonitor.conf
	echo "   created /etc/openwrtmonitor.conf: set mail_to"
else
	echo "   /etc/openwrtmonitor.conf already exists, leaving it alone"
fi
mkdir -p /root/openwrtmonitor && chmod 700 /root/openwrtmonitor

echo "== keep across firmware upgrades"
for f in /usr/bin/openwrtmonitord /etc/init.d/openwrtmonitor /usr/lib/openwrtmonitor/ \
         /etc/openwrtmonitor.conf /root/openwrtmonitor/ /etc/msmtprc; do
	grep -qxF "$f" /etc/sysupgrade.conf 2>/dev/null || echo "$f" >> /etc/sysupgrade.conf
done

echo "== checking that it starts"
/usr/bin/openwrtmonitord --list >/dev/null || {
	echo "It doesn't start. The error is above." >&2
	exit 1
}

if [ "$WAS_RUNNING" = 1 ]; then
	/etc/init.d/openwrtmonitor start
	echo "== upgraded and running again. Expect one alert about its own files having changed."
	exit 0
fi

echo "== done"
echo "Next steps:"
echo "  1. vi /etc/openwrtmonitor.conf        (mail_to)"
echo "  2. openwrtmonitord --test-mail"
echo "  3. openwrtmonitord --scan             (tune the allowlists)"
echo "  4. /etc/init.d/openwrtmonitor enable && /etc/init.d/openwrtmonitor start"
echo "  5. delete this folder if it's in /tmp: its scripts would show up as suspicious"
