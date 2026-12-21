#!/bin/sh
# openwrtmonitor installer. Run it on the router, from the repo folder:
#   sh install.sh
# Copyright (C) 2026 Jorge Louzao Penalva. License: GNU AGPL v3.
set -e

cd "$(dirname "$0")"

echo "== packages"
opkg update
opkg install python3-light python3-email python3-sqlite3 msmtp ca-bundle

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

echo "== done"
echo "Next steps:"
echo "  1. vi /etc/openwrtmonitor.conf        (mail_to)"
echo "  2. openwrtmonitord --test-mail"
echo "  3. openwrtmonitord --scan             (tune the allowlists)"
echo "  4. /etc/init.d/openwrtmonitor enable && /etc/init.d/openwrtmonitor start"
