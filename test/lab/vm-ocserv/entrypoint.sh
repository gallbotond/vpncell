#!/bin/sh
# Starts the lab web page and ocserv. The page is on 10.99.0.10 (like the
# local lab servers), so a tunnel client reaches it without forwarding;
# internet traffic of clients is NAT'd (full tunnel, exit IP test).
set -eu
ip addr add 10.99.0.10/32 dev lo
mkdir -p /www
cat > /www/index.html <<'HTML'
<!doctype html><title>lab-server vm-oc</title><body>lab-server vm-oc<br>host 10.99.0.10
HTML
busybox httpd -p 10.99.0.10:80 -h /www
iptables -t nat -A POSTROUTING -s 10.204.0.0/24 -j MASQUERADE
mkdir -p /run
exec ocserv -f -c /etc/ocserv/ocserv.conf
