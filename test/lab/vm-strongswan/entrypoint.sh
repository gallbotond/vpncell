#!/bin/sh
# Starts the lab web page and charon. The page is on 10.99.0.10 (like the
# local lab servers); internet traffic of clients is NAT'd (full tunnel,
# exit address test): IPv4 through the VM, IPv6 from the container's own
# public address.
set -eu
ip addr add 10.99.0.10/32 dev lo
mkdir -p /www
cat > /www/index.html <<'HTML'
<!doctype html><title>lab-server vm-ik</title><body>lab-server vm-ik<br>host 10.99.0.10
HTML
busybox httpd -p 10.99.0.10:80 -h /www
iptables -t nat -A POSTROUTING -s 10.205.0.0/24 -j MASQUERADE
ip6tables -t nat -A POSTROUTING -s fd97:205::/112 -j MASQUERADE
export STRONGSWAN_CONF=/etc/strongswan-lab.conf
(
	n=0
	while [ ! -S /run/charon.vici ] && [ $n -lt 50 ]; do sleep 0.2; n=$((n + 1)); done
	swanctl --load-all --noprompt --uri unix:///run/charon.vici
) &
exec /usr/sbin/charon-systemd
