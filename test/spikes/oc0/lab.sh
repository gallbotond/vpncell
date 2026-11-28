#!/bin/bash
# OC0 spike (test-only, DESIGN.md §4.5): ocserv 1.3.0 and openconnect 9.12 in
# three test namespaces. Nothing here touches the host namespace:
#
#   vcspike-ocsrv  ocserv, 192.0.2.1/24 + 2001:db8:c::1/64 on veth "srv0"
#   vcspike-ochost stands in for the host namespace: openconnect runs here,
#                  192.0.2.2/24 + 2001:db8:c::2/64 on veth "host0"
#   vcspike-ocprof stands in for a profile namespace: only lo + the tun
#
# Usage: sudo [OTP=1] [PERSIST=true] [COOKIE_TIMEOUT=s] [SESSION_TIMEOUT=s] [NO_UDP=1] lab.sh up DIR | down DIR
set -euo pipefail
cmd=${1:?up|down}; dir=${2:?work dir}
S=vcspike-ocsrv H=vcspike-ochost P=vcspike-ocprof

down() {
  [ -f "$dir/ocserv.pid" ] && kill "$(cat "$dir/ocserv.pid")" 2>/dev/null || true
  for n in $S $H $P; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null || true; done
  sleep 0.5
  for n in $S $H $P; do ip netns del $n 2>/dev/null || true; done
}

if [ "$cmd" = down ]; then down; exit 0; fi
down
umask 077
mkdir -p "$dir"; chmod 711 "$dir"  # ocserv workers (nobody) reach the sec-mod socket here
for n in $S $H $P; do ip netns add $n; ip -n $n link set lo up; done
ip -n $S link add srv0 type veth peer name host0 netns $H
ip -n $S addr add 192.0.2.1/24 dev srv0; ip -n $S addr add 2001:db8:c::1/64 dev srv0 nodad
ip -n $H addr add 192.0.2.2/24 dev host0; ip -n $H addr add 2001:db8:c::2/64 dev host0 nodad
ip -n $S link set srv0 up; ip -n $H link set host0 up
# services behind the gateway (like the lab's 10.99.0.0/24)
ip -n $S link add svc0 type dummy; ip -n $S addr add 10.99.0.10/24 dev svc0
ip -n $S addr add 10.99.0.53/24 dev svc0; ip -n $S addr add fd99::10/64 dev svc0 nodad; ip -n $S link set svc0 up
ip netns exec $S sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

# server certificate (generated now, never committed)
cd "$dir"
certtool --generate-privkey --key-type=ecdsa --outfile ca-key.pem 2>/dev/null
cat > ca.tmpl <<T
cn = "vcspike CA"
ca
cert_signing_key
expiration_days = 2
T
certtool --generate-self-signed --load-privkey ca-key.pem --template ca.tmpl --outfile ca.pem 2>/dev/null
certtool --generate-privkey --key-type=ecdsa --outfile srv-key.pem 2>/dev/null
cat > srv.tmpl <<T
cn = "gw.vcspike.test"
dns_name = "gw.vcspike.test"
ip_address = "192.0.2.1"
tls_www_server
expiration_days = 2
T
certtool --generate-certificate --load-privkey srv-key.pem --load-ca-certificate ca.pem --load-ca-privkey ca-key.pem --template srv.tmpl --outfile srv.pem 2>/dev/null
# test password generated at runtime
head -c 12 /dev/urandom | base64 | tr -d '/+=' > test-password
ocpasswd -c ocpasswd -g users alice < <(cat test-password; cat test-password) >/dev/null
# TOTP user for the OTP check (oathtool): ocserv plain auth with otp file
head -c 20 /dev/urandom | od -An -tx1 | tr -d ' \n' > totp-secret
echo "HOTP/T30/6 bob - $(cat totp-secret)" > users.oath
ocpasswd -c ocpasswd -g users bob < <(cat test-password; cat test-password) >/dev/null

cookie_to=${COOKIE_TIMEOUT:-300}
cat > ocserv.conf <<C
auth = "plain[passwd=$dir/ocpasswd${OTP:+,otp=$dir/users.oath}]"
listen-host = 192.0.2.1
tcp-port = 443
${NO_UDP:+#}udp-port = 443
run-as-user = nobody
run-as-group = nogroup
socket-file = $dir/ocserv.sock
server-cert = $dir/srv.pem
server-key = $dir/srv-key.pem
isolate-workers = false
max-clients = 16
max-same-clients = 4
keepalive = 30
dpd = 20
mobile-dpd = 60
try-mtu-discovery = false
cookie-timeout = $cookie_to
${SESSION_TIMEOUT:+session-timeout = $SESSION_TIMEOUT}
persistent-cookies = ${PERSIST:-false}
deny-roaming = false
rekey-time = 172800
rekey-method = ssl
use-occtl = true
pid-file = $dir/ocserv.pid
device = vpns
predictable-ips = true
default-domain = lab.test corp.test
ipv4-network = 10.98.0.0/24
ipv6-network = fd98::/64
ipv6-subnet-prefix = 112
dns = 10.99.0.53
dns = fd99::53
split-dns = lab.test
tunnel-all-dns = true
route = 10.99.0.0/24
route = fd99::/64
route = 172.16.0.0/12
no-route = 172.16.5.0/255.255.255.0
ping-leases = false
cisco-client-compat = true
dtls-legacy = true
occtl-socket-file = $dir/occtl.sock
C
ip netns exec $S ocserv -c "$dir/ocserv.conf" -f -d 1 > "$dir/ocserv.log" 2>&1 &
for i in $(seq 50); do [ -S "$dir/occtl.sock" ] && break; sleep 0.1; done
[ -S "$dir/occtl.sock" ] || { echo "ocserv did not start" >&2; cat "$dir/ocserv.log" >&2; exit 1; }
# HTTP responder behind the gateway
ip netns exec $S python3 -I -m http.server --bind 10.99.0.10 8080 --directory /usr/share/doc/openconnect >/dev/null 2>&1 &
# the pin openconnect wants for --servercert
certtool --pubkey-info --load-certificate srv.pem --outder 2>/dev/null | openssl dgst -sha256 -binary | base64 | sed 's/^/pin-sha256:/' > pin
echo ready
