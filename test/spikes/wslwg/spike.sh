#!/bin/bash
# WSL2 spike (DESIGN.md §17.4 item 6): does a kernel WireGuard handshake
# reply reach the distro? Runs as root INSIDE the WSL distro on lab-win11.
#
# It builds the device the way vpncelld does (§4.3 step 2): created in the
# distro's network namespace, so its UDP socket stays there, then moved
# into a test namespace that holds the addresses and routes. A capture on
# the distro's eth0 counts the packets to and from the endpoint.
#
# Input: the WireGuard client config (wg-quick format) on stdin.
# Output: key=value result lines. Cleans up after itself.
set -euo pipefail

NS=vm-wslwg
DEV=wslwg0
TARGET4=${TARGET4:-172.30.1.10}   # free-vm whoami, via the tunnel
WAIT=${WAIT:-20}

work=$(mktemp -d /root/wslwg.XXXXXX)
chmod 700 "$work"
cleanup() {
	ip netns del "$NS" 2>/dev/null || true
	ip link del "$DEV" 2>/dev/null || true
	rm -rf "/etc/netns/$NS"
	[ -n "${tcpdump_pid:-}" ] && kill "$tcpdump_pid" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

cat > "$work/client.conf"
conf=$work/client.conf

if ! command -v wg >/dev/null || ! command -v tcpdump >/dev/null; then
	DEBIAN_FRONTEND=noninteractive apt-get -qq update >/dev/null
	DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends wireguard-tools tcpdump >/dev/null
fi

ifval() { sed -n "/^\[Interface\]/,/^\[/{s/^$1[[:space:]]*=[[:space:]]*//p}" "$conf" | head -1; }
addrs=$(ifval Address)
mtu=$(ifval MTU)
endpoint=$(sed -n 's/^Endpoint[[:space:]]*=[[:space:]]*//p' "$conf" | head -1)
ep_host=${endpoint%:*}; ep_host=${ep_host#[}; ep_host=${ep_host%]}
ep_port=${endpoint##*:}
grep -v -E '^(Address|MTU|DNS)[[:space:]]*=' "$conf" > "$work/wg.conf"

echo "kernel=$(uname -r)"
echo "networking_mode=$(wslinfo --networking-mode 2>/dev/null || echo unknown)"
echo "endpoint_family=$(case $ep_host in *:*) echo ipv6;; *) echo ipv4;; esac)"

ip netns del "$NS" 2>/dev/null || true
ip netns add "$NS"
ip -n "$NS" link set lo up
# Profile DNS, as vpncell does (§5). `ip netns exec` bind-mounts this file
# over /etc/resolv.conf; WSL's own resolver (10.255.255.254) is only on the
# distro's loopback and is not reachable from the namespace.
dns=$(ifval DNS)
if [ -n "$dns" ]; then
	install -d -m 755 "/etc/netns/$NS"
	for d in ${dns//,/ }; do echo "nameserver $d"; done > "/etc/netns/$NS/resolv.conf"
fi

# Device in the distro's namespace (socket stays here), then moved.
ip link add "$DEV" type wireguard
wg setconf "$DEV" "$work/wg.conf"
ip link set "$DEV" netns "$NS"
for a in ${addrs//,/ }; do ip -n "$NS" addr add "$a" dev "$DEV"; done
[ -n "$mtu" ] && ip -n "$NS" link set "$DEV" mtu "$mtu"
ip -n "$NS" link set "$DEV" up
ip -n "$NS" route add default dev "$DEV"
ip -n "$NS" -6 route add default dev "$DEV" 2>/dev/null || true

# Capture endpoint traffic on the distro's eth0.
tcpdump -i eth0 -n -U -w "$work/cap.pcap" "udp and host $ep_host and port $ep_port" 2>/dev/null &
tcpdump_pid=$!
sleep 1

listen_port=$(ip netns exec "$NS" wg show "$DEV" listen-port)
echo "listen_port=$listen_port"
echo "socket_in_distro_ns=$(ss -uanH "sport = :$listen_port" | grep -q . && echo yes || echo no)"

# Trigger the handshake and wait for it.
ip netns exec "$NS" ping -c1 -W2 "$TARGET4" >/dev/null 2>&1 || true
hs=0
for _ in $(seq "$WAIT"); do
	hs=$(ip netns exec "$NS" wg show "$DEV" latest-handshakes | awk '{print $2}')
	[ "${hs:-0}" -gt 0 ] && break
	sleep 1
done
echo "handshake=$([ "${hs:-0}" -gt 0 ] && echo ok || echo none)"

ping_ok=$(ip netns exec "$NS" ping -c5 -i0.3 -W2 "$TARGET4" 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p' || true)
echo "ping_${TARGET4}_received=${ping_ok:-0}/5"
http=$(ip netns exec "$NS" curl -s -m 8 -o /dev/null -w '%{http_code}' "http://$TARGET4/" || true)
echo "http_${TARGET4}=${http:-none}"
exit4=$(ip netns exec "$NS" curl -4 -s -m 8 https://ifconfig.me 2>/dev/null || true)
exit6=$(ip netns exec "$NS" curl -6 -s -m 8 https://ifconfig.me 2>/dev/null || true)
echo "exit_ipv4_through_tunnel=$([ -n "$exit4" ] && echo yes || echo no)"
echo "exit_ipv6_through_tunnel=$([ -n "$exit6" ] && echo yes || echo no)"
ip netns exec "$NS" wg show "$DEV" transfer | awk '{print "wg_rx_bytes=" $2; print "wg_tx_bytes=" $3}'

sleep 1
kill "$tcpdump_pid" 2>/dev/null || true
wait "$tcpdump_pid" 2>/dev/null || true
tcpdump_pid=
out=$(tcpdump -n -r "$work/cap.pcap" "dst host $ep_host" 2>/dev/null | wc -l)
in=$(tcpdump -n -r "$work/cap.pcap" "src host $ep_host" 2>/dev/null | wc -l)
echo "eth0_packets_to_endpoint=$out"
echo "eth0_packets_from_endpoint=$in"
echo "distro_ipv6_default_route=$(ip -6 route show default | grep -q . && echo yes || echo no)"
