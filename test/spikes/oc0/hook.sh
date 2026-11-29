#!/bin/bash
# Recording stand-in for `vpncelld oc-hook` (OC0 spike only). openconnect
# runs it with the vpnc-script environment. It logs the environment, then,
# like the planned hook, moves the tun into the profile namespace and
# configures it there; it never changes the namespace it runs in.
P=vcspike-ocprof
log=${OC_SPIKE_LOG:?}
{
  echo "=== $(date +%T.%N) reason=$reason pid=$$ ppid=$PPID netns=$(ip netns identify $$ 2>/dev/null)"
  env | sort | grep -vE '^(PATH|PWD|SHLVL|_|OC_SPIKE_LOG|LANG|LC_.*|HOME|LOGNAME|USER|TERM|INVOCATION_ID|JOURNAL_STREAM|SYSTEMD_EXEC_PID)='
  echo "--- tun in this ns: $(ip -o link show "$TUNDEV" 2>&1 | cut -c1-80)"
  echo "--- tun in profile ns: $(ip -n $P -o link show "$TUNDEV" 2>&1 | cut -c1-80)"
} >> "$log"
case "$reason" in
  connect)
    if ip link show "$TUNDEV" >/dev/null 2>&1; then ip link set "$TUNDEV" netns $P; fi
    ip -n $P addr flush dev "$TUNDEV"
    ip -n $P link set "$TUNDEV" mtu "${INTERNAL_IP4_MTU:-1400}" up
    [ -n "$INTERNAL_IP4_ADDRESS" ] && ip -n $P addr add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
    [ -n "$INTERNAL_IP6_NETMASK" ] && ip -n $P addr add "$INTERNAL_IP6_NETMASK" dev "$TUNDEV" nodad
    [ -n "$INTERNAL_IP6_ADDRESS" ] && [ -z "$INTERNAL_IP6_NETMASK" ] && ip -n $P addr add "$INTERNAL_IP6_ADDRESS/128" dev "$TUNDEV" nodad
    ip -n $P route replace default dev "$TUNDEV"
    [ -n "$INTERNAL_IP6_ADDRESS$INTERNAL_IP6_NETMASK" ] && ip -n $P -6 route replace default dev "$TUNDEV"
    echo "--- after connect: $(ip -n $P -br addr show dev "$TUNDEV")" >> "$log"
    ;;
  reconnect)
    echo "--- reconnect: tun in profile ns? $(ip -n $P -br addr show dev "$TUNDEV" 2>&1)" >> "$log"
    ;;
esac
exit 0
