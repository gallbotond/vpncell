#!/bin/bash
# OC0 spike: the tunnel phase as root in the host stand-in namespace, the
# cookie on stdin (never in argv), hook.sh as --script. Exit code -> DIR/oc.rc.
# Usage: sudo connect.sh DIR AUTHFILE [extra openconnect args]
set -u
dir=$1 auth=$2; shift 2
# Parse, never eval: the values come from the server. openconnect prints
# NAME='value'; anything else gives an empty value.
val() { sed -n "s/^$1='\([^']*\)'\$/\1/p" "$auth"; }
CONNECT_URL=$(val CONNECT_URL) FINGERPRINT=$(val FINGERPRINT) RESOLVE=$(val RESOLVE)
[ -n "$CONNECT_URL" ] && [ -n "$FINGERPRINT" ] && [ -n "$RESOLVE" ] || { echo "no CONNECT_URL/FINGERPRINT/RESOLVE in $auth" >&2; exit 1; }
umask 077  # oc.log and hook.log (the whole hook environment) stay 0600
rm -f "$dir/hook.log" "$dir/oc.log" "$dir/oc.rc"
cp "$(dirname "$0")/hook.sh" "$dir/hook.sh"
export OC_SPIKE_LOG=$dir/hook.log
setsid bash -c '
  sed -n "s/^COOKIE=\x27\(.*\)\x27$/\1/p" "$1" |
    ip netns exec vcspike-ochost openconnect --cookie-on-stdin --non-inter \
      --servercert "$2" --resolve "$3" --script "$5/hook.sh" --interface vpnoc1 "${@:6}" "$4" > "$5/oc.log" 2>&1
  echo $? > "$5/oc.rc"' _ "$auth" "$FINGERPRINT" "$RESOLVE" "$CONNECT_URL" "$dir" "$@" &
