#!/bin/bash
# OC0 spike: send a signal to the spike's openconnect only, never to other
# openconnect processes on the host (NetworkManager, vpncell tunnels).
# Usage: sudo signal.sh USR2|HUP|TERM|KILL
set -eu
sig=$1
pids=$(ip netns pids vcspike-ochost | xargs -r ps -o pid=,comm= -p | awk '$2 == "openconnect" { print $1 }')
[ -n "$pids" ] || { echo "no openconnect in vcspike-ochost" >&2; exit 1; }
kill -"$sig" $pids
