#!/bin/bash
# OC0 spike: `openconnect --authenticate` as an unprivileged user (uid 1000)
# in the host stand-in namespace, with the lab's test password.
# Usage: sudo auth.sh DIR OUT [user]   (OUT gets the five assignments, mode 0600)
set -u
dir=$1 out=$2 user=${3:-alice}
umask 077
ip netns exec vcspike-ochost setpriv --reuid=1000 --regid=1000 --init-groups \
  openconnect --authenticate --user "$user" --passwd-on-stdin --non-inter \
  --servercert "$(cat "$dir/pin")" https://192.0.2.1/ < "$dir/test-password" > "$out" 2> "$out.err"
echo "authenticate exit $?"
