#!/bin/bash
# Run the integration suite against a .deb inside the Ubuntu-26.04 WSL2
# distro on lab-win11 (issue #111, DESIGN.md §17.12):
#
#   packaging/build-deb.sh 0.9.N
#   test/lab/win11/itest.sh bin/vpncell_0.9.N_amd64.deb [itest flags...]
#
# Examples of itest flags: -test.run 'TestCore|TestSocks', -test.failfast.
# VPNCELL_TEST_VM=0 skips the profiles against free-vm.
#
# On the dev host it builds the test binary (as `make itest` does), packs
# it with this checkout's tracked files, the .deb and bin/vpncell.xpi, and
# copies the bundle to the Windows user's profile. In the distro,
# itest-distro.sh installs the test dependencies and the .deb and runs the
# suite as root with VPNCELL_TEST_INSTALLED=1. The dev host's /etc/vpncell
# and daemon are not used.
#
# free-vm's client configs (/var/lib/vpncell-test/vm, from
# test/scripts/vm-fetch-configs.sh) travel inside the script that wsl.sh
# sends over SSH, as in test/spikes/wslwg. They are never written to the
# Windows disk or printed, and are deleted from the distro when the run
# ends.
#
# Uses lab-win11 and free-vm: one agent at a time (AGENTS.md). Do not run
# it while `make itest` runs on the dev host with the same free-vm client.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
deb=${1:?usage: $0 path/to/vpncell_X_amd64.deb [itest flags...]}
shift
[[ -f "$deb" ]] || { echo "no such file: $deb" >&2; exit 2; }
env_file=${LAB_WIN11_ENV:-$HOME/.config/vpncell-lab/lab-win11.env}
# shellcheck disable=SC1090
. "$env_file"
key=${LAB_WIN11_SSH_KEY/#\~/$HOME}
use_vm=${VPNCELL_TEST_VM:-1}
vmconf=/var/lib/vpncell-test/vm

# Build what `make itest` builds. build-deb.sh already made bin/vpncell.xpi.
make -C "$repo" extension >/dev/null
(cd "$repo" && CGO_ENABLED=0 go test -c -tags integration -o bin/itest ./test/integration)

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
b=$tmp/vpncell-itest
mkdir -p "$b/bin"
git -C "$repo" archive HEAD | tar -x -C "$b"
cp "$repo/bin/itest" "$repo/bin/vpncell.xpi" "$b/bin/"
cp "$deb" "$b/bin/"
# The distro script comes from the working tree, so it can be tested
# before it is committed.
cp "$here/itest-distro.sh" "$b/"
tar -C "$tmp" -czf "$tmp/vpncell-itest.tgz" vpncell-itest

# Into the Windows user's profile; the distro sees it under /mnt/c.
scp -q -o BatchMode=yes -o LogLevel=ERROR -i "$key" "$tmp/vpncell-itest.tgz" \
	"$LAB_WIN11_USER@$LAB_WIN11_ADDR:vpncell-itest.tgz"
win_home=/mnt/c/Users/$LAB_WIN11_USER

# Random here-document delimiter, so file contents cannot end it early.
eof=ITEST_$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
{
	echo 'set -euo pipefail'
	echo "vmconf=$vmconf"
	echo 'install -d -m 0700 "$vmconf"'
	echo 'trap '\''rm -f "$vmconf"/vm-wg.conf "$vmconf"/vm-ovpn.ovpn'\'' EXIT'
	if [[ "$use_vm" != 0 ]]; then
		for f in vm-wg.conf vm-ovpn.ovpn; do
			printf "(umask 077; cat > \"\$vmconf/%s\") <<'%s'\n" "$f" "$eof"
			sudo cat "$vmconf/$f" | tr -d '\r' | sed -e '$a\'
			printf '%s\n' "$eof"
		done
	fi
	printf 'd=/root/vpncell-itest; rm -rf "$d"\n'
	printf 'tar -C /root -xzf %q/vpncell-itest.tgz\n' "$win_home"
	printf 'rm -f %q/vpncell-itest.tgz\n' "$win_home"
	printf 'VPNCELL_TEST_VM=%q bash "$d/itest-distro.sh"' "$use_vm"
	printf ' %q' "$@"
	printf '\n'
} | "$here/wsl.sh" root
