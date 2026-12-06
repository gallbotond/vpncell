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
# free-vm's client configs travel inside the script that wsl.sh sends over
# SSH, as in test/spikes/wslwg. They are never written to the Windows disk
# or printed, and are deleted from the distro when the run ends. In the
# distro they are named vm-wg.conf and vm-ovpn.ovpn, as the suite expects.
# vm-oc.env (free-vm's ocserv login, OC4 #85) travels the same way; the
# OpenConnect VM tests need it.
#
# lab-win11 has its own WireGuard client on free-vm, `vpncell-test-win11`
# (/var/lib/vpncell-test/vm/vm-wg-win11.conf on the dev host). Never send
# the dev host's vm-wg.conf: wg-easy keeps the newest handshake timestamp
# per key, so the same key on two machines locks one of them out. OpenVPN
# uses vm-ovpn-win11.ovpn when it exists, else the shared vm-ovpn.ovpn
# (one certificate: never connect it from both machines at once).
#
# Uses lab-win11 and free-vm: one agent at a time (AGENTS.md). Do not run
# it while `make itest` on the dev host uses free-vm.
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
wg_src=${VM_WG_CONF:-$vmconf/vm-wg-win11.conf}
ovpn_src=${VM_OVPN_CONF:-$vmconf/vm-ovpn-win11.ovpn}
oc_src=${VM_OC_ENV:-$vmconf/vm-oc.env}
if [[ "$use_vm" != 0 ]]; then
	if ! sudo test -f "$wg_src"; then
		echo "no $wg_src: lab-win11 needs its own WireGuard client on free-vm (wg-easy client vpncell-test-win11), never the dev host's vm-wg.conf; or set VPNCELL_TEST_VM=0" >&2
		exit 2
	fi
	if ! sudo test -f "$ovpn_src"; then
		ovpn_src=$vmconf/vm-ovpn.ovpn
		echo "warning: using the shared OpenVPN certificate ($ovpn_src); do not run vm-ovpn on the dev host at the same time" >&2
	fi
	if ! sudo test -f "$oc_src"; then
		echo "no $oc_src: run test/scripts/vm-ocserv-setup.sh on the dev host first, or set VPNCELL_TEST_VM=0" >&2
		exit 2
	fi
fi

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
	echo 'trap '\''rm -f "$vmconf"/vm-wg.conf "$vmconf"/vm-ovpn.ovpn "$vmconf"/vm-oc.env'\'' EXIT'
	if [[ "$use_vm" != 0 ]]; then
		for pair in "vm-wg.conf:$wg_src" "vm-ovpn.ovpn:$ovpn_src" "vm-oc.env:$oc_src"; do
			printf "(umask 077; cat > \"\$vmconf/%s\") <<'%s'\n" "${pair%%:*}" "$eof"
			sudo cat "${pair#*:}" | tr -d '\r' | sed -e '$a\'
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
