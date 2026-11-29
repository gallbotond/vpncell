#!/bin/bash
# Run spike.sh in the Ubuntu-26.04 distro on lab-win11, with the test VM's
# WireGuard client config (vm-wg.conf, fetched by
# test/scripts/vm-fetch-configs.sh). The config travels inside the script
# that wsl.sh sends over SSH; it is never written to the repository or
# printed, and spike.sh deletes its copy in the distro.
#
# Uses free-vm and lab-win11: one agent at a time (AGENTS.md). Do not run
# while `make itest` uses the same vpncell-test client.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
conf=${VM_WG_CONF:-/var/lib/vpncell-test/vm/vm-wg.conf}
# Random here-document delimiter, so file contents cannot end it early.
eof=WSLWG_$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
{
	printf "exec 3<<'%s_C'\n" "$eof"
	sudo cat "$conf" | tr -d '\r' | sed -e '$a\'
	printf '%s_C\n' "$eof"
	printf 'spike=$(mktemp); trap '\''rm -f "$spike"'\'' EXIT\n'
	printf "cat > \"\$spike\" <<'%s_S'\n" "$eof"
	cat "$here/spike.sh"
	printf '%s_S\n' "$eof"
	printf 'TARGET4=%q WAIT=%q bash "$spike" <&3\n' "${TARGET4:-172.30.1.10}" "${WAIT:-20}"
} | "$here/../../lab/win11/wsl.sh" root
