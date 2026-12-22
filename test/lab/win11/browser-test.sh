#!/bin/bash
# Run the Windows Firefox tests (test/winbrowser, W7 #117) on lab-win11, on
# Windows itself:
#
#   test/lab/win11/browser-test.sh [-test.run=Regexp] [other go test flags]
#
# It builds the extension (bin/vpncell.xpi), the lab command (bin/vpncell-lab)
# and the Windows test binary, copies them to C:\w7 on the VM, and runs the
# tests there. The tests start the lab and two profiles in the WSL2 distro,
# register the native messaging host with `vpncell windows-setup` (the
# distro's installed package, which must be the version under test), drive
# Windows Firefox with geckodriver, capture with pktmon, and clean up. They
# stop and restart the distro. Needs Firefox and geckodriver.exe in C:\w7
# (test/lab/README.md, lab-win11), and the VM running (qm start 134).
# Uses lab-win11 only (not free-vm): one agent at a time (AGENTS.md).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
env_file=${LAB_WIN11_ENV:-$HOME/.config/vpncell-lab/lab-win11.env}
# shellcheck disable=SC1090
. "$env_file"
key=${LAB_WIN11_SSH_KEY/#\~/$HOME}
make -C "$repo" build extension >/dev/null
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
(cd "$repo" && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$tmp/winbrowser.test.exe" ./test/winbrowser)
"$here/win.sh" <<<'New-Item -ItemType Directory -Force C:\w7 | Out-Null' >/dev/null
for f in "$tmp/winbrowser.test.exe" "$repo/bin/vpncell.xpi" "$repo/bin/vpncell-lab"; do
	scp -q -o BatchMode=yes -o LogLevel=ERROR -i "$key" "$f" "$LAB_WIN11_USER@$LAB_WIN11_ADDR:C:/w7/$(basename "$f")"
done
# The test VM's WireGuard client for lab-win11 (free-vm) goes straight into the
# distro for the exit-IP test, and is removed again. Never to the Windows disk.
vmconf=${VM_WG_CONF:-/var/lib/vpncell-test/vm/vm-wg-win11.conf}
cleanup_vm() { "$here/wsl.sh" root <<<'rm -f /root/w7-vm-wg.conf' >/dev/null 2>&1 || true; }
if [[ "${VPNCELL_TEST_VM:-1}" != 0 ]] && sudo test -f "$vmconf"; then
	trap 'cleanup_vm; rm -rf "$tmp"' EXIT
	eof=W7_$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
	{
		printf "(umask 077; cat > /root/w7-vm-wg.conf) <<'%s'\n" "$eof"
		sudo cat "$vmconf" | tr -d '\r' | sed -e '$a\'
		printf '%s\n' "$eof"
	} | "$here/wsl.sh" root >/dev/null
fi
# PowerShell 5.1 splits unquoted -test.x=y arguments, so every flag is quoted.
flags=''
for f in "$@"; do flags="$flags '${f//\'/\'\'}'"; done
"$here/win.sh" <<PS
Set-Location C:\w7
& .\winbrowser.test.exe '-test.v' '-test.count=1' '-test.timeout=40m' $flags 2>&1
exit \$LASTEXITCODE
PS
