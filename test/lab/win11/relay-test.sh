#!/bin/bash
# Run the WSL2 relay's tests (internal/wslrelay, W5 #115) on lab-win11, on
# Windows itself:
#
#   test/lab/win11/relay-test.sh [go test flags, e.g. -test.run=TestEcho]
#
# It cross-compiles the test binary, copies it to the Windows user's
# profile, and runs it twice: with the tests' fake wsl.exe, and with the
# real wsl.exe (VPNCELL_TEST_WSL_DISTRO=Ubuntu-26.04, the real distro's host
# programs /bin/cat, /bin/sh and python3). The second run covers the framing
# tests through wsl.exe (1 byte to 1 MiB, binary payloads, EOF, both
# directions) and a hard kill of the relay (no wsl.exe and no host left).
#
# Needs lab-win11 running (qm start 134). It does not use free-vm or the dev
# host's daemon; one agent at a time on lab-win11 (AGENTS.md).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
env_file=${LAB_WIN11_ENV:-$HOME/.config/vpncell-lab/lab-win11.env}
# shellcheck disable=SC1090
. "$env_file"
key=${LAB_WIN11_SSH_KEY/#\~/$HOME}
distro=${LAB_WIN11_DISTRO:-Ubuntu-26.04}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
(cd "$repo" && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$tmp/wslrelay.test.exe" ./internal/wslrelay)
scp -q -o BatchMode=yes -o LogLevel=ERROR -i "$key" "$tmp/wslrelay.test.exe" "$LAB_WIN11_USER@$LAB_WIN11_ADDR:wslrelay.test.exe"
# PowerShell 5.1 splits unquoted -test.x=y arguments, so every flag is quoted.
flags=''
for f in "$@"; do flags="$flags '${f//\'/\'\'}'"; done
status=0
"$here/win.sh" <<PS || status=$?
Set-Location \$env:USERPROFILE
\$fail = 0
foreach (\$real in \$false, \$true) {
  if (\$real) { \$env:VPNCELL_TEST_WSL_DISTRO = '$distro' } else { Remove-Item Env:VPNCELL_TEST_WSL_DISTRO -ErrorAction SilentlyContinue }
  "=== relay tests, \$(if (\$real) { 'fake and real wsl.exe' } else { 'fake wsl.exe' })"
  & .\wslrelay.test.exe '-test.v' '-test.count=1' '-test.timeout=20m' $flags 2>&1 | Where-Object { \$_ -match '^(---|\s+---|ok|FAIL|PASS|panic)|_test.go' }
  if (\$LASTEXITCODE -ne 0) { \$fail = 1 }
}
Remove-Item .\wslrelay.test.exe -Force -ErrorAction SilentlyContinue
if (\$fail) { exit 1 }
PS
exit $status
