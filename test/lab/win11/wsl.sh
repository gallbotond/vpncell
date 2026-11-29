#!/bin/bash
# Run a bash script inside the Ubuntu-26.04 WSL distro on lab-win11, as
# the given user (default vpncell). The script comes on stdin:
#   test/lab/win11/wsl.sh root <<'SH'
#   systemctl is-system-running
#   SH
# The script is passed base64-encoded, because Windows PowerShell 5.1
# mangles embedded double quotes in arguments to native programs.
set -euo pipefail
user=${1:-vpncell}
distro=${LAB_WIN11_DISTRO:-Ubuntu-26.04}
b64=$(base64 -w0)
printf 'wsl.exe -d %s -u %s -- bash -c "echo %s | base64 -d | bash"\n' "$distro" "$user" "$b64" |
	"$(dirname "$0")/win.sh"
