#!/bin/bash
# Run a bash script inside the Ubuntu-26.04 WSL distro on lab-win11, as
# the given user (default vpncell). The script comes on stdin:
#   test/lab/win11/wsl.sh root <<'SH'
#   systemctl is-system-running
#   SH
# The script is passed base64-encoded, because Windows PowerShell 5.1
# mangles embedded double quotes in arguments to native programs.
# It travels on the stdin of wsl.exe, never in a command line: a command
# line (`bash -c "echo <script> | …"`) is readable by every user of the
# distro through /proc/<pid>/cmdline, and by Windows in its process list,
# for as long as the script runs. Scripts may carry credentials (the
# free-vm client configs in itest.sh and test/spikes/wslwg/run.sh).
set -euo pipefail
user=${1:-vpncell}
distro=${LAB_WIN11_DISTRO:-Ubuntu-26.04}
b64=$(base64 -w0)
printf "'%s' | wsl.exe -d %s -u %s -- bash -c \"tr -d '\\\\r\\\\n' | base64 -d | bash\"\n" "$b64" "$distro" "$user" |
	"$(dirname "$0")/win.sh"
