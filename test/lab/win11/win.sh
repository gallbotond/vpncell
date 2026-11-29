#!/bin/bash
# Run a PowerShell script on the lab-win11 VM. The script comes on stdin:
#   test/lab/win11/win.sh <<'PS'
#   wsl.exe --version
#   PS
# Reads ~/.config/vpncell-lab/lab-win11.env (LAB_WIN11_USER, LAB_WIN11_ADDR,
# LAB_WIN11_SSH_KEY). The script goes over stdin because sshd's PowerShell
# default shell mangles double quotes in a command-line argument.
set -euo pipefail
env_file=${LAB_WIN11_ENV:-$HOME/.config/vpncell-lab/lab-win11.env}
# shellcheck disable=SC1090
. "$env_file"
key=${LAB_WIN11_SSH_KEY/#\~/$HOME}
{ echo '$ProgressPreference="SilentlyContinue"; $env:WSL_UTF8="1"'; cat; echo; echo 'exit $LASTEXITCODE'; } |
	ssh -o BatchMode=yes -o LogLevel=ERROR -i "$key" "$LAB_WIN11_USER@$LAB_WIN11_ADDR" \
		'powershell -NoProfile -NonInteractive -Command -' 2>&1 |
	tr -d '\000' | { grep -a -v -E 'post-quantum|store now, decrypt later|server may need to be upgraded|openssh.com/pq.html' || true; }
