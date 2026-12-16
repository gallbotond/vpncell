#!/bin/bash
# Follow the README's "Windows 11 (WSL2)" steps on lab-win11 and check each
# one (W10, #120, release test):
#
#   ssh root@$LAB_WIN11_PVE_HOST qm rollback 134 clean-setup   # first, by hand
#   ssh root@$LAB_WIN11_PVE_HOST qm start 134
#   test/lab/win11/readme-run.sh bin/vpncell_0.9.N_amd64.deb
#
# The README steps run as the README writes them, as the distro user
# `vpncell`. Three things are test setup, not README steps:
#   - a VPN server: one local lab WireGuard server in the distro
#     (bin/vpncell-lab, endpoint 127.0.0.1:51901) with the `ip rule` that
#     mirrored mode needs for loopback UDP (test/lab/README.md); its client
#     file is put in Windows' Downloads as work.conf, as a user's file would be;
#   - Firefox and geckodriver (installed if missing, as in test/lab/README.md),
#     and the extension, which the test installs as a temporary add-on:
#     release Firefox installs only a signed one;
#   - Windows OpenSSH ends every process of a session when the session ends,
#     so the keep-alive check and the Firefox test run in one SSH session.
# It uses lab-win11 only (not free-vm). One agent at a time (AGENTS.md).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
deb=${1:?usage: readme-run.sh bin/vpncell_<version>_amd64.deb}
debname=$(basename "$deb")
env_file=${LAB_WIN11_ENV:-$HOME/.config/vpncell-lab/lab-win11.env}
# shellcheck disable=SC1090
. "$env_file"
key=${LAB_WIN11_SSH_KEY/#\~/$HOME}
win="$here/win.sh"
wsl="$here/wsl.sh"
tmp=$(mktemp -d)
# hold_start keeps the distro running, as an open Ubuntu terminal does:
# otherwise WSL stops it about 20 s after each command, and the test server
# with it (README step 7). Step 7 stops the holder to test the keep-alive.
holder=
hold_start() {
	ssh -o BatchMode=yes -o LogLevel=ERROR -i "$key" "$LAB_WIN11_USER@$LAB_WIN11_ADDR" \
		'wsl.exe -d Ubuntu-26.04 --exec /bin/sleep 7200' </dev/null >/dev/null 2>&1 &
	holder=$!
	sleep 3
}
hold_stop() { [[ -n $holder ]] && kill "$holder" 2>/dev/null; holder=; }
trap 'hold_stop; rm -rf "$tmp"' EXIT
pass=0 fail=0
ok() { echo "PASS  $*"; pass=$((pass + 1)); }
bad() { echo "FAIL  $*"; fail=$((fail + 1)); }
check() { # check "name" "wanted text" "output"
	if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1 (wanted: $2)"; printf '%s\n' "$3" | sed 's/^/      /' | tail -15; fi
}
put() { scp -q -o BatchMode=yes -o LogLevel=ERROR -i "$key" "$1" "$LAB_WIN11_USER@$LAB_WIN11_ADDR:$2"; }

make -C "$repo" build extension >/dev/null
(cd "$repo" && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$tmp/winbrowser.test.exe" ./test/winbrowser)

# Lab hygiene after a rollback (test/lab/README.md): Windows Update must not
# restart the VM during the run.
"$win" >/dev/null <<'PS'
$k='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; New-Item $k -Force | Out-Null
New-ItemProperty $k -Name AUOptions -PropertyType DWord -Value 2 -Force | Out-Null
New-ItemProperty $k -Name NoAutoRebootWithLoggedOnUsers -PropertyType DWord -Value 1 -Force | Out-Null
New-Item -ItemType Directory -Force C:\w7 | Out-Null
PS
hold_start

echo "== steps 1-2: WSL, Ubuntu 26.04, mirrored mode"
out=$("$win" <<<'wsl.exe --version; Get-Content $env:USERPROFILE\.wslconfig') || true
check "WSL is installed" "WSL version:" "$out"
check ".wslconfig has mirrored mode" "networkingMode=mirrored" "$out"
out=$("$wsl" <<<'systemctl is-system-running; dpkg-query -W vpncell 2>&1 || true') || true
check "systemd runs in the distro" "running" "$out"
check "vpncell is not installed yet (clean state)" "no packages found" "$out"

echo "== step 3: install the package"
put "$deb" "C:/Users/$LAB_WIN11_USER/Downloads/$debname"
out=$("$wsl" <<SH 2>&1
set -e
cp /mnt/c/Users/$LAB_WIN11_USER/Downloads/$debname ~/
sudo apt-get update -q >/dev/null
sudo apt install -y ~/$debname >/dev/null 2>&1
sudo usermod -aG vpncell "\$USER"
dpkg-query -W vpncell
SH
) || true
ver=${debname#vpncell_}
check "apt install of the .deb" "vpncell	${ver%_amd64.deb}" "$out"
# A new session talks to the daemon (control socket: group vpncell).
out=$("$wsl" <<<'vpncell status 2>&1 | head -1') || true
check "vpncell status in a new session (group applied)" "WSL2, networking mode mirrored" "$out"

# Test setup: one lab WireGuard server, its client file in Downloads.
cat >"$tmp/lab.sh" <<SH
ip rule del pref 0 to 127.0.0.1 ipproto udp dport 51901-52055 lookup local 2>/dev/null
ip rule add pref 0 to 127.0.0.1 ipproto udp dport 51901-52055 lookup local
systemctl stop vpncell-lab-w10 2>/dev/null; systemctl reset-failed vpncell-lab-w10 2>/dev/null
rm -rf /run/vpncell-lab-w10 /run/vpncell-lab-w10.log
systemd-run --quiet --no-block --unit=vpncell-lab-w10 -p StandardOutput=file:/run/vpncell-lab-w10.log -p StandardError=file:/run/vpncell-lab-w10.log /mnt/c/w7/vpncell-lab -dir /run/vpncell-lab-w10 -wg 1
for i in \$(seq 1 60); do grep -q 'lab ready' /run/vpncell-lab-w10.log 2>/dev/null && break; sleep 0.5; done
conf=\$(awk '\$1=="wireguard" && \$2=="wg1" {print \$3}' /run/vpncell-lab-w10.log)
cp "\$conf" /mnt/c/Users/$LAB_WIN11_USER/Downloads/work.conf && echo lab-ready
SH
put "$repo/bin/vpncell-lab" "C:/w7/vpncell-lab"
check "test server (not a README step)" "lab-ready" "$("$wsl" root <"$tmp/lab.sh")"

echo "== step 4: import a profile, confined shell"
out=$("$wsl" <<SH 2>&1
cp /mnt/c/Users/$LAB_WIN11_USER/Downloads/work.conf ~/
sudo vpncell import work ~/work.conf
echo "--- in profile:"; vpncell run -T work -- curl -sS -m 15 http://10.99.0.10/ </dev/null
echo; echo "--- host:"; curl -sS -m 5 http://10.99.0.10/ </dev/null || echo host-no-route
echo "--- exe:"; cd /mnt/c && { vpncell run -T work -- cmd.exe /c ver </dev/null && echo exe-started || echo exe-refused; }
echo "--- banner:"; printf 'exit\n' | vpncell shell work 2>&1 | grep 'this is WSL2'
SH
) || true
check "import" "profile work imported" "$out"
check "confined command reaches the profile's server" "lab-server wg1" "$out"
check "the host does not reach it" "host-no-route" "$out"
check "Windows programs do not start in a profile" "exe-refused" "$out"
check "shell banner says so" "Windows programs (.exe) cannot start" "$out"

echo "== step 5: Windows Firefox"
"$win" >/dev/null <<'PS'
$ErrorActionPreference='Stop'
if (-not (Test-Path 'C:\Program Files\Mozilla Firefox\firefox.exe')) {
  $f="$env:TEMP\firefox-setup.exe"
  Invoke-WebRequest 'https://download.mozilla.org/?product=firefox-latest-ssl&os=win64&lang=en-US' -OutFile $f
  $sig=Get-AuthenticodeSignature $f
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Mozilla Corporation') { throw 'bad Firefox signature' }
  Start-Process $f -ArgumentList '/S' -Wait; Remove-Item $f
}
if (-not (Test-Path 'C:\w7\geckodriver.exe')) {
  $z="$env:TEMP\gd.zip"
  Invoke-WebRequest 'https://github.com/mozilla/geckodriver/releases/download/v0.37.1/geckodriver-v0.37.1-win64.zip' -OutFile $z
  if ((Get-FileHash $z -Algorithm SHA256).Hash.ToLower() -ne 'dfed9315abe8d2fbc1b6161a2ee8002452e79cf05ee92fdc653a4e26bc35edd8') { throw 'geckodriver hash' }
  Expand-Archive $z -DestinationPath C:\w7 -Force; Remove-Item $z
}
PS
put "$tmp/winbrowser.test.exe" "C:/w7/winbrowser.test.exe"
put "$repo/bin/vpncell.xpi" "C:/w7/vpncell.xpi"
setup=$("$wsl" <<<'cd ~ && vpncell windows-setup' 2>&1) || true
check "windows-setup registers the relay" 'registry:     HKCU\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell' "$setup"

echo "== step 6: Firefox policy (elevated)"
add=$(grep -A2 '^outside the proxy' <<<"$setup" | grep '^ *\$b=' | sed 's/^ *//')
out=$({ echo "$add"; echo '(Get-ItemProperty "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Preferences\network.dns.native_https_query").Status'; } | "$win") || true
check "the printed Add line sets the policy" "locked" "$out"

echo "== step 7: keep-alive, and Windows Firefox containers"
printf 'cd ~ && vpncell windows-setup --keep-alive | grep "keep-alive:"\n' >"$tmp/ka.sh"
sed -e "s|@KA@|$(base64 -w0 "$tmp/ka.sh")|" >"$tmp/run.ps1" <<'PS'
Set-Location 'C:\'
'@KA@' | wsl.exe -d Ubuntu-26.04 -u vpncell -- bash -c "tr -d '\r\n' | base64 -d | bash"
# Stop the holder (the "open terminal"): only the keep-alive holds the distro now.
Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" | Where-Object { $_.CommandLine -match 'sleep 7200' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep 40
"running after 40 s idle: $((wsl.exe --list --running --quiet) -join ',')"
Set-Location 'C:\w7'
$env:VPNCELL_W10_PROFILE='work'; $env:VPNCELL_W10_URL='http://10.99.0.10/'; $env:VPNCELL_W10_WANT='lab-server wg1'
& .\winbrowser.test.exe '-test.v' '-test.count=1' '-test.run=TestWinReadmeSetup' '-test.timeout=10m' 2>&1
PS
hold_stop
out=$("$win" <"$tmp/run.ps1") || true
hold_start
check "keep-alive is on" "keep-alive:   on" "$out"
check "the distro stays up without a terminal or Firefox" "running after 40 s idle: Ubuntu-26.04" "$out"
check "Windows Firefox container through the profile (TestWinReadmeSetup)" "--- PASS: TestWinReadmeSetup" "$out"

echo "== step 8: Windows programs (best effort)"
out=$("$win" <<'PS'
Set-Location 'C:\'
wsl -d Ubuntu-26.04 vpncell env --powershell work 2>$null | Invoke-Expression
curl.exe -sS -m 15 http://10.99.0.10/
PS
) || true
check "curl.exe with vpncell env --powershell" "lab-server wg1" "$out"

echo "== uninstall on Windows"
out=$("$wsl" <<<'cd ~ && vpncell windows-setup --remove; echo "exit=$?"' 2>&1) || true
check "windows-setup --remove succeeds" "exit=0" "$out"
rm_line=$(grep '^ *\$b=' <<<"$out" | sed 's/^ *//')
out=$({ echo "$rm_line"; cat <<'PS'
"policy: $(Test-Path 'HKLM:\SOFTWARE\Policies\Mozilla')"
"host key: $(Test-Path 'HKCU:\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell')"
"run value: [$((Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run).'vpncell-keepalive')]"
"dir: $(Test-Path $env:LOCALAPPDATA\vpncell)"
PS
} | "$win") || true
check "policy removed" "policy: False" "$out"
check "native host key removed" "host key: False" "$out"
check "keep-alive entry removed" "run value: []" "$out"
check "%LOCALAPPDATA%\\vpncell removed" "dir: False" "$out"

"$wsl" root >/dev/null 2>&1 <<'SH' || true
systemctl stop vpncell-lab-w10; ip rule del pref 0 to 127.0.0.1 ipproto udp dport 51901-52055 lookup local
SH
"$win" >/dev/null 2>&1 <<<"Remove-Item \$env:USERPROFILE\\Downloads\\work.conf -ErrorAction SilentlyContinue" || true
echo "== $pass passed, $fail failed"
[[ $fail == 0 ]]
