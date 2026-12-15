# The WSL2 suite in NAT mode on a GitHub `windows-latest` runner (W9, #119,
# DESIGN.md §17.12). Called by the `wsl-nat` job in .github/workflows/ci.yml:
#
#   test/ci/wsl-nat.ps1 -Bundle <dir with bin/ and the checkout> [-TestArgs ...]
#
# It writes a .wslconfig with networkingMode=nat, installs the Ubuntu-26.04
# distro, turns systemd on, copies the bundle (the .deb, the integration test
# binary, the extension, the checkout's test scripts) into the distro and runs
# test/lab/win11/itest-distro.sh there. That script installs the test
# dependencies and the .deb and runs the integration suite as root.
#
# The runner has no IPv6 and no secrets: VPNCELL_TEST_VM=0 leaves out the
# tests against free-vm, which need both. About 1 % of WSL2 jobs on the
# runners freeze (actions/runner-images#14938), so each step that starts WSL
# has a timeout and one retry; a retry is a rerun of the same step, never a
# skipped test.
param(
	[Parameter(Mandatory)][string]$Bundle,
	[string]$Distro = 'Ubuntu-26.04',
	[string]$Mode = 'nat',
	[int]$StepTimeoutMinutes = 15,
	[int]$SuiteTimeoutMinutes = 75,
	[string[]]$TestArgs = @()
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:WSL_UTF8 = '1'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Log($m) { Write-Host "==> $m" }

# Run wsl.exe with arguments. Its output goes straight to the job log (the
# child inherits the console). Returns the exit code, or $null when the
# timeout kills it (a frozen job).
function Invoke-Wsl([string[]]$WslArgs, [int]$Minutes, [string]$StdinFile = $null) {
	$p = @{ FilePath = 'wsl.exe'; ArgumentList = $WslArgs; PassThru = $true; NoNewWindow = $true }
	if ($StdinFile) { $p.RedirectStandardInput = $StdinFile }
	$proc = Start-Process @p
	if (-not $proc.WaitForExit($Minutes * 60 * 1000)) {
		Log "timed out after $Minutes min: $($WslArgs -join ' ')"
		Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
		return $null
	}
	return $proc.ExitCode
}

# Run a bash script in the distro as root. The script goes over stdin: an
# argument with spaces does not survive Start-Process's argument list (a
# `bash -c "a; b"` ran only `a`, which a first run of this job showed).
function Invoke-WslScript([string]$Script, [int]$Minutes) {
	$f = New-TemporaryFile
	[IO.File]::WriteAllText($f.FullName, ($Script -replace "`r", ''))
	try { return Invoke-Wsl @('-d', $Distro, '-u', 'root', '--', 'bash', '-s') $Minutes $f.FullName }
	finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
}

# One retry after a timeout or a failure of WSL itself (not of the tests).
function Step([string]$Name, [scriptblock]$Body) {
	for ($try = 1; $try -le 2; $try++) {
		Log "$Name (attempt $try)"
		$ok = & $Body
		if ($ok) { return }
		Log "$Name failed; WSL state:"
		wsl.exe --status 2>&1 | Write-Host
		wsl.exe --shutdown 2>&1 | Out-Null
		Start-Sleep -Seconds 5
	}
	throw "$Name failed twice"
}

Log 'wsl --version'
wsl.exe --version
Log 'wsl --status'
wsl.exe --status

Set-Content -Path "$env:USERPROFILE\.wslconfig" -Value "[wsl2]`nnetworkingMode=$Mode`n" -Encoding ascii

Step "install $Distro" {
	if ((wsl.exe --list --quiet 2>$null) -match $Distro) { return $true }
	$rc = Invoke-Wsl @('--install', '-d', $Distro, '--web-download', '--no-launch') $StepTimeoutMinutes
	return ($rc -eq 0)
}

# systemd, a normal user (the suite's browser tests expect one) and root
# access without a password, all as root in the distro.
$setup = @'
set -eu
id vpncell >/dev/null 2>&1 || useradd --create-home --shell /bin/bash vpncell
echo 'vpncell ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-vpncell-ci
chmod 0440 /etc/sudoers.d/90-vpncell-ci
printf '[boot]\nsystemd=true\n[user]\ndefault=vpncell\n' > /etc/wsl.conf
'@
Step "configure $Distro" {
	$rc = Invoke-WslScript $setup $StepTimeoutMinutes
	if ($rc -ne 0) { return $false }
	wsl.exe --terminate $Distro | Out-Null
	Start-Sleep -Seconds 3
	# Start it again and wait for systemd.
	$rc = Invoke-WslScript "systemctl is-system-running --wait || true`nwslinfo --networking-mode" $StepTimeoutMinutes
	return ($rc -eq 0)
}

$mode = (wsl.exe -d $Distro -u root -- wslinfo --networking-mode 2>$null | Out-String).Trim()
Log "networking mode in the distro: $mode"
if ($mode -ne $Mode) { throw "the distro runs in '$mode' mode, not '$Mode'" }

# Copy the bundle into the distro's file system (the suite runs from there,
# as on lab-win11).
$bundleWsl = (wsl.exe -d $Distro -u root -- wslpath -a ($Bundle -replace '\\', '/') | Out-String).Trim()
Log "bundle: $Bundle -> $bundleWsl"
$copy = "set -eu; rm -rf /root/vpncell-itest; mkdir -p /root/vpncell-itest; cp -a '$bundleWsl'/. /root/vpncell-itest/; chmod +x /root/vpncell-itest/bin/itest; cp /root/vpncell-itest/test/lab/win11/itest-distro.sh /root/vpncell-itest/; ls /root/vpncell-itest/bin"
Step 'copy the bundle' {
	$rc = Invoke-WslScript $copy $StepTimeoutMinutes
	return ($rc -eq 0)
}

# The suite. A timeout here is retried once (a freeze), a failing test is
# not: it fails the job.
$quoted = ($TestArgs | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" }) -join ' '
$run = "VPNCELL_TEST_VM=0 bash /root/vpncell-itest/itest-distro.sh $quoted"
$suiteRc = $null
for ($try = 1; $try -le 2; $try++) {
	Log "run the suite (attempt $try)"
	$suiteRc = Invoke-WslScript $run $SuiteTimeoutMinutes
	if ($null -ne $suiteRc) { break }
	wsl.exe --shutdown 2>&1 | Out-Null
	Start-Sleep -Seconds 5
}
# The log, for the job's artifact.
New-Item -ItemType Directory -Force -Path "$Bundle\logs" | Out-Null
Invoke-WslScript "for f in itest.log lab-setup.log; do cp /root/vpncell-itest/`$f '$bundleWsl/logs/' 2>/dev/null || true; done" $StepTimeoutMinutes | Out-Null
if ($null -eq $suiteRc) { throw 'the suite timed out twice' }
# An exit status counts only if the suite ran to its end: the test binary's
# last line is PASS or FAIL (a script that stopped early has none).
$tail = Get-Content "$Bundle\logs\itest.log" -Tail 3 -ErrorAction SilentlyContinue | Out-String
if ($tail -notmatch '(?m)^(PASS|FAIL)\s*$') { throw "the suite did not run to its end (no final PASS or FAIL line in itest.log)" }
Log "suite exit status $suiteRc"
exit $suiteRc
