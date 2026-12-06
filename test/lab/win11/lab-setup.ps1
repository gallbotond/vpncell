# lab-win11 first-logon setup for the vpncell WSL2 test VM.
# Runs once from autounattend.xml FirstLogonCommands, as the local admin.
$ErrorActionPreference = 'Continue'
Start-Transcript -Path C:\vpncell-lab-setup.log -Append

# 1. virtio drivers + QEMU guest agent from the virtio-win ISO.
$gt = Get-PSDrive -PSProvider FileSystem | ForEach-Object { Join-Path $_.Root 'virtio-win-guest-tools.exe' } | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($gt) { Start-Process -FilePath $gt -ArgumentList '/install','/quiet','/norestart' -Wait } else { Write-Output 'virtio-win-guest-tools.exe not found' }

# 2. OpenSSH server, key auth for the dev host, PowerShell as the default shell.
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd
if (-not (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
}
# The capability's rule allows only the Private profile; the lab LAN comes up as Public.
# Allow SSH on any profile, but only from the local subnet.
Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -Profile Any -RemoteAddress LocalSubnet
$ak = 'C:\ProgramData\ssh\administrators_authorized_keys'
Copy-Item -Path (Join-Path $PSScriptRoot 'authorized_keys') -Destination $ak -Force
icacls.exe $ak /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F'
# Key login only: the Windows OpenSSH default allows passwords, and `vpncell` is a local administrator.
$sc = 'C:\ProgramData\ssh\sshd_config'
if (-not (Test-Path $sc)) { Start-Service sshd; Start-Sleep 2 }  # the service writes the default file on first start
$cfg = Get-Content $sc | Where-Object { $_ -notmatch '^\s*#?\s*(PasswordAuthentication|KbdInteractiveAuthentication)\s' }
# Global options must come before the first Match block.
$i = [array]::FindIndex([string[]]$cfg, [Predicate[string]]{ param($l) $l -match '^\s*Match\s' })
$opts = @('PasswordAuthentication no', 'KbdInteractiveAuthentication no')
if ($i -lt 0) { $cfg = $cfg + $opts } else { $cfg = $cfg[0..($i-1)] + $opts + $cfg[$i..($cfg.Count-1)] }
Set-Content -Path $sc -Value $cfg -Encoding ascii
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force
Restart-Service sshd

# 3. Ping from the LAN, no sleep or hibernation.
Enable-NetFirewallRule -Name 'FPS-ICMP4-ERQ-In' -ErrorAction SilentlyContinue
powercfg.exe /change standby-timeout-ac 0
powercfg.exe /change monitor-timeout-ac 0
powercfg.exe /hibernate off

# 4. Windows features WSL2 needs (WSL itself is installed afterwards over SSH).
dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart

Set-Content -Path C:\vpncell-lab-setup.done -Value (Get-Date -Format o)
Stop-Transcript
shutdown.exe /r /t 15 /c 'vpncell lab setup: reboot for WSL features'
