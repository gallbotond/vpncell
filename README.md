# vpncell

vpncell keeps several VPN connections up at the same time, each in its own
Linux network namespace (a *cell*), and lets you choose which one a program
uses:

- **Terminal:** `vpncell shell <profile>` opens a shell whose traffic goes
  only through that profile's VPN. `vpncell run <profile> -- <cmd>` runs one
  command.
- **Firefox:** a WebExtension maps Multi-Account Containers to profiles.

WireGuard, OpenVPN and OpenConnect (Cisco AnyConnect first; GlobalProtect,
F5, Fortinet and others as described under "OpenConnect profiles") profiles
are supported, side by side.

Profiles may use the same private address ranges and internal hostnames; they
never see each other, the host's `localhost` or the LAN. If a tunnel is down,
traffic fails instead of falling back to the normal connection.

Design: [docs/DESIGN.md](docs/DESIGN.md). Build history and open items:
[docs/PROGRESS.md](docs/PROGRESS.md) (index per platform; Linux:
[docs/progress/linux.md](docs/progress/linux.md), Windows:
[docs/progress/windows.md](docs/progress/windows.md)).

## Supported platforms

| Platform | State | Install |
|---|---|---|
| Ubuntu 26.04 LTS, amd64 | supported | "Install (Ubuntu 26.04 LTS)" |
| Windows 11 x64, in an Ubuntu 26.04 WSL2 distribution | supported; mirrored networking mode recommended, NAT mode with limits | "Windows 11 (WSL2)" |
| Windows without WSL2 | not available. A Firefox-only fallback comes later, and only if users ask for it ([#70](https://github.com/gallbotond/vpncell/issues/70)) | — |
| macOS | not available. The design is approved (DESIGN.md §17.3); no code yet | — |
| Other Linux distributions, arm64 | not tested; there is no arm64 package | — |

What works where:

| Feature | Ubuntu 26.04 | Windows 11 (WSL2) |
|---|---|---|
| WireGuard, OpenVPN profiles | yes | yes |
| OpenConnect profiles | yes | yes; tested against lab servers only ("Limits on Windows") |
| IKEv2 profiles | yes | no: Microsoft's x64 WSL kernel has no XFRM interfaces |
| Confined shells (`vpncell shell`, `vpncell run`) | yes | yes, in WSL terminals |
| Firefox containers | yes (deb, tarball and snap Firefox) | yes, Windows Firefox, unless Smart App Control is on |
| Windows programs (PowerShell, Windows apps) | — | not confined; `vpncell env --powershell` is best effort |
| Profiles start | at boot | when the distribution starts; they stop with it |

## Install (Ubuntu 26.04 LTS)

```bash
packaging/build-deb.sh            # builds bin/vpncell_<version>_amd64.deb
sudo apt install ./bin/vpncell_*_amd64.deb
sudo usermod -aG vpncell "$USER"  # then log out and in again
```

The new group applies only to login sessions that start **after**
`usermod`: log out of the desktop and in again (opening a new terminal is
not enough). To use vpncell at once without logging out, for example for a
demo, start a shell that has the group, or run one command with it:

```bash
newgrp vpncell                    # this shell only
sg vpncell -c 'vpncell list'      # one command
```

If a command says `permission denied on /run/vpncell/control.sock`, the
message tells you which case it is: not in the group (`usermod`), or in the
group but in a login session that started before (`newgrp`/`sg`, or log in
again).

The package installs:

| Path | What |
|---|---|
| `/usr/sbin/vpncelld` | the daemon (`vpncelld.service`, enabled and started) |
| `/usr/bin/vpncell` | the command-line client |
| `/usr/lib/vpncell/vpncell-native` | Firefox native messaging host |
| `/usr/lib/mozilla/native-messaging-hosts/vpncell.json` | its manifest (deb, tarball and snap Firefox) |
| `/usr/lib/systemd/system/vpncell-openvpn@.service` | one OpenVPN tunnel per profile, started by the daemon |
| `/usr/lib/systemd/system/vpncell-charon.service`, `/usr/lib/vpncell/strongswan.conf` | vpncell's own strongSwan charon for IKEv2 profiles, started and stopped by the daemon (needs `charon-systemd`, see "IKEv2 profiles") |
| `/usr/share/vpncell/apparmor/charon-systemd` | AppArmor rules for vpncell's charon, included from `/etc/apparmor.d/local/usr.sbin.charon-systemd` by the package |
| `/usr/lib/NetworkManager/conf.d/90-vpncell.conf` | keeps NetworkManager away from tunnel devices |
| `/usr/share/vpncell/vpncell-unsigned.xpi` | the Firefox extension (unsigned) |
| `/etc/vpncell/vpncell.toml` | global settings (SOCKS port range) |

and creates the group `vpncell`. Members may talk to the daemon; each
profile's `[access]` list decides who may use it.

Then import a profile and use it:

```bash
sudo vpncell import work ~/Downloads/work.conf      # wg-quick file
sudo vpncell import lab ~/Downloads/lab.ovpn        # OpenVPN; --auth-file for user/password
vpncell shell work
```

### Upgrade

Installing a newer `.deb` restarts the daemon without stopping anything:
tunnels, namespaces, SOCKS ports and sessions stay, and the new daemon
adopts them.

### Uninstall

`sudo apt remove vpncell` stops all sessions and OpenVPN tunnels, removes
every namespace, tunnel device, SOCKS listener and runtime file, and the
native messaging manifests (system-wide and the per-user copies written by
`vpncell firefox-setup --user`). Profiles stay in `/etc/vpncell`.
`sudo apt purge vpncell` also removes `/etc/vpncell`, `/var/lib/vpncell`
and the `vpncell` group. Removal also takes vpncell's entries out of the
Firefox policy file.

You must be in the `vpncell` group to talk to the daemon, and listed in the
profile's `[access]` section (`import` adds the user who ran `sudo`).

### When the daemon is not running

Commands never hang on a stopped daemon. systemd keeps the control socket
open while `vpncelld` is stopped (so restarts and upgrades never refuse a
connection), which means a command cannot see at once that nobody is
there. After 2 s without an answer it prints `waiting for vpncelld…` and
checks the unit: if `vpncelld.service` is stopped it fails with
`vpncelld is stopped (start it with: sudo systemctl start vpncelld; …)`.
While the daemon is restarting (`systemctl restart`, a package upgrade, a
crash followed by `Restart=`) the command keeps waiting and then
completes; it gives up after 30 s with `vpncelld is not answering`.
The Firefox extension's native host uses the same rules.

### Building from source

Needs `golang-go` (1.26) and Node.js/npm (for the extension).

```bash
make build extension    # bin/vpncelld, bin/vpncell, bin/vpncell-native, bin/vpncell.xpi
make test               # unit tests
```

## Windows 11 (WSL2)

On Windows, vpncell runs inside an Ubuntu 26.04 WSL2 distribution. It is
the same `.deb` as on Ubuntu. Profiles, tunnels and confined shells work in
the distribution as on Linux. Windows Firefox uses the same profiles
through a small relay program, `vpncell-native-wsl.exe`, which the `.deb`
contains. Windows programs outside WSL are not confined (see "Limits on
Windows").

You need Windows 11 x64 with WSL 2.5.1 or later. Tested with Windows 11
Pro 25H2 and WSL 3.0.5 (kernel 6.18.58.1).

### 1. Install WSL and Ubuntu 26.04

In PowerShell as administrator:

```powershell
wsl --install -d Ubuntu-26.04
```

Restart Windows if WSL asks you to. Then open "Ubuntu 26.04" from the Start
menu and create your Linux user. If WSL is already installed, run
`wsl --update` and check the version with `wsl --version`. systemd must be
on in the distribution; Ubuntu's WSL image turns it on by default
(`systemctl is-system-running` answers `running` or `degraded`).

### 2. Use mirrored networking mode (recommended)

Put this in `%USERPROFILE%\.wslconfig` on Windows:

```ini
[wsl2]
networkingMode=mirrored
```

Then run `wsl --shutdown` in PowerShell and open Ubuntu again. vpncell also
works in WSL's default NAT mode, but NAT mode has two limits that mirrored
mode does not have: no IPv6, and a hole in the port forwarding (see "Limits
on Windows").

### 3. Install the package in the distribution

Get the `.deb` (`vpncell_<version>_amd64.deb`) from the
[releases page](https://github.com/gallbotond/vpncell/releases), or build
it ("Building from source"). In the Ubuntu terminal, copy it from Windows
into your Linux home and install it from there:

```bash
cp /mnt/c/Users/<windows-user>/Downloads/vpncell_<version>_amd64.deb ~/
sudo apt install ~/vpncell_<version>_amd64.deb
sudo usermod -aG vpncell "$USER"
```

The group applies to WSL sessions that start after `usermod`: open a new
Ubuntu terminal (or run `newgrp vpncell` in this one). Then check:

```bash
vpncell status      # first line: WSL2, networking mode mirrored
```

### 4. Import a profile and open a confined shell

The same as on Ubuntu ("Profile files", "Terminal sessions"):

```bash
cp /mnt/c/Users/<windows-user>/Downloads/work.conf ~/
sudo vpncell import work ~/work.conf
vpncell shell work
```

In a profile shell, Windows programs do not start (`explorer.exe`,
`code .`, `/mnt/c/.../*.exe`): they would run on Windows, outside the
profile. Files under `/mnt/c` stay readable.

### 5. Set up Windows Firefox

1. Install Firefox for Windows, the
   [Multi-Account Containers](https://addons.mozilla.org/firefox/addon/multi-account-containers/)
   add-on, and the vpncell extension. Release Firefox installs only a
   signed extension: use the signed `.xpi` (see "Signing"), with
   about:addons → gear menu → "Install Add-on From File".
2. In the Ubuntu terminal (a normal one, not a profile shell), run:

   ```bash
   vpncell windows-setup
   ```

   It needs no administrator rights. It copies the relay to
   `%LOCALAPPDATA%\vpncell\`, writes the relay's settings (this
   distribution's name) and Firefox's manifest next to it, and registers
   the manifest under
   `HKCU\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell`. It prints what it
   did:

   ```text
   Windows Firefox set up for your Windows user:
     distribution: Ubuntu-26.04
     relay:        C:\Users\<you>\AppData\Local\vpncell\vpncell-native-wsl.exe
     manifest:     C:\Users\<you>\AppData\Local\vpncell\vpncell-native.json
     registry:     HKCU\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell
   ```

3. Restart Firefox. Open the vpncell toolbar popup and choose a profile for
   each container, as on Linux ("Firefox").

If Firefox is running the relay, `windows-setup` cannot replace it. Close
Firefox and run the command again. Run `windows-setup` again after an
upgrade of the package, so that Windows gets the new relay.

### 6. Add the Firefox policy (elevated)

The Firefox policy stops Firefox from looking up HTTPS records outside the
proxy (see "The vpncell Firefox policy"). On Windows it is a registry
policy under `HKLM`, so it needs an administrator. `vpncell windows-setup`
prints two PowerShell commands: one that adds the policy and one that
removes it. Each is one line. Copy the "Add" line into PowerShell opened
with "Run as administrator", then restart Firefox. If you use
DNS-over-HTTPS in Firefox, run `vpncell windows-setup --strict` instead:
its "Add" line also turns HTTPS-First off, like
`firefox-policy install --strict` on Linux.

### 7. Keep profiles up (keep-alive)

WSL stops the distribution about 20 s after the last Windows program that
uses it ends, and every profile stops with it. Firefox with the extension
holds the distribution, and so does an open Ubuntu terminal. Background
services in the distribution do not. To keep profiles up without Firefox
or a terminal, choose one:

- `vpncell windows-setup --keep-alive`: adds the value `vpncell-keepalive`
  under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. At each
  Windows logon it starts the relay in keep-alive mode, without a window,
  and that holds the distribution. The command also starts it at once.
  The log is `%LOCALAPPDATA%\vpncell\keep-alive.log`. It needs an
  interactive logon: nothing starts it before you log on.
  `vpncell windows-setup --no-keep-alive` removes it and stops it.
- Or set `instanceIdleTimeout=-1` under `[general]` (not `[wsl2]`) in
  `%USERPROFILE%\.wslconfig`. This applies to all distributions, and they
  then run until `wsl --shutdown`.

### 8. Windows programs (best effort)

`vpncell env --powershell <profile>` prints the profile's proxy settings in
PowerShell syntax. From PowerShell:

```powershell
wsl -d Ubuntu-26.04 vpncell env --powershell work | Invoke-Expression
curl.exe https://ifconfig.me/ip
```

This is not confined. Programs that use the proxy variables (`curl.exe`,
git, PowerShell 7) go through the profile. Programs that ignore them
(Windows PowerShell 5.1, WinHTTP tools, Node.js, ssh) connect directly,
and nothing fails closed. The variables contain the proxy password.

### Uninstall on Windows

Undo the Windows side first, while the package is still installed:

```bash
vpncell windows-setup --remove
```

It removes the registry key, the keep-alive entry and the files in
`%LOCALAPPDATA%\vpncell\`, and prints the elevated command that removes
the Firefox policy. Then run `sudo apt remove vpncell` in the distribution
("Uninstall").

### Limits on Windows

- **Windows programs outside WSL are not confined.** PowerShell, cmd,
  Windows git and Windows apps use the normal connection.
  `vpncell env --powershell` is best effort only (step 8). Windows programs
  cannot start from a profile shell.
- **One user.** WSL is not a security boundary between Windows and the
  distribution. Anyone who can run `wsl.exe` as your Windows user is root
  in the distribution. Other distributions of the same Windows user share
  its network namespace: they can reach the profiles' SOCKS ports, but not
  their passwords. The `[access]` lists work only between the
  distribution's own users.
- **Profiles live only while the distribution runs** (step 7). On Ubuntu
  they live from boot.
- **Smart App Control blocks the relay.** The relay `.exe` is not signed.
  Where Smart App Control is on, Windows does not run it, and Windows
  Firefox containers do not work. WSL shells are not affected.
- **No IKEv2.** Microsoft's x64 WSL kernel is built without
  `CONFIG_XFRM_INTERFACE`, and vpncell's IKEv2 backend needs it.
  Microsoft's arm64 WSL kernel has it as a module, but there is no arm64
  package, and IKEv2 on arm64 is not tested.
- **OpenConnect** in the distribution is tested only against local lab
  servers: the 26 OpenConnect integration tests pass on the Windows test
  machine in mirrored mode (ocserv 1.6.0 with password, certificate and
  single sign-on logins, and openconnect's own test servers for
  GlobalProtect, F5, Fortinet and Juniper). Not tested: a real vendor
  gateway, and NAT mode.
- **NAT mode.** WSL's default NAT mode has two limits. Mirrored mode
  (step 2) has neither. `vpncell windows-setup` prints the same note in
  NAT mode.
  - There is no IPv6. A VPN endpoint that has only an IPv6 address cannot
    be reached. `vpncell status` warns about such a profile.
  - WSL's forwarding holds Windows' port for a profile. If another Windows
    program takes that port while WSL is stopped, the program receives
    the browser's connections to it, with the SOCKS login and the host
    names. The pages do not load, so nothing reaches the network. While
    the distribution runs, such a program gets nothing. Do not run
    untrusted programs on this Windows account. In mirrored mode the
    daemon does not listen on a port that a Windows program holds, so the
    profile does not work in Firefox, but nothing reaches that program.
- **Mirrored mode, not tested yet: a WireGuard server with an IPv4 address
  only.** The lab's servers have IPv6 addresses only. A profile whose
  endpoint is a local relay on `127.0.0.1` (wstunnel, udp2raw) does not
  connect in mirrored mode; `vpncell status` warns about it.
- After Windows sleeps, WSL sometimes loses its network (open WSL issues).
  Sleep and resume are not tested with vpncell.
- Linux Firefox inside the distribution (WSLg) is not supported: the snap
  Firefox there cannot start the native host without a desktop portal.

## Profile files

`/etc/vpncell/profiles.d/<name>.toml` (root-only), written by `import`;
edit as root and run `sudo vpncell reload`:

```toml
backend   = "wireguard"        # or "openvpn", "openconnect", "ikev2"
autostart = "on-use"           # "boot" | "on-use" (shell, run, SOCKS bring it up) | "manual"

[wireguard]
config = "/etc/vpncell/secrets/work/wg.conf"
# [openvpn]
# config = "/etc/vpncell/secrets/lab/client.ovpn"
# [openconnect]                # see "OpenConnect profiles"
# gateway       = "https://vpn.example.com/eng"
# protocol      = "anyconnect"  # or gp, pulse, nc, f5, fortinet, array
# server_cert   = ["pin-sha256:…"]
# login         = "password-file"
# user          = "alice"
# password_file = "/etc/vpncell/secrets/corp/password"
# [ikev2]                      # see "IKEv2 profiles"
# server        = "vpn.example.com"
# remote_id     = "vpn.example.com"
# ca            = "/etc/vpncell/secrets/corp/ca.pem"
# cert          = "/etc/vpncell/secrets/corp/cert.pem"
# key           = "/etc/vpncell/secrets/corp/key.pem"
# ipv6          = true

[dns]
servers    = ["10.99.0.53"]
search     = ["corp.example"]
use_pushed = true              # also use pushed DNS (default for OpenVPN and OpenConnect)

[access]
users  = ["alice"]
groups = []

[routing]
routes = ["0.0.0.0/0", "::/0"] # default; a shorter list limits what the profile reaches

[socks]
port = 0                       # 0 = allocated once from socks_port_range

[status]
exit_ip_url = ""               # e.g. "https://ifconfig.me/ip" (opt-in; contacts that site)
```

A profile reaches only what is behind its tunnel: never the host's
`localhost`, the systemd-resolved stub or the LAN. There is no setting to
allow that.

### Updating a profile's config

```bash
sudo vpncell down work
sudo vpncell import --replace work ~/Downloads/work-new.ovpn
```

`--replace` changes the profile's **config** (keys, certificates, server)
and keeps its settings: `autostart`, `[access]`, `[dns]`, `[routing]`,
`[socks]`, `[status]` and `[security]` stay as they were, unless a flag
says otherwise (`--user`/`--group` replace `[access]`, `--autostart`
replaces `autostart`). The output lists what was kept. `[dns]` is kept
only when the backend stays the same; if the new config's DNS differs, a
warning shows both. Comments in the old file are not kept.

Afterwards `/etc/vpncell/secrets/work/` holds exactly the files the new
config uses; old ones (for example a `tls-auth.pem` after switching to
tls-crypt) are deleted and listed. The new files are written to a staging
folder first and swapped in only when the new profile file is written, so
a failed `--replace` leaves the old profile as it was.

If the old profile file does not load (for example a typo), `--replace`
refuses and changes nothing, because it cannot keep the settings. Fix the
file, or remove the profile and import it as a new one.

### Removing a profile

```bash
sudo vpncell remove work
```

This deletes `/etc/vpncell/profiles.d/work.toml` and
`/etc/vpncell/secrets/work/` (keys, certificates) and frees the profile's
SOCKS port. While the profile is up or has sessions, `remove` refuses, like
`down`: `--force` takes it down first (its sessions keep running without
network; the namespace goes when the last one exits), `--kill` ends the
sessions. After `--force` you can import the same name again only when
those sessions have ended: they would get the new profile's network.
Config files that a hand-written profile keeps outside
`secrets/<name>/` are listed, not deleted. Firefox containers mapped to the
profile show an error page (never a direct connection) until you map them
to another profile.

If you delete a profile file by hand instead, `sudo vpncell reload` takes
the profile down the same way. A profile file that no longer loads (for
example a typo while editing) does not stop a running profile: it keeps
running with the old settings, and `journalctl -u vpncelld` shows the error.

## Commands

| Command | What it does |
|---|---|
| `vpncell list` | profiles you may use and their state |
| `vpncell current [--json]` | the session, nesting chain and network this terminal is in |
| `vpncell status [--json] [profile]` | state, exit IP, last handshake, traffic, SOCKS port, sessions |
| `vpncell up <profile>` / `down [--force\|--kill] <profile>` | bring a profile up or down (for OpenVPN, `up` exits with 3 if the tunnel is not connected after its 20 s wait; see "When an OpenVPN profile does not connect") |
| `vpncell shell <profile>` | your shell inside the profile |
| `vpncell run [-t\|-T] <profile> -- <cmd>...` | one command inside the profile |
| `sudo vpncell import --from-nm [<connection> <name>]` | import a NetworkManager OpenVPN, OpenConnect, IKEv2 (strongSwan) or WireGuard connection; without arguments, list them (see "Importing from NetworkManager") |
| `sudo vpncell import [--user u] [--group g] [--replace] <name> <file>` | import a `wg-quick` or `.ovpn` config (`--replace`: new config, same settings; see "Updating a profile's config") |
| `sudo vpncell remove [--force\|--kill] <profile>` | take a profile down and delete its profile file and `/etc/vpncell/secrets/<name>/` (see "Removing a profile") |
| `sudo vpncell reload` | re-read `/etc/vpncell/profiles.d` |
| `vpncell env [--powershell] <profile>` | print the profile's proxy variables (best effort, not confined; see "Windows 11 (WSL2)", step 8) |
| `vpncell windows-setup [--strict] [--keep-alive\|--no-keep-alive] \| --remove` | WSL2 only: set up Windows Firefox for your Windows user (see "Windows 11 (WSL2)") |

## Terminal sessions

- `vpncell shell <profile>` starts your `$SHELL` (taken from the
  environment of the `vpncell` command) as an **interactive, non-login**
  shell (`$SHELL -i`). If `$SHELL` is unset, the shell from your passwd
  entry is used. The shell gets `VPNCELL_PROFILE=<profile>` and
  `VPNCELL_SESSION=<session id>`, so a prompt can show them, for example in
  `~/.bashrc`: `PS1='${VPNCELL_PROFILE:+[$VPNCELL_PROFILE] }'"$PS1"`.
- `vpncell shell` prints `vpncell: entering profile B (session <id>; type
  exit to leave)` and, when the shell ends, `vpncell: left profile B (back
  on the host network)`; nested, the banner shows the path (`A → B`) and
  "back in profile A". On a terminal it also sets the window/tab title to
  `[vpncell: B] user@host` and restores the previous title on exit (xterm
  title stack; shells whose prompt sets the title, such as Ubuntu's default
  `~/.bashrc`, overwrite it at the first prompt). `VPNCELL_QUIET=1` turns
  the banner and the title off.
- `vpncell current` says where you are: the session, its nesting chain
  (`aff5cf31eeef (A) → 1b2c3d4e5f60 (B)`), and the network of the calling
  process (a profile and its state, or `host`). The daemon finds these from
  the caller's systemd scope and network namespace, not from the
  environment variables, which can be copied or changed; if
  `VPNCELL_PROFILE` disagrees, `current` says so. It exits with 1 outside a
  session; `--json` gives the same as JSON. `vpncell status` marks your own
  session with `<- this session` and its outer sessions.
- `vpncell run <profile> -- <cmd>` runs one command. It uses a terminal when
  stdin and stdout are terminals (`-t` / `-T` force it on or off);
  otherwise your stdin, stdout and stderr are passed to the command directly.
- Sessions get a new pseudo-terminal (like `ssh`); Ctrl-C, Ctrl-Z and job
  control work, window size changes are passed on, and the client exits with
  the command's exit code (128 + signal number if it was killed). Signals
  sent to the `vpncell` process (SIGTERM, SIGHUP, …) are passed on; if the
  client dies, the session gets SIGHUP.
- The command runs with your uid, gid and groups, no capabilities, an empty
  bounding set and `no_new_privs`, in your working directory and with your
  environment and umask. Resource limits are the daemon's.
- Sessions live in systemd scopes (`vpncell-sessions.slice`), so they keep
  running when the daemon restarts. `vpncell status` lists them.
- `vpncell down <profile>` refuses while sessions run and lists them.
  `--force` removes the tunnel; the sessions stay but have no network until
  the next `vpncell up`. `--kill` ends them. Only root may `--force` or
  `--kill` when sessions of other users are affected.
- On start, `vpncell shell` warns that commands which hand work to a program
  already running outside the profile (`firefox <url>`, `code`,
  `xdg-open`) escape the profile.
- Sessions can be nested: `vpncell shell B` or `vpncell run B -- …` inside a
  session of profile A works. The daemon starts the new session itself, in
  B's namespace, so its traffic goes through B's tunnel only, never A's or the
  host's. The two sessions are connected only by the local terminal. The same
  access check applies as from the host (your user and B's `[access]` list),
  so nesting gives no extra access. `VPNCELL_PROFILE` is set to B in the inner
  session; `exit` returns to A.

### What works inside a profile shell

A profile has its own network namespace and a private mount namespace (for
the resolver files). Measured on Ubuntu 26.04 with a GNOME session
(`TestDesktopPrograms`):

| Check | outside a profile | inside a profile |
|---|---|---|
| X11 through the abstract socket `@/tmp/.X11-unix/X0` | works | fails (abstract sockets belong to the network namespace) |
| X11 through the path socket `/tmp/.X11-unix/X0` (Xlib falls back to it) | works | works |
| Wayland socket | works | works |
| D-Bus session bus (`gdbus`) | works | works |
| `notify-send` (AppArmor-confined) | works | fails |
| `systemctl --user` | works | works |
| system D-Bus (`busctl`) | works | works |
| `resolvectl query` (resolved over D-Bus) | works | works — **resolves through the host** |

`localhost` is the profile's own loopback, not the host's. ssh-agent and
gpg-agent (path sockets) work.

`ping` (IPv4 and IPv6) works in a profile. Ubuntu's `/usr/bin/ping` has
the file capability `cap_net_raw`, which a session (no capabilities,
`no_new_privs`) cannot use: `execve` would fail with "Operation not
permitted". In each session `ping` is therefore bind-mounted onto itself
`nosuid`, so it runs without its file capability and uses an unprivileged
ICMP socket; the profile namespace allows those for the same groups as
the host (`net.ipv4.ping_group_range`, copied from the host). Sessions
still get no capability (DECISIONS.md, "ping in profile sessions").
Sessions started before vpncell 0.9.6 was installed keep the old
behaviour until you open a new one.

## SOCKS5 proxy (used by the Firefox extension)

For every configured profile the daemon listens on `127.0.0.1:<port>`
(SOCKS5, CONNECT only, username/password). `vpncell socks <profile>` prints
`socks5h://user:pass@127.0.0.1:<port>` for profiles you may use, for example
`curl -x "$(vpncell socks work)" https://ifconfig.me`.

`vpncell env <profile>` prints the proxy environment variables for a profile
(`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, with `socks5h://`), for example
`eval "$(vpncell env work)"`; `--powershell` prints PowerShell syntax. This
is **best effort and not confined**: programs that ignore the variables
connect directly and resolve names on the normal network, and nothing fails
closed. Use `vpncell shell <profile>` when that matters.

- Every outbound connection and every DNS lookup for a SOCKS request is made
  from a socket created **inside** the profile's namespace, by threads that
  entered the namespace once and never leave it; each socket's namespace is
  checked with `SIOCGSKNS` before use.
- Hostnames are resolved with the profile's DNS servers and search domains
  only (never the host's `/etc/hosts` or resolver). A profile without DNS
  servers fails hostname requests.
- Ports are allocated once from `socks_port_range` (default `700-799`,
  privileged so no local user can take them over while the daemon is
  stopped) and saved in `/var/lib/vpncell/state.json`; `[socks] port` fixes
  one. Credentials are random per profile, kept in `/run/vpncell` (new after
  a reboot) and only given to users allowed on the profile.
- The listening sockets stay bound while the daemon restarts (systemd's fd
  store): new connections wait and then succeed. Connections that were
  already established are closed when the daemon process stops.
- When a profile is down, requests fail (SOCKS "general failure"); with
  `autostart = "on-use"` the first request brings the profile up.
- UDP ASSOCIATE is not supported.

## Firefox

The extension maps **Multi-Account Containers** to profiles. Every request
from a tab in a mapped container goes through that profile's SOCKS proxy;
names are resolved inside the profile (`proxyDNS`).

- Install the add-on (`bin/vpncell.xpi` from `make extension`; it is
  unsigned, see "Signing" below) and the native messaging host. The `.deb`
  installs the host manifest system-wide in
  `/usr/lib/mozilla/native-messaging-hosts/vpncell.json`; `vpncell
  firefox-setup --user` also writes a per-user copy to
  `~/.mozilla/native-messaging-hosts/`.
- Open the toolbar popup and choose a profile per container. A header bar
  shows whether vpncelld is reachable (a red bar when it is not: mapped
  containers are then blocked); its ⓘ tooltip says that only
  Multi-Account Containers can be mapped. The next line says which tunnel the current tab uses ("This tab: Work → work
  (up)", or that it connects directly); that container's row comes first
  and is highlighted. Then two sections. **Profiles**: one card per profile with its state (up,
  connecting, down, login needed, failed or blocked), why it is not connected, what it
  reaches, its Up/Down button and the containers that use it; the exit IP
  shows under the state if the profile sets `[status] exit_ip_url`
  (otherwise the state's tooltip says so). **Containers**: each container
  (with its icon and colour, as in Firefox) and its profile dropdown. The popup follows Firefox's light or dark
  theme.
- The **toolbar badge** shows the current tab's tunnel: none for a direct
  tab, the profile's initial in green (up), amber (connecting) or grey
  (down; it comes up when the tab connects), a blue `!` when the profile
  needs a login (see below), and a red `!` when the tab is blocked (daemon
  not reachable, profile unknown, down with `autostart = "manual"`, or
  failed). Its tooltip names the profile and state.
- **Login needed (OpenConnect `interactive` and `sso`, IKEv2 `interactive`
  profiles):** the
  profile's card shows a blue "login needed" state, why (no login yet, the
  login expired, the gateway ended or refused it), and the exact command to run in a
  terminal, with a Copy button: `vpncell login corp`. The badge on a tab of
  a mapped container is a blue `!` and its tooltip has the same command. The
  popup follows the daemon's `profile_changed` events, so it shows the
  profile as up a moment after you log in. The tabs stay blocked (never
  direct) until then. The popup has no login button: `vpncell login` asks
  for your password or code in a terminal (or opens your browser), and a
  button that starts that is a separate design question.
- **Only Multi-Account Containers can be mapped.** Default tabs and private
  windows always connect directly. Containers made by other extensions (for
  example Temporary Containers) get a new ID each time, so they are never
  mapped and connect directly. Deleting a container removes its mapping;
  renaming keeps it (mappings are keyed by `cookieStoreId` and stored in
  `storage.local`, never synced).
- **Fail closed:** if a mapped container's profile is unknown, down with
  `autostart = "manual"`, needs a login, or the daemon has been
  unreachable for more than 30 s, its requests get a proxy on `127.0.0.1:1` that always fails, the
  toolbar icon shows a red "!" and a notification names the profile. They
  never go direct. During the first 30 s of a daemon restart the cached
  proxy details stay in use (the SOCKS ports stay bound, so connections
  wait).
- Requests from mapped containers to the host's loopback (`localhost`,
  `127.0.0.0/8`, `[::1]`) are cancelled: Firefox never sends loopback
  addresses through a proxy, so they would otherwise go to the host.

### The vpncell Firefox policy (installed by the package)

With Firefox's default settings, opening an `http://` address in a mapped
container makes Firefox (its HTTPS-First mode) look up the site's HTTPS DNS
record **itself, through the host's resolver**, outside the proxy. The
hostname then leaves through your normal connection (a DNS leak). This
happens for public and private names; `https://` addresses are not
affected. An extension cannot change the prefs involved, so the package
installs a Firefox enterprise policy when it is first installed (the same
as running `sudo vpncell firefox-policy install`).

It adds `network.dns.native_https_query = false` (locked) to
`/etc/firefox/policies/policies.json`, keeping any other policies in that
file; restart Firefox afterwards. HTTPS-First stays on. If you use
DNS-over-HTTPS in Firefox, use `install --strict`, which also turns
HTTPS-First off (otherwise the lookup goes to your DoH server).
The policy applies to every Firefox profile on the machine (deb, tarball
and snap builds read this file) and to all tabs, not only containers.

To opt out, run `sudo vpncell firefox-policy remove`; upgrades keep that
choice (they do not add the policy again). Without the policy the leak
above is back. Removing the package takes vpncell's entries out of the file
and keeps any other policies in it.

### Snap Firefox

Ubuntu's snap Firefox starts native messaging hosts through the desktop
portal (`org.freedesktop.portal.WebExtensions`), which reads the
system-wide manifest (not `~/.mozilla`, which the snap does not use). The
first time, the portal asks in a dialog whether Firefox may start
"vpncell"; answer **Allow**. The answer is stored in the portal's permission
store. You can also grant it from a terminal in your desktop session:

```bash
gdbus call --session --dest org.freedesktop.impl.portal.PermissionStore --object-path /org/freedesktop/impl/portal/PermissionStore --method org.freedesktop.impl.portal.PermissionStore.SetPermission webextensions true vpncell snap.firefox "['yes']"
```

The portal keeps the answer per snap app. The integration tests start the
snap Firefox through `/snap/bin/geckodriver`, which runs it as the snap's
`geckodriver` app, and Ubuntu's portal stores that one under
`snap.firefox_geckodriver`. A headless Firefox can never show the dialog
(only a focused app may), so grant it from a terminal in your session
before running the browser tests:

```bash
gdbus call --session --dest org.freedesktop.impl.portal.PermissionStore --object-path /org/freedesktop/impl/portal/PermissionStore --method org.freedesktop.impl.portal.PermissionStore.SetPermission webextensions true vpncell snap.firefox_geckodriver "['yes']"
```

That lets any Firefox started by the snap's geckodriver start
`vpncell-native`; leave it out if you don't run the tests. Portals without
Ubuntu's per-sub-app patch (upstream xdg-desktop-portal) use
`snap.firefox` for the geckodriver Firefox too, so there the first grant
is enough. The browser tests run Firefox as `VPNCELL_TEST_BROWSER_USER`
(default: the user who ran `sudo`), which needs a running user session
bus (`/run/user/<uid>/bus`; a desktop login is not needed).

### Traffic that could bypass the proxy

| Path | How vpncell handles it |
|---|---|
| The extension is not running (disabled, being updated or reloaded) | Firefox then has no proxy listener and connects directly. **An extension cannot prevent this**; it is the main limitation of the browser part. |
| An error inside the proxy listener | Caught; mapped containers get the failing proxy. |
| Startup (tabs restored before the mapping is loaded) | The listener waits for the stored mapping and briefly for the daemon; a mapped container is never answered "direct". |
| `network.proxy.failover_direct` | Tested: with the daemon stopped and with the tunnel removed, mapped containers show an error page and the capture shows no direct packet. |
| DNS for proxied requests, DNS-over-HTTPS | `proxyDNS: true`: the SOCKS server resolves inside the profile. With TRR-only mode, lab names still load in containers. A failed lookup is reported to Firefox as a general proxy failure, because "host unreachable" makes Firefox retry the name through the host resolver. |
| HTTPS-First's HTTPS-record lookup for `http://` addresses | Prevented by the vpncell Firefox policy, which the package installs; without it the hostname **leaks to the host resolver** (see above). |
| DNS prefetch, link prefetch, speculative connections | Turned off with `privacy.network.networkPredictionEnabled = false`. This is a **global** setting: it also applies to default tabs. |
| HTTP/3 (QUIC) | Firefox does not use HTTP/3 through a SOCKS proxy; the test loads an HTTP/3 site in a container and sees no UDP/443 on the host interface. |
| WebRTC | `privacy.network.webRTCIPHandlingPolicy = "disable_non_proxied_udp"` (global): WebRTC in a proxied tab uses only the proxy; default tabs keep working. Tested with a STUN request from a mapped container: no UDP to the STUN server, no host candidates. |
| Connection, cache and DNS sharing between containers | Firefox keys them by container and proxy; the test loads the same hostname in two containers at the same time and each gets its own server. |

### Signing

`make extension` builds an unsigned `bin/vpncell.xpi`. Release Firefox only
installs signed add-ons; `packaging/amo-sign.sh` signs it as an *unlisted*
add-on with your own AMO API keys. (The build never uploads anything to
Mozilla.)

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`: it tests, builds
the `.deb` and the unsigned `.xpi`, and attaches both (with `SHA256SUMS`) to a
GitHub release. It does not sign. After the release exists, sign the extension
yourself and add it with `gh release upload vX.Y.Z bin/signed/<file>.xpi`.
A tag with a hyphen (`v0.10.0-rc1`) makes a pre-release; its `.deb` has the
version `0.10.0~rc1`, which sorts below the final `0.10.0`.

### Importing from NetworkManager

If the VPN already works in NetworkManager, import that connection instead
of an `.ovpn` file that may be out of date:

```bash
sudo vpncell import --from-nm                    # list the connections you can import
sudo vpncell import --from-nm work work          # NetworkManager connection "work" -> profile work
```

```
read NetworkManager connection "work" (OpenVPN, tls, 4 files)
profile work imported to /etc/vpncell/profiles.d/work.toml
kept: …
```

The connection can be given by name or UUID. vpncell reads it (nothing in
NetworkManager is changed), turns its settings into a client config
key by key, copies the files it uses root-only into
`/etc/vpncell/secrets/<name>/`, and imports that like a file, with the
same allowlist and report. The other `import` options work as usual
(`--user`, `--group`, `--autostart`, `--replace`, `--auth-file`).

- **OpenVPN**, **OpenConnect**, **IKEv2** (strongSwan) and **WireGuard**
  connections are supported.
  For OpenVPN, `tap`, proxies, static-key mode, PKCS#11 and settings
  vpncell does not know make the import fail with the reason; import an
  `.ovpn` file then.
- **Secrets:** a password or WireGuard private key that NetworkManager
  stores in the connection is read from it. One kept in a user's keyring
  (or asked for each time) cannot be read by root: give the OpenVPN
  username and password with `--auth-file`; for WireGuard, import a
  wg-quick file.
- **Files** are read with the rights of whoever could choose them, never
  simply as root: for a private connection (one that lists users in
  `connection.permissions`, such as one made "for this user only" in the
  desktop's settings) as each of those users; for a system-wide
  connection as you, the user running `sudo`. A file that one of them
  cannot read makes the import fail. Copy such a file where they can
  read it, or, for a system-wide connection whose root-only files you
  trust, read them as root with `sudo env -u SUDO_USER vpncell import
  --from-nm …` (`sudo -i` is not enough: it keeps `SUDO_USER`).
- **OpenConnect (NetworkManager-openconnect):** the gateway (with its
  path), `protocol`, the user name and group the login form remembered,
  `disable_udp` (as `--no-dtls`) and a client certificate (`usercert`,
  `userkey`: PEM or PKCS#12 without a passphrase) are imported. **No secret
  is copied**, and none is read except the form's user name and group: not
  the keyring password, not the connection's session cookie, not a token
  seed. A connection with a client certificate becomes a `certificate`
  profile; one without becomes `--login interactive` (you type the password
  and code with `vpncell login NAME`; for single sign-on pass `--login
  sso`). NetworkManager does not keep the gateway's certificate, so the pin
  comes from `--servercert` or from the certificate the gateway shows when
  you confirm it, as for `--openconnect`. `--login`, `--login-user`,
  `--usergroup`, `--servercert`, `--allow-host`, `--password-file`,
  `--protocol`, `--no-dtls`, `--reconnect-timeout` and `--cert`/`--key`
  given on the command line win over the connection. `import` prints the path
  of the certificate and key before it reads them, follows the rule under
  "Files" above for the paths in the connection (`--cert` and `--key` are read
  as root: you typed them), and refuses a path inside `/etc/vpncell`. Everything else is checked before the question about
  the gateway's certificate.
  **Refused, with the reason:** Cisco Secure Desktop / HostScan
  (`enable_csd_trojan`, `csd_wrapper`: code downloaded from the gateway), a
  proxy, a software token (`stoken_source`), a machine certificate, a
  PKCS#11 key, and settings vpncell does not know. **Not carried over,
  listed in the output:** the CA file (vpncell trusts only the pin), MTU,
  user agent, reported OS, `prevent_invalid_cert`, and key passphrase
  settings. The connection's `protocol` (`anyconnect`, `gp`, `pulse`, `nc`,
  `f5`, `fortinet`, `array`) is passed on; the import applies the same
  rules as `--protocol` (see "OpenConnect profiles", for example `--login
  sso` works only with `anyconnect`).
- **IKEv2 (NetworkManager-strongswan):** the gateway, the identities, the
  CA, a client certificate with its key file, the user name, `remote-ts` and
  custom proposals that are switched on are imported, as an IKEv2 import file
  would be (see "IKEv2 profiles"). **No secret is read from
  NetworkManager:** you type the password with `vpncell login NAME`, or give
  it with `--password-file FILE`; a pre-shared key needs `--psk-file FILE`.
  If NetworkManager keeps the password, the profile gets
  `reuse_password = true`; if it always asks, the profile treats what you
  type as a one-time code.
  - `--auth eap-gtc`: NetworkManager takes any EAP method; a vpncell profile
    names one, `eap-mschapv2` by default. `vpncell status` says so if the
    gateway wants the other (`eap-method`).
  - `--ca FILE`: many connections name no certificate, and NetworkManager
    then trusts every CA of the computer. vpncell does not: the import asks
    for the CA of the gateway. It also wants a CA, not the gateway's own
    certificate.
  - `--login-user`, `--cert` and `--key` win over the connection.
  - **Refused, with the reason:** another port than 500, keys on a smart card
    or in an SSH agent, `local-ts` without a virtual IP, and settings vpncell
    does not know. **Not carried over, listed in the output:** `encap`,
    `ipcomp`, `virtual = no`, proposals that are switched off, and
    NetworkManager's loose check of the gateway's identity (set `remote_id` if
    the gateway sends another name than its address).
- `nmcli connection export` is not used: it drops settings such as
  `auth`.

## OpenVPN profiles

`sudo vpncell import NAME file.ovpn [--auth-file creds.txt] [--tls-auth]` imports an
OpenVPN client config. Files it references (`ca`, `cert`, `key`,
`tls-auth`, `tls-crypt`, …) and inline blocks are stored root-only in
`/etc/vpncell/secrets/NAME/`. Referenced files must be in the config's own
folder (or below it); a reference outside it, also through a symbolic link,
is refused, because import runs as root and the `auth-user-pass` file is
sent to the server. Copy such a file next to the config or put it inline. Logins use stored credentials only: a config
that needs a password prompt, a one-time code or an encrypted private key
is rejected (decrypt the key first; give username and password with
`--auth-file` or an `<auth-user-pass>` block).

`--tls-auth` is for servers that use `tls-auth` while the config carries
the key as `<tls-crypt>` (some openvpn-ui setups): it imports the same key
as `<tls-auth>` with `key-direction 1`. Use it only when you know the
server uses tls-auth; for a tls-crypt server it makes the profile fail
(`vpncell status` then says "no reply from the server"). vpncell never
does this on its own.

Each OpenVPN profile runs as the systemd unit `vpncell-openvpn@NAME`
(`journalctl -u vpncell-openvpn@NAME` for its log). vpncell adds its own
options after the imported ones: `ifconfig-noexec`, `route-noexec`, its
own up hook (which moves the tun device into the profile's namespace and
configures it there), `persist-tun`, `disable-dco` and
`dns-updown disable` (OpenVPN 2.7 would otherwise change the host's DNS).
DNS servers and search domains pushed by the server are used
(`[dns] use_pushed = true`). IPv6 works when the server pushes an IPv6
address; otherwise IPv6 fails closed.

### When an OpenVPN profile does not connect

OpenVPN keeps retrying, so the profile stays `connecting`. vpncell reads
openvpn's own state history and tells you why each attempt failed:

```
$ vpncell status work
work (openvpn, autostart on-use)
  state:          connecting (no reply from the server; 3 failed attempts, last 11:08:30)
  hint:           the server never answered the TLS handshake. Usually the
                  config's tls-auth/tls-crypt key or mode (or key-direction)
                  ...
  log:            journalctl -u vpncell-openvpn@work.service
  trying since:   3m12s ago
```

`connected:` is shown only while the profile is up; otherwise `trying
since:` says since when it has been without a connection.
`vpncell status --json` has the same as `reason`, `reason_text`, `hint`,
`retries`, `reason_at`, `trying_since` and `log`; the Firefox popup shows
the reason under the container's state.

| `reason` | Meaning | What to check |
|---|---|---|
| `no-reply` | The server never answered (openvpn stayed in `WAIT`). | `tls-auth` vs `tls-crypt`, the key and `key-direction` must match the server; is the server reachable? |
| `stalled-after-server-cert` | The server sent its certificate, then went silent. With TLS 1.3 this is how a **refused client certificate** looks (revoked, replaced or removed on the server). | Get a current client config; compare it with one that works. |
| `tls-error` | The server answered, the TLS handshake failed otherwise. | Certificates, `tls-auth`/`tls-crypt`, TLS settings. |
| `auth-failure` | The server refused the login. | Username/password (`--auth-file`), certificate. |
| `ping-restart` | A connected tunnel stopped getting keepalive replies. | Server or network. |

OpenVPN gives up on a TLS handshake after 60 s (`hand-window`), so the
first reason can take that long to appear. `vpncell up` waits up to 20 s
for the connection; if the tunnel is not connected by then, it prints the
reason known so far and the `journalctl` command, and exits with status 3.
The profile keeps trying in the background.

### The same VPN in NetworkManager

Two clients with one identity knock each other off: an OpenVPN server
without `duplicate-cn` drops the older connection when the same client
certificate connects again, and a WireGuard server's peer endpoint flips
between two clients with the same key. Both show up as random drops.

`vpncell up`, `vpncell import` and `vpncell status` (while the profile is
not down) warn when an **active** NetworkManager OpenVPN connection uses
the same client certificate (or one with the same subject CN, a weaker
hint), or when a WireGuard interface on the host uses the same key:

```
warning: NetworkManager connection "work" (active) uses the same client
         certificate as profile work. The server will likely drop one of
         them. Disconnect it with: nmcli connection down work
```

It is only a warning: vpncell never changes or stops the other
connection. The daemon reads NetworkManager's active connections over
D-Bus (read-only) at most every 15 s; without NetworkManager the check is
skipped. Private keys are only used to derive the WireGuard public key.

### I can't reach the internet (or some hosts) through a profile

A profile sends **all** its traffic into its tunnel (`[routing] routes`,
default `0.0.0.0/0` and `::/0`) and never falls back to your normal
connection. If the VPN server is a **split tunnel**, which offers only some
networks, every other address fails in the profile:

| Server | What happens to other addresses |
|---|---|
| WireGuard with `AllowedIPs = 172.30.0.0/16` | dropped locally, connections fail at once |
| OpenVPN that pushes `route 172.30.0.0 255.255.0.0` and no `redirect-gateway` | sent to the server, which does not forward them: timeouts |
| No DNS servers (none in the config, none pushed) | every hostname lookup fails |

vpncell tells you:

- `vpncell import` warns when a WireGuard config's `AllowedIPs` have no
  default route, when it has no DNS servers or a DNS server outside
  `AllowedIPs`, and when an OpenVPN config has no `redirect-gateway`.
- `vpncell status` shows `reaches:` (WireGuard `AllowedIPs`, a hard
  limit) or `server routes:` (OpenVPN pushed routes and whether
  `redirect-gateway` was pushed), `DNS: none`, and DNS servers that are
  not reachable through the tunnel; `--json` has `reaches`, `routes`,
  `routes_source`, `redirect_gateway`, `split_tunnel`, `no_dns` and
  `dns_unreachable`. The Firefox popup shows the same notes.
- The daemon logs what each tunnel carries
  (`journalctl -u vpncelld | grep "tunnel routes"`).

A profile reaches the internet only if its server routes the default route
(WireGuard `AllowedIPs = 0.0.0.0/0, ::/0`; OpenVPN `redirect-gateway def1`)
and forwards (NATs) that traffic, and DNS is set (`[dns] servers` or
pushed). This is intended: falling back to the host connection would break
the guarantee that profile traffic never goes direct.

## OpenConnect profiles

OpenConnect (Cisco AnyConnect / Secure Client gateways and ocserv; other
vendors, see "Other vendors" below) needs the `openconnect` package; the vpncell package recommends it, so apt
installs it by default (`sudo apt install openconnect` if you left it
out). There is no client file to import: the import takes options, each
with a fixed meaning.

```bash
sudo vpncell import corp --openconnect https://vpn.example.com/eng \
     --servercert pin-sha256:… --login-user alice --password-file pw.txt
```

| Option | What |
|---|---|
| `--openconnect URL` | the gateway: `https://host[:port][/path]`, no user, query or fragment |
| `--protocol P` | `anyconnect` (the default), `gp`, `pulse`, `nc`, `f5`, `fortinet` or `array` (openconnect's own names; see "Other vendors") |
| `--servercert pin-sha256:…` | the gateway's public key pin (repeatable). Without it, and with a terminal, `import` shows the gateway's certificate and asks whether to trust it. vpncell trusts pins only, never the system CAs |
| `--login-user U` | the user name for the gateway (`--user` stays the local user allowed to use the profile) |
| `--password-file F` | the password is the file's first line; stored root-only in `/etc/vpncell/secrets/NAME/password` |
| `--cert F [--key F]` | a client certificate: PEM (the key in the same file or in `--key`) or PKCS#12 without a passphrase (converted to PEM). Encrypted keys are rejected: nothing could type the passphrase. Alone it is the login (`login = "certificate"`); with `--password-file` the gateway gets both |
| `--usergroup G` | the gateway's user group (authgroup) |
| `--allow-host H` | a host the login may be redirected to (load balancing); its certificate must match a pin too |
| `--login interactive` | no stored secret: you type the password (and a one-time code) with `vpncell login NAME` |
| `--login sso` | no stored secret: `vpncell login NAME` opens the gateway's single sign-on page in your own browser |
| `--no-dtls` | TLS only |
| `--reconnect-timeout S` | how long openconnect keeps reconnecting before it gives up (default 300 s) |

Each OpenConnect profile runs as the systemd unit
`vpncell-openconnect@NAME` (`journalctl -u vpncell-openconnect@NAME`):
vpncell logs in with `openconnect --authenticate` (the password goes in on
a pipe, never on a command line), then starts openconnect with the session
cookie on stdin. openconnect runs vpncell's own hook, which moves the tun
device into the profile's namespace and configures it there; vpncell never
runs vpnc-script, so the host's routes and DNS stay as they are. DNS
servers and search domains the gateway pushes are used (`[dns] use_pushed
= true`). IPv6 works when the gateway assigns an IPv6 address; otherwise
it fails closed. The gateway's split routes are shown in `vpncell status`
(`gateway routes`, `gateway excludes`) but not applied: the profile sends
its own `[routing] routes` (by default everything) into the tunnel, and
what the gateway does not carry fails instead of going direct.

### Other vendors (GlobalProtect, Pulse, F5, Fortinet, Juniper, Array)

`--protocol` selects the protocol openconnect speaks; everything else (pins,
logins, the unit, the hook, fail-closed behaviour) is the same as for
AnyConnect. **Only AnyConnect is tested end to end.** For the others vpncell
has only OpenConnect's own fake servers (openconnect 9.12's test stubs,
which `test/scripts/lab-setup.sh` installs), and those answer the login and
the gateway's configuration, then refuse the tunnel. No real gateway of
these vendors has been tried.

| Vendor | `--protocol` | What is tested |
|---|---|---|
| Cisco AnyConnect, ocserv | `anyconnect` | **End to end** against ocserv (tunnel, reconnect, DTLS and TLS fallback, IPv4 and IPv6, split routes, pushed DNS, password, certificate, one-time code and SSO logins, daemon restart, overlap, leak captures; also on a VM over IPv6). Not yet against a real Cisco ASA/FTD |
| Palo Alto GlobalProtect | `gp` | **Login phase only**: password login through the portal and the gateway, including a portal that names a gateway on another host (works with that host in `--allow-host`, is refused without it), and the cookie handed to the tunnel openconnect |
| F5 BIG-IP | `f5` | **Login phase only** |
| Fortinet SSL VPN | `fortinet` | **Login phase only** (Fortinet removed the SSL VPN tunnel mode in FortiOS 7.6.3: no special effort here) |
| Juniper Network Connect | `nc` | **Login phase only** |
| Ivanti / Pulse Connect Secure | `pulse` | **Not tested**: no fake server speaks it. Accepted and passed to openconnect |
| Array Networks | `array` | **Not tested**: no fake server. Accepted and passed to openconnect |

"Login phase only" means: the profile imports, `openconnect --authenticate`
runs (in the tests as root's unit with a password file for all four
protocols, and as you with `vpncell login` for GlobalProtect only), the
cookie and the connect URL are checked against the profile, the cookie goes
to the tunnel openconnect, and the fake gateway ends the session there
(`failed: cookie-rejected` in the tests). So the hook's handling of what
these gateways push (addresses, DNS, routes, domains; the checks are the
same as for AnyConnect) is covered by unit tests, but no tunnel with these
gateways has run: the environments in those tests come from the fake F5 and
Fortinet servers' configuration and, for the other protocols, from the
documentation of the variables. In particular, some
of these protocols carry traffic in UDP (ESP) on ports other than 443: the
leak captures that show "only TCP/UDP 443 to the gateway" were taken for
AnyConnect only. The profile's namespace stays fail-closed whatever the
transport; `--no-dtls` turns the UDP transport off.

What differs from AnyConnect:

- `--usergroup G` is openconnect's `--authgroup`: the gateway name (GlobalProtect), the
  realm (Juniper, Pulse, Fortinet) or the domain (F5). The path in the URL is
  kept as given.
- **GlobalProtect** logs in at a portal first and then at the gateway the
  portal names, often another host: add it with `--allow-host GATEWAY`. Its
  certificate must match a pin: if it uses another key than the portal, add
  that pin with another `--servercert`. The pin is what protects the password:
  openconnect logs in at the gateway before vpncell can check the host
  against `--allow-host`, so a gateway whose key matches a pin has received
  the login even when the host is then refused (the cookie is never used).
- `--login sso` works only with `anyconnect`: openconnect 9.12 does not use
  `--external-browser` for the other protocols' SAML logins (GlobalProtect
  prints the SAML URL and expects the cookie back through a form field).
  `import` refuses it; use `--login interactive` where the gateway asks for a
  password and a code.
- A second factor on a profile with a password file is a form vpncell does
  not expect: `login-failed`, not retried (one attempt; tested with
  GlobalProtect and Fortinet). A refused password is `auth-failure` for
  AnyConnect, and for Fortinet by its message as the fake server shows it (a
  unit test; no end-to-end test); for the others vpncell does not know the
  gateway's message, so it is `login-failed` (also not retried).
- Only AnyConnect gateways send the session lifetime, so for the others
  `vpncell status` shows no "login expires".
- Gateways that tunnel everything as two halves (`0.0.0.0/1` and
  `128.0.0.0/1`, `::/1` and `8000::/1`) count as a full tunnel in
  `vpncell status`.

### Logging in yourself (password and one-time code)

A profile imported with `--login interactive` stores nothing secret. When it
needs a login, `vpncell up`, `vpncell shell` and `vpncell run` ask for it
if they run in a terminal (otherwise they fail with `login-needed`, and
the profile stays fail-closed: no tunnel, no route). Or run it yourself:

```bash
vpncell login corp          # runs openconnect as you; asks for password and code
vpncell status corp         # login expires in 7 h 12 min; logged in as: you
```

`vpncell login` runs `openconnect --authenticate` as **you**, in the host
network (it refuses to run inside a profile): the daemon never sees your
password, only the session cookie, which it keeps in memory and gives only
to the profile's own unit. Reconnects inside the session need no new
login. The profile goes back to `login-needed` when the gateway refuses or
ends the session, when its login expires, and after `vpncell down`
(`down` logs the session off at the gateway). A daemon restart keeps a
running tunnel up but loses the cookie, so a tunnel that then drops for
longer than `reconnect_timeout` needs a login again.

### Single sign-on (SAML or OIDC in your browser)

A profile imported with `--login sso` logs in through the gateway's single
sign-on page. `vpncell login NAME` runs `openconnect --external-browser` as
you: your own browser opens the page (`xdg-open`, or the command in
`$VPNCELL_BROWSER`), you log in there (with whatever the identity provider
asks, one-time codes included), and openconnect receives the result on a
local port, so a session you already have at the provider is used.
Everything else is as for the terminal login above: the daemon only gets
the session cookie, `login-needed`, `down` and expiry work the same.

- The login needs the local port **29786** (openconnect listens on `[::1]`
  only). Only one SSO login can run at a time; a second one fails at once
  with "Failed to listen on local port 29786". A login whose browser was
  closed keeps the port until you press Ctrl-C.
- Gateways that only work with an *embedded* browser (no external-browser
  support) are not supported.
- `VPNCELL_BROWSER` chooses the browser: a command name (looked up on
  `PATH`) or a path to an executable that takes the URL as its only
  argument. If it cannot be used, vpncell warns and uses `xdg-open`. If no
  browser can be started (a terminal over SSH), run `vpncell login` on the
  machine that has one, or point `VPNCELL_BROWSER` at a command that prints
  or forwards the URL.
- A login that nobody completes is stopped after 10 minutes, and when you
  press Ctrl-C, close the terminal or kill `vpncell`.
- SSO needs the IPv6 loopback (`[::1]`): that is where openconnect listens.

A login in use is never replaced: while a tunnel runs or a cookie is held,
`vpncell login` says `already_up` and names who logged in; run `vpncell down`
first (it refuses while others have sessions, unless `--force` or `--kill`).
`vpncell status` shows the local user who logged in, so users of a shared
profile can see whose gateway account the traffic uses.

Gateways that load-balance a login to another host (Cisco ASA/FTD) need
`--allow-host HOST` for that host, and its certificate must match a pin
(`--servercert` again). A redirect to any other host fails the login with a
message that names the host.

A refused login (`auth-failure`), a login form vpncell did not expect
(`login-failed`, for example a one-time code), a gateway certificate that
matches no pin (`server-cert`) and a broken profile are **not retried**:
`vpncell status` says why, and a retried password could lock the account.
Fix the cause and run `vpncell up` again. A gateway that cannot be reached
(`unreachable`) and a lost connection (`lost`) are retried, with waits
growing to 5 minutes. `vpncell down`
logs the session off at the gateway. Logins that need a one-time code or a
browser (SSO) come in later versions.

## IKEv2 profiles

IPsec IKEv2 with strongSwan. vpncell asks the gateway for virtual IPv4 and
IPv6 addresses and DNS servers. It sends everything into the tunnel, or
only what the gateway carries (split tunnel; `vpncell status` shows it).
Needs Linux with XFRM interfaces (not WSL2's current x64 kernel).

| `auth` | You log in with | Also needs |
|---|---|---|
| `pubkey` | client certificate | |
| `psk` | pre-shared key | |
| `eap-mschapv2` | user name and password | `libcharon-extra-plugins`, `libcharon-extauth-plugins` |
| `eap-gtc` | user name and password or one-time code; the gateway can read it | `libcharon-extra-plugins` |
| `eap-tls` | client certificate, over EAP | `libcharon-extra-plugins` |

With the two password logins you can also type the password or a one-time
code yourself (see "Typing the password or a one-time code" below).

**One-time setup.** vpncell only suggests `charon-systemd`, because its
package starts a system strongSwan that would conflict with vpncell's own
charon (it adds an `ip rule`, binds UDP 500 and 4500 and changes the
host's DNS). Mask the system service first:

```bash
sudo systemctl mask strongswan.service
sudo apt install charon-systemd
```

For the three EAP logins also install their plugins:

```bash
sudo apt install libcharon-extra-plugins libcharon-extauth-plugins
```

vpncell refuses to bring an IKEv2 profile up while `strongswan.service`,
`strongswan-starter.service`, `strongswan-swanctl.service` or
`ipsec.service` is active. It also needs the AppArmor include its package
added to `/etc/apparmor.d/local/usr.sbin.charon-systemd`; if that line is
missing (for example after you purged and reinstalled `charon-systemd`),
`sudo dpkg-reconfigure vpncell` adds it again.

**Import.** vendors have no common client file, so vpncell takes a small
TOML file of its own:

```toml
server    = "vpn.example.com"      # host name or IP address
remote_id = "vpn.example.com"      # the gateway's identity (default: server)
local_id  = "alice@example.com"    # your identity (default: the certificate's subject)
auth      = "pubkey"               # or "psk", "eap-mschapv2", "eap-gtc", "eap-tls"
ca        = "ca.pem"               # the CA of the gateway's certificate (PEM)
cert      = "client.pem"           # your certificate (PEM, or PKCS#12 without a passphrase)
key       = "client.key"           # unencrypted PEM; may be in the cert file
remote_ts = ["0.0.0.0/0", "::/0"]  # optional: what to send into the tunnel
ipv6      = true                   # ask for an IPv6 address too (default, unless
                                   # remote_ts lists IPv4 networks only)
dns_search = ["corp.example.com"]  # optional: search domains for short names
ike_proposals = []                 # optional strongSwan proposals, e.g. "aes256-sha256-modp2048"
esp_proposals = []
mobike    = true
```

```bash
sudo vpncell import corp --ikev2 corp-ikev2.toml
```

With a pre-shared key, instead of `ca`, `cert` and `key`:

```toml
auth      = "psk"
local_id  = "alice@example.com"    # default: this computer's address
psk_file  = "psk.txt"              # the key is the first line
```

With a user name and password, instead of `cert` and `key` (`ca` stays):

```toml
auth          = "eap-mschapv2"     # or "eap-gtc"
eap_identity  = "alice"            # the user name, or "CORP\\alice" for a domain
password_file = "password.txt"     # the password is the first line
```

To type the password instead of storing it, replace `password_file` with:

```toml
login          = "interactive"
reuse_password = false             # true: a password that stays valid (see below)
```

Keys that the chosen `auth` does not use are refused.

The files must be in the import file's own folder (or below it; other paths
are refused, as for OpenVPN). They are copied to
`/etc/vpncell/secrets/NAME/` (root-only) and given to charon over its
control socket; charon never reads them from disk. The CA is pinned **per
profile**: a gateway whose certificate does not chain to *that* profile's
CA is refused, and the system CAs are never trusted. With a pre-shared key there is no certificate: the key
proves both sides, and whoever answers in the gateway's place can test
guesses offline, so use a long random one (the import warns below 20
bytes). Weak algorithms in the proposals (`md5`, `des`, `3des`,
`modp768`, `modp1024`) are rejected. Keys that run programs or that vpncell
sets itself (`updown`, `if_id_in`, `vips`, `start_action`, `version = 1`,
…) are rejected with the reason.

**Passwords.** vpncell gives the password to charon only after the gateway
has proved its identity with its certificate, and takes it back when the
login is done. A gateway that asks for the password without showing a
certificate gets nothing. A refused password is not sent again until you
run `vpncell up`, so your account is not locked. With `eap-gtc` the gateway
gets the password in readable form (inside the encrypted connection);
`eap-mschapv2` sends only a proof made from it. vpncell uses the method in the
profile and never changes to the other by itself.

**Typing the password or a one-time code.** A profile with
`login = "interactive"` stores no password:

```bash
vpncell login corp          # asks for the password or code, then connects
```

`vpncell up`, `shell` and `run` ask as well if they run in a terminal;
otherwise they fail with `login-needed`, and `vpncell status` and the
Firefox popup show the command. What you type goes to the daemon only and
stays in its memory.

- **It is good for one login.** vpncell cannot tell a one-time code from a
  password, so it sends it once and forgets it, also when the gateway did
  not answer. While the tunnel is up you need no new one: rekeys, daemon
  restarts and network changes (with MOBIKE) keep it. When the tunnel ends
  (the gateway stops answering or ends the login, or the network changes
  without MOBIKE), the profile goes to `login-needed` and vpncell does not
  contact the gateway until you log in again.
- **`reuse_password = true`** is for a password that stays valid: vpncell
  keeps it in memory and reconnects with it, until `vpncell down`, a restart
  of the daemon, or a refusal. Do not set it for one-time codes: a used code
  counts as a wrong one, and wrong ones can lock your account.
- **One question per login.** A gateway that asks for the password first and
  for the code in a second step is not supported (`second-prompt`). If it takes
  both in one line, type them in one line.
- A login in use is never replaced: run `vpncell down` first.

**If it does not connect,** `vpncell status NAME` gives the reason:

| Reason | Check |
|---|---|
| `unreachable`, `name-not-found` | the network, `server` |
| `server-cert` | `ca`, `remote_id`; or something else answers in the gateway's place |
| `auth-failure` | your credentials, `local_id`, `remote_id` (a gateway does not say which) |
| `no-proposal` | `ike_proposals`, `esp_proposals` |
| `no-selectors` | `remote_ts` |
| `no-address` | the gateway has no virtual address for you |
| `bad-answer` | the gateway's answer breaks the IKEv2 rules, and strongSwan refuses it (see "Gateways" below) |
| `password-withheld` | the gateway sends its certificate and the password challenge in one message, so vpncell cannot check the certificate first. It needs an EAP identity request from the gateway (strongSwan: `eap_id = %any`) |
| `eap-method` | the gateway wants another login method than `auth`; nothing was sent |
| `second-prompt` | the gateway asked for a second password or code in the same login |
| `login-used` | the tunnel ended, and what you typed was good for one login: log in again |
| `identity-conflict` | another profile that is up has the same identities with another secret or certificate. strongSwan picks credentials by identity, so the two cannot be up together |

**Gateways.** Every release is tested against two:

| Gateway | Works | Does not |
|---|---|---|
| strongSwan 6.0.4 | all five logins, typed passwords and codes, IPv6, split tunnel, MOBIKE | |
| libreswan 5.2 | `pubkey` (RSA and ECDSA), `psk`, IPv6, split tunnel | pushing an IPv6 DNS server: libreswan sends it malformed (`bad-answer`; fixed in 5.5), so list only IPv4 addresses in `modecfgdns`. EAP: 5.2 has no working EAP server. MOBIKE needs a gateway kernel with `CONFIG_XFRM_MIGRATE` |

Windows Server (RRAS) and vendor firewalls have not been tested.

**Profiles imported by older versions** ask for no IPv6 address. To get
one, set `ipv6 = true` and `remote_ts = ["0.0.0.0/0", "::/0"]` in the
profile, or import again.

How it runs: vpncell starts **one** charon for all IKEv2 profiles
(`vpncell-charon.service`, `journalctl -u vpncell-charon`) when the first
profile comes up, and stops it with the last. Each profile gets an XFRM
interface that is moved into the profile's namespace before any SA exists.
The SAs and policies stay in the host's XFRM tables, where no process of a
profile can see them. Every one of them carries the profile's `if_id`
(`ip xfrm state` as root shows them, keys included), and they match only
packets that come out of that interface: your own traffic is never
encrypted by them. charon installs no routes, rules or addresses on the
host and never touches the host's DNS; the virtual IP, the DNS servers and
the routes are applied inside the namespace by vpncell. If charon dies,
its SAs stay in the kernel until they expire, and vpncell replaces them
when it starts a new one.

**When the network changes** (another Wi-Fi, a resume from suspend): if the
gateway supports MOBIKE, the tunnel moves to the new address within a
second and keeps running. If not, vpncell logs in again, which takes some
seconds. After each change it checks that the gateway still answers and
reconnects if not, within about 20 s. A gateway that dies while the
network stays the same is noticed within 80 s (30 s of silence, then
4 unanswered requests); vpncell then tries again until it is back.
Meanwhile the profile has no network (fail closed).

**Firewalls on the way:** without NAT between you and the gateway, IKEv2
uses plain ESP (IP protocol 50) instead of UDP 4500. A firewall that lets
only UDP through then breaks the tunnel: it is `up`, but nothing arrives.

## Import safety

Imported configs are untrusted. Nothing from a config is ever executed.

- **WireGuard:** only an allowlist of keys is kept. `PreUp`, `PostUp`,
  `PreDown`, `PostDown`, `SaveConfig`, `Table`, `ListenPort` and `FwMark`
  are stripped and listed; unknown keys, unknown sections and AmneziaWG keys
  are rejected.
- **OpenVPN:** an allowlist of directives is kept. Directives that run
  programs or load code (`up`, `down`, `route-up`, `ipchange`,
  `tls-verify`, `auth-user-pass-verify`, `learn-address`, `plugin`,
  `script-security`, `config`, `dns-updown`, …), change the host (`dev-node`,
  `route-noexec`, `management`, `daemon`, `log`, `writepid`, `chroot`,
  proxies, …) or need interaction (`auth-user-pass` without credentials,
  `static-challenge`, `auth-retry interact`, encrypted keys) are rejected
  with the reason. Directives vpncell sets itself or that have no effect
  (`user`, `group`, `persist-tun`, `resolv-retry`, `dev`, `setenv`,
  `verb` ≥ 7, Windows-only options, …) are stripped and listed. Unknown
  directives are rejected. `dev tap` is not supported.
- **OpenConnect:** there is no file and no option passthrough; every
  option has a fixed meaning and is checked (URL, complete `pin-sha256:`
  pins, host names, user names). Options that would run programs or leak
  the session (`--script`, `--csd-wrapper`, `--setuid`, `--printcookie`,
  `--token-secret`, …) do not exist in vpncell.
- **IKEv2:** a small TOML file with an allowlist of keys. Keys that run
  programs (`updown`) or that vpncell sets itself (`if_id_*`, `mark_*`,
  `vips`, `local_addrs`, `start_action`, …), IKEv1 (`version = 1`, XAuth),
  encrypted keys and weak algorithms are rejected; unknown keys are
  rejected. The CA and the client certificate are checked, and the key
  must belong to the certificate. Pre-shared keys and passwords are read
  from files, never from the import file, and appear in no output.

## Tests

- `make test`: unit tests, fuzz targets (run with `go test -fuzz`), and
  source lint checks (setns only in allowed packages, no `SO_MARK`, no
  shelling out from the daemon).
- `make itest`: root integration tests (DESIGN.md §15.4). They install the
  test build (`test/scripts/dev-install.sh`), start a local lab and use the
  test VM. `RUN=<regexp>` selects tests; `VPNCELL_TEST_VM=0` skips the VM;
  `VPNCELL_TEST_INSTALLED=1` tests the installed `.deb`.
- `sudo test/scripts/package-test.sh`: builds two package versions,
  installs the first, upgrades to the second while sessions run in every
  profile set (no request may fail), removes and purges it, then installs
  the package again and runs the whole integration suite against it.

### Local lab

`test/lab` creates namespaces `vclab-<name>` that act as VPN servers. Every
server has the same service range `10.99.0.0/24` (HTTP at `10.99.0.10`, DNS
at `10.99.0.53` that answers `web.lab.test` differently per server). The
servers' encrypted sockets listen on `127.0.0.1`, so the lab adds no address
or route to the host. `bin/vpncell-lab` runs it by hand.

### Test users

`dev-install.sh` creates `vctest1` (group `vpncell`, allowed on test
profiles), `vctest2` (group `vpncell`, not allowed) and `vctest3` (not in the
group).

### Leak captures

Captures run on the physical interface from an `AF_PACKET` socket inside
the test binary, which writes a pcap file; `tcpdump -r` only reads it
afterwards. (`tcpdump` itself is not used to capture: Ubuntu confines it with
an AppArmor profile that refuses signals from other confined processes, so
it could not be stopped.) Tailscale's own traffic is left out by the UDP
ports `tailscaled` owns (found with `ss -ulpn`); nothing else is left out. A
leak is a packet to a test destination (`10.99.0.0/24`, `172.30.0.0/16`,
tunnel ranges), a marker string (random `leak…` hostnames and paths) in
clear text, or any packet to the VPN endpoint that is not UDP 51820/1194.
One exception: ICMPv6 "destination unreachable" errors that quote a UDP
packet *from* the VPN port. The host kernel sends them when the server keeps
sending keepalives to the closed port of an earlier client; they carry no
profile traffic. No host firewall rule is added.

### Test VM changes

The real-world tests use the test VM (`free-vm`, see DECISIONS.md). These
changes were made on it for vpncell (approved at the design review; backups
of every edited file are next to it as `*.bak-vpncell-<timestamp>`):

1. **DNS behind each VPN.** Two CoreDNS containers in
   `/opt/vpn-lab/docker-compose.yml`: `dns-wg` at `172.30.1.53` /
   `fd00:30:1::53` and `dns-ovpn` at `172.30.2.53` / `fd00:30:2::53`
   (configs in `/opt/vpn-lab/dns/{wg,ovpn}/Corefile`). Both answer the zone
   `vpn-lab.test` (`web.vpn-lab.test` → `172.30.0.80` on both;
   `whoami.vpn-lab.test` and `side.vpn-lab.test` → the side's own
   addresses), log every query, and forward other names to public IPv6
   resolvers.
2. **IPv6 in the OpenVPN tunnel.** `server-ipv6 fd00:70::/64` in
   `/opt/vpn-lab/openvpn/server.conf`; `fw-rules.sh` enables IPv6 forwarding
   in the container and NAT66 (`ip6tables -t nat -A POSTROUTING -s
   fd00:70::/64 -j MASQUERADE`).
3. **Test clients.** A wg-easy client `vpncell-test` (AllowedIPs
   `0.0.0.0/0, ::/0`, DNS `172.30.1.53`) and an OpenVPN client certificate
   `vpncell-test` created in openvpn-ui. A client-config-dir file
   `/opt/vpn-lab/openvpn/staticclients/vpncell-test` pushes
   `dhcp-option DNS 172.30.2.53`, `dhcp-option DOMAIN vpn-lab.test` and
   `route-ipv6 2000::/3` to that client only; other clients are unchanged.

4. **tls-crypt on the OpenVPN server** (2026-11-26, issue #13). openvpn-ui
   always writes the server's `ta.key` into downloaded client configs as
   `<tls-crypt>`, but the server used `tls-auth pki/ta.key 0`, so a
   downloaded config could not connect without a manual rewrite. Changed
   `tls-auth pki/ta.key 0` to `tls-crypt pki/ta.key` in
   `/opt/vpn-lab/openvpn/server.conf` and the same value in openvpn-ui's
   database (`/opt/vpn-lab/openvpn/db/data.db`, table `o_v_config`, column
   `t_l_s_control_channel`), so a later save in the UI keeps it; then
   `docker restart openvpn`. Backups: `server.conf.bak-vpncell-20261126072854`,
   `db/data.db.bak-vpncell-20261126072854`. The key is unchanged.
   Clients that still use `<tls-auth>` must be re-downloaded from the UI
   (`proxmox-test`, on another machine). Note: saving the server settings
   in openvpn-ui regenerates `server.conf` from its database, which does
   not contain the `server-ipv6` line from item 2.

5. **ocserv container for the OpenConnect tests** (2026-12-06, OC4, #85).
   A new service `ocserv` (image `vpncell-lab-ocserv:1`, built on the VM
   from `debian:12-slim` with Debian's ocserv 1.1.6, 96 MB memory limit)
   in `/opt/vpn-lab/docker-compose.ocserv.yml`, used as an override file
   (`docker compose -f docker-compose.yml -f docker-compose.ocserv.yml`):
   the existing `docker-compose.yml` is **not edited**, so there is no
   backup. Files, certificate, key and the test account are in
   `/opt/vpn-lab/ocserv/` (sources: `test/lab/vm-ocserv/`; set up by
   `test/scripts/vm-ocserv-setup.sh`, which also writes the user,
   password and pin, root-only, to `/var/lib/vpncell-test/vm/vm-oc.env`
   on the test host). It listens on TCP and UDP 443, gives clients
   `10.204.0.0/24`, pushes DNS 1.1.1.1 (a full tunnel NAT'd to the VM's
   own IPv4 egress) and serves a page at `10.99.0.10` inside the tunnel.
   Remove it with `test/scripts/vm-ocserv-setup.sh remove`.
6. **GCP firewall rule `allow-vpn-lab-ocserv-v6`** (2026-12-06, project
   `free-vm-1792444052`, network `free-net`): ingress `tcp:443,udp:443`
   from `::/0`, next to the existing `allow-vpn-lab-v6`. Created with
   `gcloud compute firewall-rules create` after the user approved it;
   delete it with `gcloud compute firewall-rules delete
   allow-vpn-lab-ocserv-v6` when the OpenConnect tests no longer need the
   VM. No cost.

7. **One WireGuard test client per machine** (2026-12-06). `vpncell-test`
   (10.8.0.4) was used from two machines at once (this host and the
   Windows test VM's WSL2 distro). A WireGuard server accepts a handshake
   only if its timestamp is newer than the last one it accepted from that
   key, so a machine whose clock is ahead locks the other out (this host's
   handshakes went unanswered while the server showed the other machine's).
   Created through the wg-easy API, with `vpncell-test`'s settings
   (`AllowedIPs 0.0.0.0/0, ::/0`, DNS `172.30.1.53`, MTU 1380):
   `vpncell-test-linux` (10.8.0.7) for this host's `vm-wg.conf` (the old file
   is kept as `vm-wg.conf.bak-*`; `vm-fetch-configs.sh` fetches this client)
   and `vpncell-test-win11` (10.8.0.8), whose config is in
   `/var/lib/vpncell-test/vm/vm-wg-win11.conf` for `test/lab/win11/itest.sh`
   to copy into the distro. A first attempt (`vpncell-test-host`) was
   deleted: the Windows script copies this host's `vm-wg.conf`, so it
   shared that key too. `vpncell-test` stays but is unused. OpenVPN has the
   same problem: `vm-ovpn.ovpn` is one certificate, so two machines on it
   knock each other off.

8. **strongSwan container for the IKEv2 tests** (2026-12-22, IK4, #95). A
   new service `strongswan` (image `vpncell-lab-strongswan:1`, Debian 12's
   strongSwan 5.9, 64 MB memory limit, about 6 MB used) in
   `/opt/vpn-lab/docker-compose.strongswan.yml`, an override file like
   ocserv's: `docker-compose.yml` is **not edited**. Files, a CA, the
   certificates and the test account are in `/opt/vpn-lab/strongswan/`
   (sources: `test/lab/vm-strongswan/`; set up by
   `test/scripts/vm-strongswan-setup.sh`, which builds the image on the test
   host, because the VM could not resolve public names that day, and writes
   the client's files, root-only, to `/var/lib/vpncell-test/vm/vm-ik/`).
   Two new Docker networks: `vpn-lab_ik4` (`172.30.5.0/24`) and
   `vpn-lab_ik6`, a /112 of the IPv6 range that GCP routes to the VM. So the
   gateway has a public IPv6 address of its own without NAT, which plain ESP
   needs. Docker does not filter that network; the GCP firewall does.
   Clients get `10.205.0.0/24` and `fd97:205::/112`, DNS 1.1.1.1, a full
   tunnel, and the page at `10.99.0.10`. Remove it with
   `test/scripts/vm-strongswan-setup.sh remove`.
9. **GCP firewall rule `allow-vpn-lab-ikev2-v6`** (2026-12-22, project
   `free-vm-1792444052`, network `free-net`): ingress `udp:500`, `udp:4500`
   and `esp` from `::/0`. Created with `gcloud compute firewall-rules
   create` after the user approved it; delete it with `gcloud compute
   firewall-rules delete allow-vpn-lab-ikev2-v6` when the IKEv2 tests no
   longer need the VM. No cost.

Client configs downloaded from openvpn-ui now work as they are;
`test/scripts/vm-fetch-configs.sh` no longer rewrites them.

`test/scripts/vm-fetch-configs.sh` downloads the two client configs to
`/var/lib/vpncell-test/vm` (root-only), reading the admin credentials from
`.env` at run time.

## Known limitations

See also DESIGN.md §12 (every change made during the build) and §16.

- **Firefox: `http://` hostnames leak to the host resolver without the
  vpncell Firefox policy.** The package installs it; if you remove it
  (`firefox-policy remove`), or run a Firefox that ignores
  `/etc/firefox/policies`, the leak is back. With DNS-over-HTTPS on, use
  `firefox-policy install --strict` (turns HTTPS-First off).
- **Firefox: if the extension is not running** (disabled, being updated or
  reloaded), Firefox connects mapped containers directly. An extension
  cannot prevent this.
- **Snap Firefox** needs the one-time portal permission (dialog or the
  `gdbus` command in "Snap Firefox"); until then the extension cannot
  reach the daemon and mapped containers fail closed.
- Firefox's prefetch/speculative-connection and WebRTC settings that
  vpncell sets are **global**: they also apply to default tabs.
- Containers of other extensions (Temporary Containers) are never mapped
  and connect directly.
- Release Firefox needs a signed extension (`packaging/amo-sign.sh` with
  your AMO keys).

- Programs that ask systemd-resolved directly over the system D-Bus (for
  example `resolvectl query`) resolve through the host. glibc, curl, Go,
  Python and Firefox do not do this.
- `sudo` and other setuid programs do not work inside a profile
  (`no_new_privs`). Programs that need raw sockets or other capabilities
  (`arping`, `tcpdump`, `mtr` in raw mode) do not work either; `ping` is
  handled specially and works.
- **AppArmor-confined programs cannot connect to the host's path sockets
  from a profile shell.** The session's private mount namespace makes the
  peer socket's path "disconnected" for AppArmor, so a confined program's
  connect to, for example, the session D-Bus or Wayland socket is denied
  (`apparmor="DENIED" … info="Failed name lookup - disconnected path"`).
  Unconfined programs (most of the desktop) are not affected, and confined
  network tools (`dig`, `nslookup`, `nc`) work because they use no path
  sockets. Affected on this host: `notify-send`, snap applications
  (Firefox, Thunderbird, Teams), `papers`, and other programs with an
  enforcing AppArmor profile (`sudo aa-status`).
- Abstract Unix sockets (X11's `@/tmp/.X11-unix/X0`, multipathd, iscsiadm)
  are not reachable from a profile; X11 clients fall back to the path socket.
- Established SOCKS connections (for example a long download in a mapped
  Firefox container) are cut when the daemon restarts; new connections wait
  and succeed.
- Sessions are not part of your logind session (no PAM session), and they
  run with the daemon's resource limits.
- Commands that hand work to a program already running outside the profile
  (`firefox <url>`, `code`, `xdg-open`) escape the profile.
- IPv6 works in a profile only when its tunnel has an IPv6 address;
  otherwise IPv6 connections fail at once (no fallback).
- IKEv2: the gateway's search domains are not used (strongSwan does not
  pass them on; set `dns_search`). `eap-mschapv2` and `eap-gtc` work only
  with gateways that send an EAP identity request (see "IKEv2 profiles"),
  and with one question per login. EAP-TTLS and PEAP are not supported. Two profiles with the same identities but different
  credentials cannot be up together. The host's XFRM tables hold the
  profile's SAs (see "IKEv2 profiles"); a system strongSwan service must
  stay masked; WSL2's x64 kernel has no XFRM interfaces.
- OpenVPN: `dev tap`, static-key mode, interactive logins (OTP, password
  prompts) and encrypted private keys are not supported. DCO is turned
  off.
- When a profile's tunnel device disappears, the supervisor recreates it
  (WireGuard at once, OpenVPN within about 5 s); meanwhile the profile has
  no network (fail closed).
- A Tailscale exit node on the host carries the (encrypted) VPN tunnel
  packets; that is not a leak, but the tunnel then depends on it.
- Ubuntu 26.04 LTS only, on a host or in WSL2 on Windows 11 (limits in
  "Limits on Windows"); other distributions are untested (Ubuntu-specific
  code is in `internal/platform`).
