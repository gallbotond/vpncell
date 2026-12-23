# Test lab

This directory holds the Go helpers for the integration tests' local lab
(`lab.go`, `openvpn.go`, `ocserv.go`, `fake.go`, `strongswan.go`, `forward.go`,
`hoststate.go`). This file also records the homelab VMs that the interop
tests use (DESIGN.md §15.5, #63). Nothing in `make itest` depends on them.

Addresses, accounts and secrets are never in the repository. Each VM has an
env file on the dev host under `~/.config/vpncell-lab/` (folder mode 0700,
file mode 0600), and a root-only copy on the VM itself.

## Local lab servers

Each lab server is a network namespace `vclab-<name>` with the same
services behind `10.99.0.0/24` (HTTP at `10.99.0.10`, DNS at
`10.99.0.53`, a server-specific address `10.99.0.(100+index)`). Clients
reach the servers on the host loopback (`127.0.0.0/8`), so the lab adds
no addresses or routes to the host namespace. Keys, certificates and
passwords are generated at runtime into the lab directory
(`/run/vpncell-lab` in the integration tests, root only) and are never in
the repository.

| Helper | Server | Reached at | Index in the tests |
|---|---|---|---|
| `AddWireGuard` | kernel WireGuard; the device is created in the host namespace and moved into the lab namespace | `127.0.0.1:51900+index` (UDP) | 1–6 |
| `AddOpenVPN` | `openvpn` in the host namespace; its `up` script moves the tun device into the lab namespace | `127.0.0.1:51900+index` (UDP) | 11–12 |
| `AddOcserv` | ocserv 1.3.0 inside the lab namespace (OC1, #82) | `https://127.0.99.<index>/`, TCP and UDP 443 | 21 |
| `AddFake` | OpenConnect's fake servers for GlobalProtect, F5, Fortinet and Juniper (OC8, #89), as nobody inside the lab namespace | `https://127.0.99.<index>:4443/` (GlobalProtect also `127.0.98.<index>`), TCP | 71–74 (self-test), 81–94 |
| `AddStrongSwan` | strongSwan charon inside the lab namespace (IK1, #92) | `198.51.100.1` UDP 500/4500 from the lab namespace `vclab-<name>-h`; from the host namespace through `RelayIKE` on `127.0.99.<index>` UDP 500 and 4500 (IK2, #93) | 31 (self-test), 41, 45, 47 |
| `AddLibreswan` | libreswan's pluto inside the lab namespace (IK5, #96) | as `AddStrongSwan` | 53 |

Server indexes are 1–155 (`lab.MaxIndex`): `10.99.0.(100+index)` and the
`10.20x.<index>.0/24` pools must stay valid addresses. The `Add…` helpers
refuse others.

`Lab.Remove(name)` stops one server and deletes its namespace;
`Lab.Close` stops all of them; `Cleanup` removes what an aborted run left
(namespaces and the processes still running in them, `vclab*` links).

Package `lab`'s `init` locks Go's main thread to the main goroutine, so a
goroutine that enters a lab namespace never runs on it (the main thread
would stay in the namespace). Every binary that imports the package gets
this; no test needs its own `init`.

`CheckNetns(ns)` fails unless `/run/netns/<ns>` is a network namespace
other than the host's (PID 1's, compared by device and inode).
`StartCharon` and the IK0 spike's charon call it before `ip netns exec`.

`HostState` and `DiffState` read and compare the host namespace's links
(names and flags) and addresses, routes (all tables, IPv4 and IPv6),
`ip rule`s, `nft -s list ruleset`, `ip xfrm state` and `ip xfrm policy`,
`xfrm_acq_expires`, the forwarding sysctls, UDP listeners on 500 and 4500
(a charon in the host namespace binds them) and DNS (`resolv.conf` files,
`resolvectl dns` and `domain`); read-only, through PID 1's network
namespace. Address and route lifetimes and XFRM counters are masked.

When a self-test reports a host-state diff, read which key changed before
you look for a leak. Some keys can change during a run for reasons that
have nothing to do with the lab: Tailscale's routes (table 52), its
`tailscale0` addresses and its `ts-*` nftables chains; `resolvectl dns`
and `domain` (MagicDNS, a DHCP renewal on `ens18`); the DHCP address on
`ens18`. The check still fails closed. Run the test again; if the same
key changes again, treat it as a leak.

### ocserv (`AddOcserv`)

AnyConnect-compatible server for the OpenConnect backend (DESIGN.md §4.5,
layer OC1):

- The system `/usr/sbin/ocserv` 1.3.0 runs as a child of the test
  (`ip netns exec vclab-<name> ocserv -f --log-stderr`) with its own
  `ocserv.conf`, pid file, sec-mod and occtl sockets and log
  (`ocserv.log`) in `servers/<name>/`. `ocserv.service` and
  `ocserv.socket` stay masked and are never started. ocserv 1.6.0 under
  `/opt/vpncell-lab` is for the SSO variant (below).
- **SSO variant** (`OcservOptions{SSO: true}`, OC6, #87): ocserv 1.6.0
  with `auth = "oidc[config=…/oidc.json,mode=browser]"` and Dex
  (`/opt/vpncell-lab/bin/dex`), both in the lab namespace; Dex listens on
  `127.0.0.1:5556` there (the issuer is `http://127.0.0.1:5556/dex`, which
  ocserv must reach at exactly that address) and a forwarder offers it on
  the host loopback as `Server.DexAddr` (`127.0.99.<index>:5556`). A static
  public client `ocserv-lab` (PKCE) redirects to the gateway's
  `/sso/callback`; one account is generated at runtime (`Server.SSOLogin`,
  the email Dex's local login takes, and `SSOPassword`; also in
  `servers/<name>/sso.env`, 0600). The user-name claim is `sub` (ocserv
  asks for scope `openid` only). ocserv 1.6.0 needs `"typ": "JWT"` in the
  ID token's header and Dex does not set it, so `lab-setup.sh` builds Dex
  with that one line changed (`dex.typ-jwt` holds the binary's checksum, so
  an unpatched replacement fails `--check`). The tests'
  scripted browser (`test/integration/openconnect_sso_test.go`) is a curl
  script that `vpncell login` runs through `$VPNCELL_BROWSER`; it reaches
  Dex with `--connect-to 127.0.0.1:5556:<DexAddr>`.
- Login: `plain` with an `ocpasswd` file; one test user (`vclab-<random>`)
  with a random password, set through `ocpasswd`'s stdin. `Server.User`,
  `Server.Password` and `Server.PasswordFile` (0600) hold them.
- Tunnel: IPv4 only (`10.202.<index>.0/24`), full tunnel (no `route`
  lines), DNS `10.99.0.53`, domain `lab.test`, DTLS on.
- Certificate: a lab CA and a server certificate (ECDSA P-256) generated
  at runtime. `Server.Pin` is the key's pin in the form
  `openconnect --servercert` takes (`pin-sha256:<base64 SHA-256 of the
  SubjectPublicKeyInfo>`).
- Reached at `Server.URL` = `https://127.0.99.<index>/`: ocserv listens on
  `127.0.0.1:443` (TCP and UDP) inside its namespace, and a forwarder in
  the test process listens on `127.0.99.<index>:443` in the host namespace
  and opens one connection per client (TCP) or per client address (UDP)
  from inside the lab namespace. If another service on the test host
  listens on `*:443` (a web server, QUIC on UDP), the forwarder cannot bind
  and `AddOcserv` says so: set `Lab.OcservHostPort` to a free port. ocserv
  then uses that port inside its namespace too, because it announces its
  DTLS port to the client, and `Server.URL` carries the port. ocserv cannot use a socket from the host
  namespace instead (socket activation): it binds and connects a new UDP
  socket for each DTLS client itself, in its own namespace.
- Its workers run as `nobody`, so the lab directory and `servers/` and
  `servers/<name>/` are mode 0711 (traverse only); the files in them stay
  0600 root.

Self-test: `make itest RUN='^TestLabOcserv$' ITEST_ENV='VPNCELL_TEST_INSTALLED=1
VPNCELL_TEST_VM=0'` (`test/integration/lab_ocserv_test.go`).
`openconnect --authenticate` runs as the test user `vctest1` (not root,
like `vpncell login` in OC5) with the password on stdin, and must succeed
with the test password and the pin (exactly the five assignments of
DESIGN.md §4.5.1, `FINGERPRINT` = the pin), and fail with a wrong password
(`Login failed.`) and with a wrong pin. ocserv must run outside the host
namespace, the password must not be in its log, and `HostState` must be
the same before, while the server runs, and after `Remove`.

### Fake servers (`AddFake`)

OpenConnect 9.12's test stubs (`fake-gp-server.py`, `fake-f5-server.py`,
`fake-fortinet-server.py`, `fake-juniper-server.py`, installed and
checksum-pinned by `test/scripts/lab-setup.sh` in
`/opt/vpncell-lab/openconnect-tests/`) as login servers for the other
vendors' protocols (DESIGN.md §4.5.12, OC8, #89). `AddFake(name, index,
kind)` with kind `gp`, `f5`, `fortinet` or `nc` (Juniper Network Connect):

- **What they do.** They serve the login (any non-empty user and password;
  the stubs only check that the fields are there), the gateway's
  configuration (F5 and Fortinet push DNS, routes and addresses) and then
  end the session at the tunnel request, so no tunnel is ever up:
  `openconnect --cookie-on-stdin` against them exits 2 (`Cookie was
  rejected by server`), which vpncell reports as `failed: cookie-rejected`
  after a fresh login. They test the **login phase and the cookie
  hand-over only**. There is no stub for Pulse (the Juniper one answers
  Pulse's IF-T/TLS request with HTTP 501) or for Array.
- **Where they run.** Flask as `nobody` (`setpriv`) in the lab namespace, listening on
  `127.0.99.<index>:4443` there; a forwarder in the test process offers the
  same address on the host loopback, so the host namespace gets no
  addresses or routes. For GlobalProtect, whose portal names its own listen
  address as the gateway, a second forwarder offers `127.0.98.<index>`
  (`Server.PortalURL`): a profile that uses it as the portal gets a gateway
  on another host (`Server.Gateway`), as with a real GlobalProtect.
- **The Werkzeug shim.** The F5, Fortinet and Juniper stubs pass bytes to
  `Response.set_cookie`, which the Werkzeug 3.1 of Ubuntu 26.04 refuses
  (HTTP 500 at the end of the login). The pinned scripts are not edited:
  the lab writes `shim.py` (decodes the bytes, then runs the script with
  `runpy`) to the server's directory and starts that. The shim also
  switches off Werkzeug's debugger and reloader, which the stubs turn on
  (`debug=True`): the servers are reachable on the host loopback, and every
  path, `/CONFIGURE` included, is forwarded, so any local user can change a
  running stub's behaviour (test servers on a test host). GlobalProtect's
  stub does not need the cookie fix.
- **Files and helpers.** The server's directory has the certificate and key
  (a lab PKI like ocserv's, `Server.Pin` is the key's pin), `fake.log`
  (Werkzeug's access log: `FakeLog`, `FakeRequests(method, path)` count the
  requests) and the generated test user and password (`Server.User`,
  `Server.Password`, `Server.PasswordFile`). `FakeConfigure(form)` posts to
  the stub's `/CONFIGURE` (2FA variants, gateway lists; an empty form
  resets it) from inside the namespace.
- Cookies: GlobalProtect `authcookie=…&portal=…`, F5 `MRHSession=…; F5_ST=…`,
  Fortinet `SVPNCOOKIE=…`, Juniper `DSID=…`. The stubs put the password in
  the cookie (base64), so a "password not in the journal" check cannot use the
  cookie's absence.

Self-test: `make itest RUN='^TestLabFakeServers$' ITEST_ENV='VPNCELL_TEST_INSTALLED=1
VPNCELL_TEST_VM=0'` (`test/integration/lab_fake_test.go`): for each stub
`openconnect --authenticate` as the test user succeeds with the pin (the
five assignments, `FINGERPRINT` = the pin, the stub's cookie shape) and fails
with a wrong pin; GlobalProtect and Fortinet refuse an empty password; the
GlobalProtect portal on `127.0.98.x` ends the login at the gateway host;
Pulse against the Juniper stub fails with 501; Fortinet's 2FA variant
through `FakeConfigure`; the stubs run outside the host namespace and
`HostState` is the same before, during and after.
The vpncell tests on top of them are `test/integration/openconnect_vendors_test.go`.

### strongSwan (`AddStrongSwan`)

IKEv2 responder for the IKEv2 backend (DESIGN.md §4.6, layer IK1):

- Two lab namespaces per server: `vclab-<name>` (the responder and the
  services) and `vclab-<name>-h`, the "host side" where a client's charon
  runs (it stands in for the host namespace, as in the IK0 spike). A veth
  pair `ike0` joins them: responder `198.51.100.1/24`, host side
  `198.51.100.2/24`. IPv4 only. The responder's namespace has a route to
  the pool via the host side (charon installs no routes).
- `StartCharon(ns, dir, name, port, portNATT)` runs `/usr/sbin/charon-systemd`
  (strongSwan 6.0.4) with `ip netns exec` and `STRONGSWAN_CONF` pointing
  to its own `strongswan.conf` in `dir`: the configuration of DESIGN.md
  §4.6.3 (explicit plugin list without `resolve`, `install_routes = no`,
  `install_virtual_ip = no`, `routing_table = 0`, `updown.dns_handler =
  yes`), its own vici socket and log file in `dir`, no journal. It writes
  no pid file and uses nothing under the default piddir (`/run`);
  the lab writes `<name>.pid` itself. It refuses a namespace that is not a
  lab namespace. The responder uses UDP 500/4500 in its namespace; the
  client's charon (the self-test's) uses random ports.
  **Never run `charon-systemd` any other way**, not even with
  `--version`: it ignores its arguments and starts a charon with
  `/etc/strongswan.conf` in the calling namespace (on the host: `ip rule
  … lookup 220`, UDP 500/4500, `resolve`, `xfrm_acq_expires`). Use
  `dpkg-query -W charon-systemd` for the version.
- `strongswan*.service` and `ipsec.service` stay masked; the self-test
  checks it before and after.
- Certificates, generated at runtime (ECDSA P-256, identities as DNS
  SANs): a CA, the gateway's `gw.<name>.lab.test` and the client's
  `client.<name>.lab.test`. The client's files are in `clients/<name>/`
  (`ca.pem`, `client.pem`, `client.key`). The responder pins the CA for
  its connection with `remote.cacerts`, as vpncell's client will.
- Virtual IPv4 pool `10.203.<index>.0/24`; DNS `10.99.0.53` through the
  configuration payload; full tunnel (`local_ts = 0.0.0.0/0`).
- `Server.Responder` is the responder's charon (vici `Call`), for tests
  that read its SAs.

Self-test: `make itest RUN='^TestLabStrongSwan$' ITEST_ENV='VPNCELL_TEST_INSTALLED=1
VPNCELL_TEST_VM=0'` (`test/integration/lab_strongswan_test.go`). A client
charon in the host side creates an XFRM interface with an `if_id`, moves it
into a third lab namespace (the profile stand-in), loads the client
certificate and the pinned CA over vici and initiates. First, the CA pin
both ways, with a second CA generated at runtime (`NewIKEPKI`) that issues
the same identities: a client that pins the other CA must refuse the
gateway's certificate, and the responder must refuse a client certificate
from the other CA. Each `initiate` must fail and leave no ESP SA in
either namespace. The refusing side's log must show why, and no successful
authentication of the other side: the client logs `no trusted ECDSA public
key found for 'gw.<name>.lab.test'`; the responder logs `no issuer
certificate found` for the client's certificate and answers with
`AUTH_FAILED`. Then the real connection. The test checks: a
virtual IP from the pool and the default route on the interface (set by
the client's `updown` hook), `PLUTO_DNS4_1=10.99.0.53` in the hook,
`http://10.99.0.10/` answered by this server from the virtual IP, DNS
`web.lab.test` through the tunnel; ESP SAs in the responder's and the host
side's namespaces, every host-side policy with the interface's `if_id`
apart from charon's socket policies, nothing in the profile namespace, no
`ip rule … lookup 220`; both charons outside the host namespace; no
`/run/charon*` files; and `HostState` the same before, during and after.

**Reaching the responder from the host namespace (IK2, #93; DESIGN.md
4.6.10 item 6).** vpncell's charon runs in the real host namespace, and
the lab has no veth into it (that would add host routes). `Server.RelayIKE`
starts a UDP relay in the test process: it listens on UDP 500 and 4500 of
the host loopback address `127.0.99.<index>` (`Server.HostGateway`) and
sends each client's datagrams to the responder from the responder's
"host side" namespace (`vclab-<name>-h`, address `198.51.100.2`), so the
responder answers a client at that address. The relay changes the source
address and port, so charon detects NAT, moves to port 4500 and uses ESP in
UDP: `TestIKEv2Skeleton` asserts `encap espinudp` on every SA and that the
loopback capture shows packets to port 4500. Raw ESP is tested with
strongSwan on `free-vm` (`TestVMIKEv2`; `test/lab/vm-strongswan`, README
"Test VM changes"). `RebindIKERelay` gives the client new ports, as a NAT
that lost its mapping does. `StopIKERelay` makes the responder silent (the
unreachable test). Nothing is added to the host namespace: no address, no
route, no firewall rule; the relay's sockets are UDP listeners on
`127.0.99.<index>:500/4500`, which `HostState` lists as "UDP 500/4500
listeners" (they exist from the start of the run, so the comparison
holds). The harness (`setupIKEv2Lab`) creates two responders, `ikgw1` (41)
and `ikgw2` (45), with the profiles `t-ik1` and `t-ik2`; they join the
shared overlap, fail-closed and stress scenarios. `VPNCELL_TEST_IK=0` turns
the IKEv2 lab off; it is also off when `charon-systemd` or vpncell's
`strongswan.conf` is missing, or in a WSL2 distro without XFRM interfaces
(`TestIKEv2Prerequisites` fails when the installed package should have
worked).

**Login variants (IK3).** `AddIKELogins` adds connections to a responder,
one per variant (`IKEVariant`: PSK, EAP-MSCHAPv2, EAP-TLS; no IPv6 pool or
no pool, narrowed selectors, other proposals, a gateway that leaves its
certificate out). charon chooses by the gateway identity
(`<variant>.<server>.lab.test`). Each variant has its own CA and a secret
made at runtime. It also adds the pool `fd97:<index>::/112` and IPv6
between the two lab namespaces. `RelayIKE6` relays `[::1]:500/4500`, for
IPv6 outside the tunnel; there is one IPv6 loopback address, so only one
responder at a time can use it. The tests create the responder `ikgw3` (47)
and the profiles `t-ik3` and `t-ik3b`, and remove them. `ReauthTime` makes
the gateway limit the lifetime of a login; `DropIKE` ends a variant's
tunnels at the responder only (with the relay stopped, the client does not
hear of it).

**Address changes** are tested in `test/ikspike` (`TestRobustness`, `make
spike-ikev2`), where a namespace plays the host: MOBIKE, no MOBIKE, 15 s
offline, a NAT, a dead gateway, reauthentication, a system strongSwan next
to vpncell's charon, and vpncell's own check (`ikev2.CheckPath`). The real
host's addresses never change for a test.

The IKEv2 tests never touch the user's own profiles: each test records
their states and the daemon's journal and fails if one of them changed
(`guardUserProfiles`), and compares `lab.HostState` (XFRM entries aside
while a tunnel is up: they are checked separately, every one with a
vpncell `if_id`).

### libreswan (`AddLibreswan`)

The second IKEv2 implementation (IK5, #96): `pluto` 5.2 from
`/opt/vpncell-lab/libreswan-5.2` (`lab-setup.sh`), in the lab namespace
`vclab-<name>`, with the same network, services, pools and client files as
the strongSwan responder. `RelayIKE`, `RelayIKE6`, `StopIKERelay` and
`RebindIKERelay` work the same.

- One connection per `IKEVariant`: `psk` or `pubkey` (ECDSA, or `RSA`),
  `Over6` (the responder's IPv6 address), `NoIPv6`, `LocalTS`,
  `ESPProposals` in libreswan's notation, `DNS6` (pushes an IPv6 DNS server,
  which 5.2 sends malformed). No EAP and no MOBIKE: DESIGN.md §4.6.11.
- Everything is in the lab directory: configuration, secrets, NSS database,
  control socket, log (`Server.Pluto.LogPath()`). `ip netns exec` gives
  pluto its own mount namespace, where the unpacked helpers are laid over
  `/usr/libexec`; the host does not see that mount.
- `Server.Pluto`: `Whack(...)` (libreswan's control tool), `Stop`,
  `Restart`, and `Crash` (killed, SAs and policies gone, no goodbye).

Tests: `make itest RUN='^TestIKEv2Libreswan' ITEST_ENV='VPNCELL_TEST_INSTALLED=1
VPNCELL_TEST_VM=0'`.

Windows Server (RRAS) is not in the lab: [win-ikev2.md](win-ikev2.md) is
the manual checklist for it.

## lab-idp (Keycloak)

Single sign-on server with TOTP MFA for the OpenConnect SSO tests (OC9,
#90). Created on 2026-11-29.

| Item | Value |
|---|---|
| Place | Proxmox homelab, tag `vpncell-lab`, not started at boot |
| Size | 2 vCPU, 4 GB RAM, 10 GB disk, one virtio NIC on the LAN bridge |
| OS | Debian 13 (trixie) genericcloud amd64, image `20261123-2671`, checked against `SHA512SUMS` |
| Address | DHCP on the LAN. Give it a DHCP reservation, because the TLS certificate is issued for its IP address. |
| Login | cloud-init user `vpncell`, SSH key only |
| Keycloak | `quay.io/keycloak/keycloak:26.8.2` (pulled digest `sha256:75b5c435a83b530caba5923922f93d47b2e3f8b4ad9e79200581122996653e55`), Podman 5.4 quadlet `keycloak.service`, production mode (`start`), HTTPS on 8443 only |
| Snapshot | `clean-setup`: state after the checks below |

### Inside the VM

- `unattended-upgrades` on; `systemd-timesyncd` keeps the clock in sync
  (TOTP needs it); `qemu-guest-agent` runs.
- `nftables` (`/etc/nftables.conf`): input policy drop; only SSH (22) and
  Keycloak (8443) from the LAN subnet, plus ICMP. Forwarding is dropped.
- Keycloak runs with host networking, so Podman adds no NAT or forward rules.
  The management port (9000, health) is open only inside the VM.
- Quadlet: `/etc/containers/systemd/keycloak.container`. Data:
  `/var/lib/keycloak/h2`. TLS files: `/etc/keycloak/tls/`.
- **Database: `dev-file` (H2 in a file). Lab only.** It is not supported
  for production, and the data is lost if the file is damaged. Restore the
  `clean-setup` snapshot in that case.
- Lab CA: `/root/lab-idp/ca/` (RSA 3072, 10 years). It signs Keycloak's
  server certificate (825 days, SAN: the VM's IP address; no DNS name
  resolved for the VM). Copy for the dev host: `lab-idp-ca.pem`.
- `/root/lab-idp/` (mode 0700) holds the root-only copies: `lab-idp.env`,
  `lab-idp-ca.pem`, the realm JSON and the generated secrets.

### Keycloak contents

- Master realm: permanent admin `lab-admin`. The temporary bootstrap admin
  was deleted after the first start.
- Realm `vpncell-lab`:
  - OTP policy: TOTP, HmacSHA1, 6 digits, 30 s, look-ahead 1, codes not
    reusable.
  - User `vpncell-test` with a password and a TOTP credential. The secret
    is set at creation, so the tests know it. The default browser and
    direct-grant flows ask for the OTP from every user who has one.
  - Client `ocserv`: OpenID Connect, confidential (client secret),
    standard flow only, PKCE `S256`. No redirect URIs yet: OC9 (#90) adds
    them. No SAML client: that comes with `cisco-asav`.

### Env file on the dev host

`~/.config/vpncell-lab/lab-idp.env`, with the lab CA next to it as
`lab-idp-ca.pem`:

| Key | Meaning |
|---|---|
| `LAB_IDP_URL` | Base URL, `https://<address>:8443` |
| `LAB_IDP_ADMIN_USER`, `LAB_IDP_ADMIN_PASSWORD` | Master realm admin |
| `LAB_IDP_TEST_USER`, `LAB_IDP_TEST_PASSWORD` | Test user in `vpncell-lab` |
| `LAB_IDP_TEST_TOTP_SECRET` | Base32 TOTP secret |
| `LAB_IDP_OCSERV_CLIENT_ID`, `LAB_IDP_OCSERV_CLIENT_SECRET` | OIDC client for ocserv |
| `LAB_IDP_VMID` | Proxmox VMID |

### Use it from the dev host

```bash
set -a; . ~/.config/vpncell-lab/lab-idp.env; set +a
CA=~/.config/vpncell-lab/lab-idp-ca.pem
curl --cacert "$CA" "$LAB_IDP_URL/realms/vpncell-lab/.well-known/openid-configuration"
# Direct grant through the realm's built-in public client admin-cli:
curl --cacert "$CA" "$LAB_IDP_URL/realms/vpncell-lab/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli \
  --data-urlencode "username=$LAB_IDP_TEST_USER" \
  --data-urlencode "password=$LAB_IDP_TEST_PASSWORD" \
  -d "totp=$(oathtool --totp -b "$LAB_IDP_TEST_TOTP_SECRET")"
```

A TOTP code works only once. Wait for the next 30 s window before the next
login.

### Checks done at creation

- HTTPS with the lab CA; the realm's OpenID configuration loads.
- Direct grant: password only is refused; password and an `oathtool` code
  give a token.
- Scripted browser login (authorization code with PKCE, through the
  built-in `account-console` client): password form, then OTP form, then a
  token.
- After a reboot of the VM, Keycloak starts by itself and the checks pass
  again.

#### NAT mode (W9, #119)

The VM runs in mirrored mode. To run a suite in NAT mode (the WSL default),
write `[wsl2]` / `networkingMode=nat` to `%USERPROFILE%\.wslconfig`, keep the
mirrored file (`.wslconfig.mirrored`), run `wsl --shutdown`, and check
`wslinfo --networking-mode` in the distro. Put the mirrored file back when
you are done. In NAT mode the distro has `eth0` in a `172.x.x.x/20` network
(`172.30.96.0/20` here), the Windows host is `.1`, there is no IPv6 (so the
IPv6-only `free-vm` endpoints and `TestWinContainerExitIP` do not work:
`VPNCELL_TEST_VM=0`), and the lab's WireGuard needs no `ip rule`.
`itest-distro.sh` only adds that rule in mirrored mode. The NAT subnet is
inside the test destinations' `172.30.0.0/16`; the leak capture leaves it
out in NAT mode (`natSubnetExclusion`, DESIGN.md §17.4 item 6).

The same suite runs in CI on `windows-latest` (job `wsl-nat`,
`test/ci/wsl-nat.ps1`; about 25 minutes, without `free-vm` and without
`TestBrowser*`, which need a desktop session's portal in the distro).
`.wslconfig` and the distro are made by the script; nothing is shared.

### Change or rebuild

- Update Keycloak: change the image tag in the quadlet, `systemctl
  daemon-reload`, `systemctl restart keycloak`. Take a snapshot first.
- If the VM's address changes: issue a new server certificate from the lab
  CA for the new address, and change `KC_HOSTNAME` in the quadlet and
  `LAB_IDP_URL` in both env files.

## lab-win11 (Windows 11 + WSL2)

Test host of the Windows track (DESIGN.md §17.12; rules in AGENTS.md,
"Windows"). It runs the Linux package inside WSL2 in mirrored networking
mode, with a desktop Windows Firefox later. Created on 2026-11-29. One
agent at a time.

| Item | Value |
|---|---|
| Place | Proxmox homelab, VMID 134, tag `vpncell-lab`, not started at boot |
| Size | 6 vCPU (`host`, `+nested-virt`), 12 GB RAM (no ballooning), 80 GB disk on ZFS, one virtio NIC on the LAN bridge |
| Firmware | OVMF with Secure Boot (Microsoft keys enrolled), vTPM 2.0 |
| Windows | Windows 11 Pro 25H2, build 26200.8037, from Microsoft's ISO `Win11_25H2_English_x64_v2.iso`. **Not activated**: it was installed with Microsoft's generic installation key, which only selects the edition. Activate it with your own key if you need to. |
| WSL | WSL 3.0.5 (MSI from the `microsoft/WSL` GitHub release, Authenticode signature checked), kernel 6.18.58.1, `networkingMode=mirrored` in `%USERPROFILE%\.wslconfig` |
| Distro | `Ubuntu-26.04` (26.04.1 LTS), systemd on, default user `vpncell` with passwordless sudo (`/etc/sudoers.d/90-vpncell-lab`) |
| Address | DHCP on the LAN, IPv4 and IPv6. In mirrored mode the distro has the same addresses. There is no DHCP reservation yet: on 2026-12-05 the VM got a new IPv4 lease, and the old address went to another host (it answers ping, refuses SSH). See "Change or rebuild". |
| Login | Local admin `vpncell`. SSH (OpenSSH Server, PowerShell as the default shell) with the dev host's key only; the password is for the console |
| Snapshot | `clean-setup`: state after the checks below |

### How it was built

The install is unattended, from two files in `test/lab/win11/`:

- `autounattend.xml.in`: wipes disk 0, installs Windows 11 Pro, skips
  OOBE, creates the local admin `vpncell` and signs in once.
  `__PASSWORD__` is replaced with the generated password at build time.
- `lab-setup.ps1`: runs at first logon. Installs the virtio guest tools
  and QEMU guest agent, OpenSSH Server with the dev host's key in
  `administrators_authorized_keys`, sets `PasswordAuthentication no` (the
  Windows OpenSSH default allows passwords), allows SSH from the local
  subnet only
  (any network profile; the LAN comes up as Public), allows ping, turns
  off sleep, and enables the `Microsoft-Windows-Subsystem-Linux` and
  `VirtualMachinePlatform` features. Then it reboots.

Steps on the Proxmox host:

1. Make a build directory with `autounattend.xml` (password filled in),
   `lab-setup.ps1`, `authorized_keys` (the dev host's public key), and
   a `$WinPEDriver$` directory with `vioscsi\w11\amd64` and
   `NetKVM\w11\amd64` from the virtio-win ISO. Setup loads drivers from
   that directory by itself.
2. `genisoimage -J -r -V UNATTEND -o lab-win11-unattend.iso <dir>`.
3. `qm create` with the settings in the table, the Windows ISO on `ide2`,
   the unattend ISO on `ide0`, the virtio-win ISO on `ide3`, boot order
   `ide2;scsi0`. Start it and send Enter a few times (`qm sendkey 134
   ret`) to get past "Press any key to boot from CD".
4. After the first logon script, over SSH:
   - WSL: the inbox `wsl.exe --install` does not work over SSH. Install
     the x64 MSI from the latest `microsoft/WSL` release with `msiexec
     /i … /qn` after checking its signature.
   - `.wslconfig` with `networkingMode=mirrored`, then `wsl --install -d
     Ubuntu-26.04 --web-download --no-launch`.
   - As root in the distro: user `vpncell`, sudoers file, and
     `[user] default=vpncell` in `/etc/wsl.conf`.
5. Shut down, remove the three CD drives, boot order `scsi0`, delete the
   unattend ISO and build directory (they hold the password), take the
   snapshot `clean-setup`.

### Env file on the dev host

`~/.config/vpncell-lab/lab-win11.env` (mode 0600):

| Key | Meaning |
|---|---|
| `LAB_WIN11_PVE_HOST` | Proxmox host that runs the VM (SSH as root, key auth) |
| `LAB_WIN11_VMID` | Proxmox VMID |
| `LAB_WIN11_NAME` | Proxmox VM name |
| `LAB_WIN11_ADDR` | IPv4 address on the LAN |
| `LAB_WIN11_USER`, `LAB_WIN11_PASSWORD` | Local admin account |
| `LAB_WIN11_SSH_KEY` | Private key on the dev host for SSH |

### Use it from the dev host

```bash
set -a; . ~/.config/vpncell-lab/lab-win11.env; set +a
ssh "root@$LAB_WIN11_PVE_HOST" qm start "$LAB_WIN11_VMID"
test/lab/win11/win.sh <<'PS'
wsl.exe --version
PS
test/lab/win11/wsl.sh <<'SH'
systemctl is-system-running; ip -br addr
SH
ssh "root@$LAB_WIN11_PVE_HOST" qm shutdown "$LAB_WIN11_VMID"
```

`win.sh` sends the PowerShell script over stdin, because sshd's
PowerShell default shell mangles double quotes in a command-line
argument. `wsl.sh` passes the bash script base64-encoded for the same
reason (Windows PowerShell 5.1 and arguments to native programs), on the
stdin of `wsl.exe` and never in its command line: scripts carry the
`free-vm` client configs, and a command line is readable by every user of
the distro (`/proc/<pid>/cmdline`) and by Windows for as long as it runs.
Do not put secrets in the arguments of `wsl.sh` or `win.sh` either. Set
`WSL_UTF8=1` (the helper does) or `wsl.exe` prints UTF-16.

### Checks done at creation

- SSH with the key works; the VM boots from its disk, and SSH and the
  distro answer within 15 s.
- In the distro: systemd is PID 1 and `running`; `modprobe wireguard`
  and `modprobe tun` work. The kernel config has `NET_NS`, `VETH`,
  `NF_TABLES` built in and `WIREGUARD`, `TUN` as modules.
  **`CONFIG_XFRM_INTERFACE` is not set** (kernel 6.18.58.1, x64), so the
  IKEv2 backend cannot run in WSL2 here (DESIGN.md §17.6.1).
- Mirrored mode: the distro's `eth0` has the VM's LAN IPv4 and global
  IPv6 addresses; HTTPS over IPv4 and IPv6 works from the distro.
  `/etc/resolv.conf` links to `/mnt/wsl/resolv.conf` (`10.255.255.254`,
  DNS tunnelling).
- `wsl.exe` prints "Nested virtualization is not supported on this
  machine". That is about VMs inside WSL, not WSL2 itself, and does not
  matter here.

Later checks: the first Windows spike (`test/spikes/wslwg`, 2026-11-29)
showed that kernel WireGuard handshake replies reach the distro in
mirrored mode and that `free-vm` is reachable over IPv6. Not checked
yet: Windows Firefox.

Packages added in the distro after `clean-setup`: `wireguard-tools` and
`tcpdump` (by the spike); `openvpn`, `openconnect`, `ocserv`,
`charon-systemd`, `strongswan-swanctl`, `libcharon-extra-plugins`,
`nftables`, `jq` (and, for the OpenConnect tests since OC3, `openssl` and
`oathtool`) and the `vpncell` package under test (by
`itest-distro.sh`, W1 #111). The same script masks the system ocserv and
strongSwan units, as `test/scripts/lab-setup.sh` does on the dev host,
and creates the test users `vctest1`–`vctest3`; `vpncell` (the distro
user) is in the group `vpncell`.

The local test lab under `/opt/vpncell-lab` (ocserv 1.6.0 with OIDC,
Dex, openconnect 9.12's fake servers, libreswan 5.2 unpacked; built by
`test/scripts/lab-setup.sh`, #102) is also in the distro since
2026-12-06. Each run of `itest-distro.sh` runs `test/scripts/lab-setup.sh --check` (read-only,
quick) and, only if a check fails, the full `lab-setup.sh`, with its
apt build dependencies. The first install takes several minutes; the
output goes to `/root/vpncell-itest/lab-setup.log`. If the install
fails, the suite still runs and the tests that need the lab fail with a
message that names `lab-setup.sh`. After a rollback to `clean-setup` the
next run installs the lab again. The first install there showed two
gaps in `lab-setup.sh`, now fixed: it did not list `libcrypt-dev` (the
dev host had it through `build-essential`), and its downloads did not
retry when `www.infradead.org` reset the connection.

Changes on Windows after `clean-setup`: on 2026-12-06 `lab-setup.ps1`'s
`PasswordAuthentication no` was applied by hand to `sshd_config` (backup
`sshd_config.bak` next to it): the file still had the default
`#PasswordAuthentication yes`. Key login works and a password login is
refused. Rolling back to `clean-setup`
brings the old setting back; apply the block again.

Second WSL distro (W4, #114, 2026-12-06): `Debian`, installed with
`wsl.exe --install -d Debian --web-download --no-launch` and never
started otherwise (no user set up; it is only read as root through
`wsl.exe -d Debian --exec`). `TestWSLSessionDNSFilesPrivate` uses it to
check that a session's resolver files do not reach other distros; without
a second distro that part is not run (the test logs "no second WSL
distro"), so keep Debian installed. Ubuntu-26.04 stays the default distro. Rolling back
to `clean-setup` removes Debian; install it again.

On 2026-12-16 (W10) the VM was rolled back to `clean-setup` and Firefox
162.0.1 and geckodriver 0.37.1 were installed again the same way (see the
end of this section for what else was restored).

Firefox and geckodriver (W7, #117, 2026-12-06, lasting changes on the
Windows side, not in the distro): Firefox 161.0.1 (the official installer
from download.mozilla.org, win64 en-US, Authenticode signature of Mozilla
Corporation checked, installed with `/S`) in `C:\Program Files\Mozilla
Firefox`, and geckodriver 0.37.1 (`geckodriver-v0.37.1-win64.zip` from
the `mozilla/geckodriver` release, SHA-256 compared with GitHub's digest)
in `C:\w7`. `C:\w7` also receives the test binary, the extension and the
lab command from `test/lab/win11/browser-test.sh`. Firefox updates itself
unless a test disables it (the tests do). Rolling back to `clean-setup`
removes both; install them again the same way.

Windows Firefox tests (W7, #117): `test/lab/win11/browser-test.sh
[-test.run=Regexp]` builds `bin/vpncell.xpi`, `bin/vpncell-lab` and the
`test/winbrowser` test binary, copies them to `C:\w7` and runs the tests on
Windows. The tests start the lab (two WireGuard servers, overlapping
subnets) and two profiles in the distro, register the host with
`vpncell windows-setup`, drive Firefox with geckodriver, capture the
adapters with `pktmon`, stop and restart the distro (the relay's settings
point at a non-existent distro meanwhile, because the extension's reconnect
would restart the distro through the relay within 2 s), and clean up. The
distro needs the `vpncell` package under test. Notes: `pktmon` and the
registry need the elevated SSH session; `TestFailClosedTargets` and
`TestWinSystemProxyFallback` change nothing that outlives them (the system
proxy settings are restored); a hard kill of the test binary can leave the
HKCU proxy settings, the relay's settings, or `C:\w7\cap.etl`, and a
running `pktmon` (`pktmon stop`).

Lifetime tests (W8, #118): `TestWinLifetime*` and `TestWinSystemdFdStoreAndScopes`
in `test/winbrowser` wait for WSL to stop the distro (about 19 s) and use
`wsl --shutdown` and `windows-setup --keep-alive`. They need the lab to run
as a systemd service (`vpncell-lab-w7.service`, started by the harness), not
as a background job of a `wsl.exe --exec` session, which kept the distro up.
A hard kill of the test binary can leave a keep-alive entry
(`windows-setup --no-keep-alive` removes it) or the service
(`systemctl stop vpncell-lab-w7`).

Interactive logon on lab-win11 (W8, 2026-12-15): the unattended install's
autologon covered only the first three logons, so the VM had no console
session, and a logon entry such as the keep-alive's never ran. For the
logon test, autologon was switched on for the `vpncell` account
(`AutoAdminLogon`, `DefaultUserName`, `DefaultPassword` under
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`; the password is the
env file's) and the VM rebooted. **It was reverted the same day**
(`AutoAdminLogon=0`, `DefaultPassword` removed, rebooted: no console
session, no stored password). With a console session Windows also starts
Firefox at logon, so the tests start theirs with `-no-remote`. The VM's address is
DHCP: if `LAB_WIN11_ADDR` in the env file is stale, ask Proxmox
(`qm guest cmd 134 network-get-interfaces`).

Windows-side tests (W5, #115): `test/lab/win11/relay-test.sh` cross-compiles
the `internal/wslrelay` test binary, copies it to the Windows profile and
runs it on Windows twice, with the tests' fake `wsl.exe` and with the real
one against `Ubuntu-26.04` (framing through `wsl.exe`, hard kill of the
relay). PowerShell 5.1 splits unquoted `-test.x=y` arguments; the script
quotes them. An orphaned test process keeps the SSH output open, so a
failing kill test can hang the script: kill `wslrelay*` processes from a
second connection.

Gotcha for tests that run `wsl.exe` or other Windows programs from inside
the distro: the working directory must be a Windows path (for example
`/mnt/c`). From a directory like `/root/vpncell-itest/...`, `wsl.exe`
exits 1 without output (`Invalid argument`). Give `wsl.exe` an empty stdin
too (`</dev/null`), or it reads the rest of a script from `wsl.sh`.

Other changes on Windows after `clean-setup`: on 2026-12-06 Windows Update
installed KB5132061 (build 26200.9974) and restarted Windows in the middle
of a suite run. Since then the policy key
`HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` has
`AUOptions=2` (notify before download) and
`NoAutoRebootWithLoggedOnUsers=1`, so updates wait until someone installs
them. Install them by hand between runs (Settings, Windows Update).

README run (W10, #120): `test/lab/win11/readme-run.sh <.deb>` follows the
README's "Windows 11 (WSL2)" steps on a VM rolled back to `clean-setup`
and checks each step (install, import, confined command, interop refused,
`windows-setup`, the elevated policy line, keep-alive, a Windows Firefox
container through the profile with `TestWinReadmeSetup`, `vpncell env
--powershell`, uninstall). Roll back and start the VM by hand first. Test
setup that is not a README step: one lab WireGuard server in the distro
(unit `vpncell-lab-w10`, endpoint `127.0.0.1:51901`, with the mirrored-mode
`ip rule`), Firefox and geckodriver if missing, and the extension as a
temporary add-on (release Firefox installs only a signed one). Gotchas
found while writing it:

- WSL stops the distro about 20 s after the last `wsl.exe` ends, so
  between two `wsl.sh` calls the distro may restart. Anything started in
  it (the lab server, the `ip rule`) is then gone, and a profile stays
  `connecting`. Hold the distro while you need it.
- Windows OpenSSH ends every process of a session when the session ends.
  A keep-alive that `windows-setup --keep-alive` starts from a `wsl.sh`
  call is therefore gone when that call returns (the Run entry stays).
  The script starts the keep-alive and runs the Firefox test in one SSH
  session. This is the lab's SSH, not a user's terminal.
- Start `vpncell-lab` with a fresh `-dir` (under `/run`) and delete its
  log first: with a kept directory the server gets new keys while the old
  client file stays, and a stale log names the old file.
- Rolling back to `clean-setup` on this ZFS storage works only while
  `clean-setup` is the newest snapshot: Proxmox's ZFS plugin rolls back
  only to the most recent one. A snapshot taken to save the current state
  therefore blocks the rollback until it is deleted.

Restored after the W10 rollback (2026-12-16): the Windows Update policy
(`AUOptions=2`, `NoAutoRebootWithLoggedOnUsers=1`), key-only sshd
(`PasswordAuthentication no`, backup `sshd_config.bak`; restart sshd with a
plain `Restart-Service sshd -Force` in the SSH session, because a detached
restart dies with the session), Firefox 162.0.1 and geckodriver 0.37.1 in
`C:\w7`, the second distro `Debian`, and in the distro the lab
(`lab-setup.sh`, by `itest.sh`), `wireguard-tools` and the test packages.
The distro has package `0.9.60`.

### Run the integration suite in the distro

`test/lab/win11/itest.sh` runs the integration suite against a `.deb`
inside the distro (W1, #111). Unless `VPNCELL_TEST_VM=0`, it needs
lab-win11's own `free-vm` configs on the dev host (root-only, in
`/var/lib/vpncell-test/vm`):

- `vm-wg-win11.conf`: wg-easy client `vpncell-test-win11` (10.8.0.8,
  created 2026-12-06). The dev host uses its own client in `vm-wg.conf`.
  Never send the dev host's file: wg-easy keeps the newest handshake
  timestamp per key, so one key on two machines locks one of them out.
  The script refuses to run without this file.
- `vm-ovpn-win11.ovpn` if it exists; else the shared `vm-ovpn.ovpn` (one
  certificate for both machines: two `vm-ovpn` connections at once knock
  each other off; the script warns).

In the distro they are named `vm-wg.conf` and `vm-ovpn.ovpn`, as the suite
expects. One agent at a time, and never while `make itest` on the dev
host uses `free-vm`.

```bash
packaging/build-deb.sh 0.9.N
test/lab/win11/itest.sh bin/vpncell_0.9.N_amd64.deb
test/lab/win11/itest.sh bin/vpncell_0.9.N_amd64.deb -test.run 'TestSocks|TestVM'
VPNCELL_TEST_VM=0 test/lab/win11/itest.sh bin/vpncell_0.9.N_amd64.deb
```

It builds the test binary on the dev host, copies it with the tracked
files, the `.deb` and `bin/vpncell.xpi` to the Windows user's profile,
and runs `itest-distro.sh` as root in the distro: install the test
dependencies, the lab (`lab-setup.sh`, if its check fails) and the `.deb`, create the test users, run the suite with
`VPNCELL_TEST_INSTALLED=1`. `free-vm`'s configs go inside the script that
`wsl.sh` sends, never to the Windows disk, and are deleted from the
distro at the end. The log stays in `/root/vpncell-itest/itest.log`.

Output over SSH comes in large blocks (Windows buffers it); read the log
in the distro for the current state. A full run takes about 25 minutes.

In mirrored mode, TCP and UDP to `127.0.0.1` go to Windows (`ip rule` 1,
table 127, through `loopback0`), and Windows sends them back only to ports
a Linux process bound. Kernel WireGuard sockets are not seen, so the lab's
WireGuard servers (`Endpoint = 127.0.0.1:51900+index`) get nothing. For
the run, `itest-distro.sh` adds `ip rule add pref 0 to 127.0.0.1 ipproto
udp dport 51901-52055 lookup local` and removes it at the end.

### Change or rebuild

- Take a named snapshot before a risky change; roll back with `qm
  rollback 134 clean-setup`.
- Windows Update no longer installs or restarts by itself (see above).
  Install updates by hand when no test runs.
- If the address changes (the Proxmox guest agent shows the new one:
  `qm guest cmd 134 network-get-interfaces`), update `LAB_WIN11_ADDR` in
  the env file. Check that the new address has the SSH host keys recorded
  for the old one (`ssh-keygen -F <old>` against `ssh-keyscan <new>`)
  before you add them to `known_hosts`.
