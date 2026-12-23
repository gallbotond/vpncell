# Checklist: IKEv2 against Windows Server (RRAS)

The manual half of IK5 (#96, DESIGN.md §4.6.11). **Status: not run.** The VM
`win-ikev2` does not exist yet (#63).

The setup is written from Microsoft's documentation (read on 2026-12-23),
not from a running server. Steps marked **(?)** are not confirmed there:
correct them here on the first run.

## Server

Windows Server 2025 evaluation (180 days), 2 vCPU, 4 GB RAM, 40 GB disk, on
the homelab, no domain. Its address and the test accounts go into
`~/.config/vpncell-lab/win-ikev2.env` (mode 600), never into the repository.

All commands: PowerShell as administrator.

1. Role and VPN **(?: feature names)**:

   ```powershell
   Install-WindowsFeature DirectAccess-VPN -IncludeManagementTools
   Install-RemoteAccess -VpnType Vpn
   ```

2. Addresses. The IPv4 pool must not be in the LAN's range. IPv6 is off
   without a prefix.

   ```powershell
   Set-VpnIPAddressAssignment -IPAssignmentMethod StaticPool -IPAddressRange "10.204.0.10","10.204.0.50" -IPv6Prefix "fd98:1::/64" -PassThru
   ```

3. Certificates. Make a test CA, a server certificate (its name as DNS SAN,
   EKU `serverAuth`) and a client certificate (EKU `clientAuth`) on the dev
   host. Import the CA into `Cert:\LocalMachine\Root`, the server
   certificate with its key into `Cert:\LocalMachine\My`. Then:

   ```powershell
   $ca  = Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like "*<CA name>*"
   $srv = Get-ChildItem Cert:\LocalMachine\My   | Where-Object Subject -like "*<server name>*"
   Set-VpnAuthProtocol -UserAuthProtocolAccepted EAP,Certificate -TunnelAuthProtocolsAdvertised Certificates -CertificateAdvertised $srv -RootCertificateNameToAccept $ca -PassThru
   ```

   **(?)** The documentation describes this cmdlet for site-to-site
   connections only.

4. A local user for EAP-MSCHAPv2 with a generated password and dial-in
   permission (`lusrmgr.msc`, user, Dial-in, Allow access). **(?)** Whether
   the server needs the NPS role for EAP with local users.

5. Do not change the algorithms yet (test W1 needs the defaults). For all
   other tests **(?: accepted as a whole)**:

   ```powershell
   Set-VpnServerConfiguration -TunnelType IKEV2 -CustomPolicy -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 -PfsGroup PFS2048 -CipherTransformConstants GCMAES256 -AuthenticationTransformConstants GCMAES256 -PassThru
   ```

6. `Restart-Service RemoteAccess` after every change. Take a snapshot.

7. Something to reach through the tunnel: the server's own address in the
   pool (`10.204.0.10` **(?)**), for example with IIS on port 80.

## Client

The dev host, with the installed package. One agent at a time ("Parallel
work" in AGENTS.md). Only test profiles: `t-win1` (certificate), `t-win2`
(password). Before the first test, save the host's state; compare it at the
end:

```bash
for c in "ip rule" "ip route show table all" "sudo nft -s list ruleset" "sudo ip xfrm policy" "resolvectl dns"; do echo "== $c"; $c; done > before.txt
```

Import files (README, "IKEv2 profiles"):

```toml
# t-win1
server    = "<server address>"
remote_id = "<server name>"        # the DNS SAN
auth      = "pubkey"
ca        = "ca.pem"
cert      = "client.pem"
key       = "client.key"
```

```toml
# t-win2
server        = "<server address>"
remote_id     = "<server name>"
auth          = "eap-mschapv2"
ca            = "ca.pem"
eap_identity  = "<user>"
password_file = "password.txt"
```

## Tests

Write the date, the Windows build and the package version above the table
when you run it.

| # | Do | Expect | Result |
|---|---|---|---|
| W1 | `up t-win1` with the server's default algorithms | Up, or the reason `no-proposal`. RRAS is known for modp1024 as its default group, which vpncell refuses on purpose. Note which. If `no-proposal`, the README must name the command of step 5 | |
| W2 | Step 5, then `up t-win1` | up; `status` shows an address from the pool, DNS, `all IPv4` | |
| W3 | `up t-win2` | up. If the reason is `password-withheld`, RRAS sends no EAP identity request: that decides open item 26 | |
| W4 | `t-win2` with a wrong password | `auth-failure`, tried once; one failed login in the server's log, not several | |
| W5 | `t-win1` with the CA of another profile | `server-cert`; no login on the server | |
| W6 | `t-win1` with a client certificate from another CA | `auth-failure` | |
| W7 | IPv6: `status`, then `curl -6` to the server's address in the tunnel | an address from the prefix, and it works. If there is no IPv6 address, look in `journalctl -u vpncell-charon`: Windows may announce the prefix with router advertisements inside the tunnel, which vpncell does not read | |
| W8 | DNS: `vpncell run t-win1 -- getent hosts <name>` | answered by the DNS server RRAS pushes; if none is pushed, it fails closed | |
| W9 | A 200 MB download and upload through the tunnel | no stall (tunnel MTU 1280–1360) | |
| W10 | During traffic: `rekey` of the CHILD_SA and of the IKE_SA (vici; `ikVici` in `test/integration`) | traffic goes on | |
| W11 | Leave the tunnel up for 9 hours with a request every minute | the server's own rekeys pass; note how often and which side started them | |
| W12 | Leave it idle for an hour | up, or RRAS's idle disconnect: then vpncell is back by itself | |
| W13 | `Restart-Service RemoteAccess` during traffic | back by itself; note the time | |
| W14 | Power the VM off for 3 minutes, then on | `unreachable` within 80 s, fail closed, then back by itself | |
| W15 | Both profiles up together | both work, each with its own address | |
| W16 | Capture on `ens18` during W2 and W9 | only UDP 500/4500 or ESP to the server | |
| W17 | `down` both; compare with `before.txt` | no difference | |

At the end remove `t-win1` and `t-win2`, shut the VM down, write the
results here, in the README's "Gateways" table and in
`docs/progress/linux.md`, and open an issue for each failure.
