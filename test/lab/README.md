# Test lab

This directory holds the Go helpers for the integration tests' local lab
(`lab.go`, `openvpn.go`). This file also records the homelab VMs that the
interop tests use (DESIGN.md §15.5, #63). Nothing in `make itest` depends
on them.

Addresses, accounts and secrets are never in the repository. Each VM has an
env file on the dev host under `~/.config/vpncell-lab/` (folder mode 0700,
file mode 0600), and a root-only copy on the VM itself.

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

### Change or rebuild

- Update Keycloak: change the image tag in the quadlet, `systemctl
  daemon-reload`, `systemctl restart keycloak`. Take a snapshot first.
- If the VM's address changes: issue a new server certificate from the lab
  CA for the new address, and change `KC_HOSTNAME` in the quadlet and
  `LAB_IDP_URL` in both env files.
