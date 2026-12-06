# WSL2 spike: kernel WireGuard in mirrored networking mode

The first Windows spike (DESIGN.md §17.4 item 6, §17.13 decision 5). The
question: in WSL2's mirrored networking mode, does a kernel WireGuard
handshake reply reach the distro, or does Windows take it? WireGuard's
UDP socket is a kernel socket, and WSL's port tracker learns the distro's
ports from `bind()` calls, so it might never see it.

Test-only. Not run by `make test` or `make itest`.

## What it does

`spike.sh` runs as root inside the `Ubuntu-26.04` distro on `lab-win11`
(test/lab/README.md). It builds the tunnel the way vpncelld does (§4.3
step 2):

1. Creates the WireGuard device `wslwg0` in the distro's network
   namespace, so its UDP socket stays there, and loads the client config.
2. Moves the device into the test namespace `vm-wslwg`, adds the
   addresses, MTU and default routes there, and gives the namespace the
   profile's DNS server (`/etc/netns/vm-wslwg/resolv.conf`).
3. Captures UDP to and from the endpoint on the distro's `eth0`.
4. From the namespace: waits for the handshake, pings and fetches
   `free-vm`'s whoami (`172.30.1.10`) through the tunnel, and checks
   internet exit over IPv4 and IPv6.
5. Prints `key=value` results and removes everything it created.

`run.sh` runs it from the dev host with the test VM's `vpncell-test`
WireGuard client (`/var/lib/vpncell-test/vm/vm-wg.conf`). The config
goes inside the script over SSH and is never printed or committed.
`free-vm` and `lab-win11` are shared: one agent at a time, and not
while `make itest` uses the same client.

```bash
ssh "root@$LAB_WIN11_PVE_HOST" qm start "$LAB_WIN11_VMID"
test/spikes/wslwg/run.sh
```

## Results (2026-11-29)

`lab-win11`: Windows 11 Pro 25H2 (26200.8037), WSL 3.0.5, kernel
6.18.58.1-microsoft-standard-WSL2. Endpoint: `free-vm`'s wg-easy, IPv6
only.

| Result | Mirrored mode | NAT mode |
|---|---|---|
| UDP socket in the distro's namespace | yes | yes |
| Handshake | **ok** | none |
| Ping `172.30.1.10` through the tunnel | 5/5 | 0/5 |
| HTTP `172.30.1.10` | 200 | none |
| Internet exit through the tunnel, IPv4 / IPv6 | yes / yes | no / no |
| WireGuard rx / tx bytes | 18364 / 8892 | 0 / 0 |
| Packets on the distro's `eth0`, to / from the endpoint | 48 / 47 | 0 / 0 |
| Distro has an IPv6 default route | yes | no |

Mirrored mode passed in three runs. The first run's exit checks failed
only because the namespace used WSL's resolver (`10.255.255.254`, on the
distro's loopback, not reachable from the namespace); with the
profile's DNS they pass.

## Conclusion

- **Kernel WireGuard handshake replies reach the distro in mirrored
  mode, for an IPv6 endpoint.** The device built as vpncelld builds it
  works unchanged. The user-space socket fallback (§17.4 item 6) is not
  needed for IPv6. An IPv4 endpoint was not tested (the lab has none), so
  the fallback stays open for IPv4 (DESIGN.md §17.4 item 6).
- NAT mode cannot reach an IPv6-only endpoint: the distro has no IPv6,
  and the packets are never sent (§17.4, "IPv6: NAT mode has none").
  NAT mode with an IPv4 endpoint is not tested here.
- WSL's resolver address is only on the distro's loopback. vpncell's
  per-profile DNS (§5, §17.4 item 2) is needed in the namespace anyway,
  and works.

Not covered: sleep and resume, Windows network changes, long-running
tunnels, ARM64.
