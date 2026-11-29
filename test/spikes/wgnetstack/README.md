# Spike: userspace WireGuard per profile (issue #69)

Backs the Windows and macOS proposal in `docs/DESIGN.md` ("Other
platforms"). Each profile is a wireguard-go device whose tun is a gVisor
network stack inside the process (`golang.zx2c4.com/wireguard/tun/netstack`).
vpncell's own SOCKS server (`internal/socks`, unchanged) reaches the profile
through a `socks.Dialer` on that stack, so connections and DNS for the
profile exist only inside the process. No adapter, route, firewall rule or
DNS setting is created on the host.

The tests run two profiles, `a` and `b`, at the same time. Both use the
same addresses (`10.99.0.0/24`, client `10.99.0.2`) and the same names
(`web.lab.test`), and each has its own server peer (HTTP on `10.99.0.10`,
DNS on `10.99.0.53`) that runs on its own userspace stack.

| Test | Shows |
|---|---|
| `TestOverlapIsolation` | each profile reaches its own server by name, short name (search domain) and address; the same name gets a different answer per profile; the host's interface list is unchanged |
| `TestConcurrentNoCrossTalk` | 400 concurrent requests across both profiles; every answer comes from the profile the request was sent to |
| `TestFailClosed` | outside `AllowedIPs`, IPv6 without a tunnel address, an unknown name, a tunnel closed under a profile still marked up, and a profile marked down all fail; the other profile keeps working |
| `TestNoHostAccess` | a listener on the host's `127.0.0.1` cannot be reached through a profile |
| `TestPeerGone` | the server goes away: requests time out inside the tunnel, never direct |
| `TestDefaultBindLoopback` | the same with real UDP sockets on `127.0.0.1` (`conn.NewDefaultBind`: RIO on Windows), as a real profile would use |

`BenchmarkThroughputLoopback` streams through SOCKS, both stacks and
WireGuard over UDP on `127.0.0.1`. On the Linux dev host (Ryzen 9 7950X VM,
8 vCPUs) one stream reached about 207 MB/s (1.6 Gbit/s), with client and
server in the same process.

`TestOverlapIsolation`, `TestConcurrentNoCrossTalk`, `TestFailClosed` and
`TestPeerGone` carry the encrypted packets over in-memory channels
(`conn/bindtest`), so they use no host networking at all apart from the
SOCKS listener on `127.0.0.1`. Keys are generated at runtime.

The spike is its own Go module, so gVisor stays out of the main module.
It builds with `CGO_ENABLED=0` for linux, windows and darwin (amd64 and
arm64).

```bash
cd test/spikes/wgnetstack
go test -v -count=1 ./...
GOOS=windows go test -c -o /dev/null . && GOOS=darwin go test -c -o /dev/null .
```

The workflow `.github/workflows/spike-wgnetstack.yml` runs the tests on
`ubuntu-latest`, `windows-latest` and `macos-latest` (manually, and on pull
requests that touch the spike or `internal/socks`).

What it does not show: throughput against kernel WireGuard, the daemon's
service model, real VPN servers, and anything about terminal confinement
(DESIGN.md "Other platforms" explains why that is a separate question).
