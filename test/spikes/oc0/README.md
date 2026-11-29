# OC0 spike: openconnect and ocserv in test namespaces

Test-only scripts used for #81 to check openconnect's behaviour on this
host before designing the backend. The results are in DESIGN.md §4.5.1.
They are not run by `make test` or `make itest`; OC1 (#82) replaces the
lab with a Go lab server in `test/lab`.

Needs `openconnect`, `ocserv`, `gnutls-bin` (certtool) and, for the OTP
variant, `oathtool`. Install them with `--no-install-recommends` (ocserv
recommends `dnsmasq`) and mask `ocserv.service` and `ocserv.socket` first,
so that the system ocserv never starts on port 443.

Nothing here touches the host namespace. Three test namespaces:

| Namespace | Role |
|---|---|
| `vcspike-ocsrv` | ocserv on `192.0.2.1:443` (TCP and UDP) and `2001:db8:c::1`, services `10.99.0.10:8080` and `fd99::10` behind it |
| `vcspike-ochost` | stands in for the host namespace: openconnect runs here |
| `vcspike-ocprof` | stands in for a profile namespace: `lo` and the tun after the hook moved it |

## Steps

```bash
W=/run/vcspike-oc
sudo test/spikes/oc0/lab.sh up $W           # OTP=1, PERSIST=true, SESSION_TIMEOUT=s, NO_UDP=1 for variants
sudo test/spikes/oc0/auth.sh $W $W/auth.out # --authenticate as uid 1000; prints the exit code
sudo test/spikes/oc0/connect.sh $W $W/auth.out   # tunnel phase, cookie on stdin, hook.sh
sudo cat $W/oc.log $W/hook.log              # openconnect's output; the hook's reason and environment
sudo ip netns exec vcspike-ocprof curl http://10.99.0.10:8080/
sudo test/spikes/oc0/signal.sh USR2          # or HUP, TERM, KILL; only the spike's openconnect; exit code in $W/oc.rc
sudo test/spikes/oc0/lab.sh down $W && sudo rm -rf $W
```

Other checks from DESIGN.md §4.5.1 were done by hand with these pieces:
a refused cookie (reuse `auth.out` after `SIGTERM`, or after
`occtl -s $W/occtl.sock disconnect user alice` behind an nft drop in
`vcspike-ocsrv`), an outage (`tcp dport 443 reject` in `vcspike-ocsrv`
plus `--reconnect-timeout 15`), DTLS blocked (`udp dport 443 drop`), a
hook failure (`exit 1` on `connect`), the hardened unit (`systemd-run
--pipe -p NetworkNamespacePath=/run/netns/vcspike-ochost` with the
options of §4.5.3), and password + TOTP through a pty.

The test password, TOTP secret, CA and server key are generated at each
`lab.sh up` in `$W` (mode 0711, files 0600 by `umask`) and never
committed.
