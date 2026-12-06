// Product names in one place (the TypeScript side of internal/brand).
export const NATIVE_HOST = "vpncell";
export const PRODUCT = "vpncell";
// A proxy that always fails: port 1 is privileged (no local user can listen
// there) and nothing listens, so connections are refused at once.
export const FAIL_CLOSED_PORT = 1;
export const FAIL_CLOSED_HOST = "127.0.0.1";
// Windows has no privileged ports: any local process can listen on
// 127.0.0.1:1 (or [::1]:1, or a wildcard address) and would receive a mapped
// container's requests, host names included. The unspecified address cannot
// be connected to there: Firefox fails at once (proxyConnectFailure), no
// listener on the machine is reached, and no packet leaves it. Measured with
// squatters and pktmon (test/winbrowser, TestFailClosedTargets; DESIGN.md
// §17.13).
export const FAIL_CLOSED_HOST_WINDOWS = "0.0.0.0";
// How long cached SOCKS details stay in use while the daemon is unreachable
// (its listening sockets are held by systemd, so connections wait).
export const DAEMON_GRACE_MS = 30_000;
// On Windows with WSL2 nothing holds the listening sockets: when the distro
// stops, the ports are gone (and anyone could take them, §17.8). No grace:
// mapped containers fail closed as soon as the daemon is lost.
export const DAEMON_GRACE_MS_WINDOWS = 0;
export const REFRESH_MS = 60_000;
