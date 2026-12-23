import { test } from "node:test";
import assert from "node:assert/strict";
import {
  decide,
  decideWithReason,
  FAIL_CLOSED,
  FAIL_CLOSED_WINDOWS,
  DIRECT,
  isLoopbackHost,
  isWindowsPlatform,
  failClosedFor,
  noFailover,
  applyStatus,
  onDaemonUp,
  onDaemonDown,
  markUp,
} from "../build/decide.js";

const socks = { host: "127.0.0.1", port: 700, username: "u", password: "p" };
const base = () => ({
  ready: true,
  mapping: { "firefox-container-1": "work", "firefox-container-2": "lab", "firefox-container-3": "gone" },
  profiles: {
    work: { state: "up", autostart: "on-use", socks },
    lab: { state: "down", autostart: "manual", socks: { ...socks, port: 701 } },
  },
  daemonUp: true,
  daemonDownSince: 0,
});
const now = 1_000_000;

test("default tab, private window and unmapped containers go direct", () => {
  assert.deepEqual(decide({ cookieStoreId: "firefox-default" }, base(), now), DIRECT);
  assert.deepEqual(decide({ cookieStoreId: undefined }, base(), now), DIRECT);
  assert.deepEqual(decide({ cookieStoreId: "firefox-private", incognito: true }, base(), now), DIRECT);
  assert.deepEqual(decide({ cookieStoreId: "firefox-container-1", incognito: true }, base(), now), DIRECT);
  assert.deepEqual(decide({ cookieStoreId: "firefox-container-9" }, base(), now), DIRECT);
});

test("a mapping on a non-container id is ignored", () => {
  const st = base();
  st.mapping["firefox-default"] = "work";
  assert.deepEqual(decide({ cookieStoreId: "firefox-default" }, st, now), DIRECT);
});

test("mapped and usable goes through the profile's SOCKS proxy", () => {
  const r = decide({ cookieStoreId: "firefox-container-1" }, base(), now);
  assert.equal(r.type, "socks");
  assert.equal(r.port, 700);
  assert.equal(r.proxyDNS, true);
});

test("mapped but not usable fails closed, never direct", () => {
  const cases = [
    [{ ...base(), ready: false }, "firefox-container-1", "not-ready"],
    [base(), "firefox-container-3", "unknown-profile"],
    [base(), "firefox-container-2", "profile-down"],
    [{ ...base(), daemonUp: false, daemonDownSince: now - 31_000 }, "firefox-container-1", "daemon-down"],
  ];
  for (const [st, id, why] of cases) {
    const [r, reason] = decideWithReason({ cookieStoreId: id }, st, now);
    assert.deepEqual(r, FAIL_CLOSED, why);
    assert.equal(reason, why);
  }
  const st = base();
  delete st.profiles.work.socks;
  assert.deepEqual(decide({ cookieStoreId: "firefox-container-1" }, st, now), FAIL_CLOSED);
});

test("daemon restart grace keeps cached details", () => {
  const st = { ...base(), daemonUp: false, daemonDownSince: now - 5_000 };
  assert.equal(decide({ cookieStoreId: "firefox-container-1" }, st, now).port, 700);
});

// Windows (WSL2, DESIGN.md §17.8, §17.10): nothing holds the listening sockets
// when the distro stops, so there is no grace period, and port 1 is not
// privileged, so the fail-closed target is the unspecified address.
const win = (st) => ({ ...st, windows: true });

test("fail-closed targets: 127.0.0.1:1 on Linux and macOS, 0.0.0.0:1 on Windows", () => {
  assert.equal(FAIL_CLOSED.host, "127.0.0.1");
  assert.equal(FAIL_CLOSED.port, 1);
  assert.equal(FAIL_CLOSED_WINDOWS.host, "0.0.0.0");
  assert.equal(FAIL_CLOSED_WINDOWS.port, 1);
  // Nothing else differs: credentials are placeholders, the proxy resolves names.
  assert.deepEqual({ ...FAIL_CLOSED_WINDOWS, host: "127.0.0.1" }, FAIL_CLOSED);
  assert.equal(failClosedFor(base()), FAIL_CLOSED);
  assert.equal(failClosedFor(win(base())), FAIL_CLOSED_WINDOWS);
});

test("Windows: every fail-closed reason uses the Windows target", () => {
  const cases = [
    [{ ...base(), ready: false }, "firefox-container-1", "not-ready"],
    [base(), "firefox-container-3", "unknown-profile"],
    [base(), "firefox-container-2", "profile-down"],
    [{ ...base(), daemonUp: false, daemonDownSince: now - 31_000 }, "firefox-container-1", "daemon-down"],
  ];
  for (const [st, id, why] of cases) {
    const [r, reason] = decideWithReason({ cookieStoreId: id }, win(st), now);
    assert.deepEqual(r, FAIL_CLOSED_WINDOWS, why);
    assert.equal(reason, why);
  }
  const st = win(base());
  delete st.profiles.work.socks;
  assert.deepEqual(decide({ cookieStoreId: "firefox-container-1" }, st, now), FAIL_CLOSED_WINDOWS);
});

test("Windows: no grace period when the daemon is lost", () => {
  // Linux keeps the cached details for 30 s; Windows fails closed at once,
  // also in the same millisecond.
  for (const since of [now - 5_000, now - 1, now]) {
    const st = { ...base(), daemonUp: false, daemonDownSince: since };
    assert.equal(decide({ cookieStoreId: "firefox-container-1" }, st, now).port, 700, "Linux keeps the details");
    const [r, why] = decideWithReason({ cookieStoreId: "firefox-container-1" }, win(st), now);
    assert.deepEqual(r, FAIL_CLOSED_WINDOWS);
    assert.equal(why, "daemon-down");
  }
  // With the daemon up, Windows proxies like Linux.
  assert.equal(decide({ cookieStoreId: "firefox-container-1" }, win(base()), now).port, 700);
});

test("Windows: default tabs, private windows and unmapped containers stay direct", () => {
  const st = { ...win(base()), daemonUp: false, daemonDownSince: now };
  assert.deepEqual(decide({ cookieStoreId: "firefox-default" }, st, now), DIRECT);
  assert.deepEqual(decide({ cookieStoreId: "firefox-container-1", incognito: true }, st, now), DIRECT);
  assert.deepEqual(decide({ cookieStoreId: "firefox-container-9" }, st, now), DIRECT);
});

test("Windows detection from navigator.platform and the user agent", () => {
  assert.ok(isWindowsPlatform("Win32", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"));
  assert.ok(isWindowsPlatform("Win64", ""));
  assert.ok(isWindowsPlatform("", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"));
  assert.ok(!isWindowsPlatform("Linux x86_64", "Mozilla/5.0 (X11; Linux x86_64; rv:161.0) Gecko/20100101 Firefox/161.0"));
  assert.ok(!isWindowsPlatform("MacIntel", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:161.0) Gecko/20100101 Firefox/161.0"));
  assert.ok(!isWindowsPlatform("", ""));
});

test("answers for proxies end in null: no failover to the browser's own proxy", () => {
  // Proxied and fail-closed answers, on every platform.
  for (const st of [base(), win(base())]) {
    const proxied = decide({ cookieStoreId: "firefox-container-1" }, st, now);
    const closed = decide({ cookieStoreId: "firefox-container-3" }, st, now);
    for (const r of [proxied, closed]) {
      const a = noFailover(r);
      assert.ok(Array.isArray(a));
      assert.equal(a.length, 2);
      assert.deepEqual(a[0], r);
      assert.equal(a[1], null);
    }
  }
  // Direct stays as it is: it never fails over to a proxy.
  assert.deepEqual(noFailover(DIRECT), DIRECT);
});

test("loopback hosts", () => {
  for (const h of ["localhost", "LOCALHOST.", "a.localhost", "127.0.0.1", "127.1.2.3", "[::1]", "::1", "0.0.0.0", "[::ffff:127.0.0.1]"]) {
    assert.ok(isLoopbackHost(h), h);
  }
  for (const h of ["example.com", "10.99.0.10", "192.168.1.1", "localhost.example.com", "[2001:db8::1]"]) {
    assert.ok(!isLoopbackHost(h), h);
  }
});

test("tunnel problems from status (issue #14)", async () => {
  const { problemFromStatus, describeProblem } = await import("../build/decide.js");
  const s = {
    state: "connecting", reason: "no-reply", reason_text: "no reply from the server",
    hint: "check tls-crypt", retries: 3, reason_at: 1700000000, log: "journalctl -u vpncell-openvpn@work",
  };
  const p = problemFromStatus(s);
  assert.equal(p.reason, "no-reply");
  const d = describeProblem(p);
  assert.equal(d.summary, "no reply from the server (3 failed attempts)");
  assert.match(d.detail, /tls-crypt/);
  assert.match(d.detail, /journalctl -u vpncell-openvpn@work/);
  assert.equal(describeProblem(problemFromStatus({ ...s, retries: 1 })).summary, "no reply from the server (1 failed attempt)");
  // No reason, or the tunnel is up: nothing to show.
  assert.equal(problemFromStatus({ state: "connecting" }), undefined);
  assert.equal(problemFromStatus({ ...s, state: "up" }), undefined);
  assert.equal(describeProblem(undefined), null);
});

test("reach notes from status (issue #15)", async () => {
  const { reachFromStatus, describeReach } = await import("../build/decide.js");
  const wg = { state: "up", reaches: "only 172.30.0.0/16; no IPv6", routes_source: "allowed-ips", split_tunnel: true, no_dns: true };
  assert.deepEqual(describeReach(reachFromStatus(wg)), {
    summary: "reaches only 172.30.0.0/16; no IPv6",
    routes: [],
    warnings: [{ label: "no DNS", title: "No DNS server: hostnames fail" }],
  });
  const ovpn = { state: "up", reaches: "only 192.168.0.0/16", routes_source: "pushed", split_tunnel: true, dns: ["8.8.8.8"], dns_unreachable: ["8.8.8.8"] };
  assert.deepEqual(describeReach(reachFromStatus(ovpn)), {
    summary: "server routes: only 192.168.0.0/16 (no redirect-gateway)",
    routes: [],
    warnings: [{ label: "DNS unreachable", title: "DNS 8.8.8.8 not reachable through the tunnel" }],
  });
  // A long route list collapses to a count; the list comes back for expanding.
  const many = ["10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"];
  const big = describeReach(reachFromStatus({ state: "up", reaches: `only ${many.join(", ")}; no IPv6`, routes_source: "pushed", split_tunnel: true }));
  assert.equal(big.summary, "server routes: only 4 IPv4 networks; no IPv6 (no redirect-gateway)");
  assert.deepEqual(big.routes, many);
  // IPv6 part: no "only " prefix, and the "IPv6 internet" label is not counted as a network.
  const v6 = ["fd00:1::/64", "fd00:2::/64", "fd00:3::/64", "fd00:4::/64"];
  const big6 = describeReach(reachFromStatus({ state: "up", reaches: `only 10.0.0.0/8; IPv6 internet (2000::/3), ${v6.join(", ")}`, routes_source: "allowed-ips", split_tunnel: true }));
  assert.equal(big6.summary, "reaches only 10.0.0.0/8; IPv6 internet (2000::/3), 4 IPv6 networks");
  assert.deepEqual(big6.routes, v6);
  // Full tunnel without DNS: only the warning; the popup relies on the empty summary.
  assert.deepEqual(describeReach(reachFromStatus({ state: "up", reaches: "all IPv4; all IPv6", routes_source: "allowed-ips", no_dns: true })), {
    summary: "",
    routes: [],
    warnings: [{ label: "no DNS", title: "No DNS server: hostnames fail" }],
  });
  // A full tunnel with DNS: nothing to say.
  assert.equal(describeReach(reachFromStatus({ state: "up", reaches: "all IPv4; all IPv6", routes_source: "allowed-ips" })), null);
  assert.equal(reachFromStatus({ state: "down", no_dns: true }), undefined);
});

// #145: after a daemon restart the extension refetches every profile's
// credentials ("daemon_up"). A request made before the reply arrives must
// still go to the profile's proxy with the cached credentials, not fail
// closed ("no-credentials"); Firefox showed proxyConnectFailure for the first
// page load after `systemctl restart vpncelld`.
test("refetching credentials keeps the old ones until the new ones arrive", async () => {
  const st = base();
  const status = [
    { name: "work", state: "up", autostart: "on-use", socks_port: 700 },
    { name: "lab", state: "down", autostart: "manual", socks_port: 701 },
  ];
  const fresh = { host: "127.0.0.1", port: 700, username: "u2", password: "p2" };
  let release;
  const gate = new Promise((r) => (release = r));
  const asked = [];
  const done = applyStatus(st, status, true, async (name) => {
    asked.push(name);
    await gate;
    return name === "work" ? fresh : { ...fresh, port: 701 };
  });
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(asked, ["work"]);
  const [during, reason] = decideWithReason({ cookieStoreId: "firefox-container-1" }, st, now);
  assert.equal(reason, "proxied");
  assert.equal(during.username, "u");
  release();
  await done;
  assert.deepEqual(asked, ["work", "lab"]);
  const after = decide({ cookieStoreId: "firefox-container-1" }, st, now);
  assert.equal(after.username, "u2");
  assert.equal(after.password, "p2");
});

test("applyStatus fetches only missing or moved credentials unless asked", async () => {
  const st = base();
  const asked = [];
  const fetch = async (name) => {
    asked.push(name);
    return { host: "127.0.0.1", port: 702, username: "n", password: "n" };
  };
  await applyStatus(st, [
    { name: "work", state: "up", autostart: "on-use", socks_port: 700 },
    { name: "lab", state: "down", autostart: "manual", socks_port: 702 },
    { name: "new", state: "up", autostart: "on-use", socks_port: 702 },
  ], false, fetch);
  assert.deepEqual(asked, ["lab", "new"]);
  assert.equal(st.profiles.work.socks.username, "u");
  // A profile that is gone from the status is dropped.
  await applyStatus(st, [{ name: "work", state: "up", autostart: "on-use", socks_port: 700 }], false, fetch);
  assert.deepEqual(Object.keys(st.profiles), ["work"]);
});

test("a failed credentials fetch fails closed", async () => {
  const st = base();
  await applyStatus(st, [{ name: "work", state: "up", autostart: "on-use", socks_port: 700 }], true, async () => {
    throw new Error("native host disconnected");
  });
  assert.deepEqual(decideWithReason({ cookieStoreId: "firefox-container-1" }, st, now).slice(0, 2), [FAIL_CLOSED, "no-credentials"]);
});

// On Windows another process can bind the profile's 127.0.0.1 port while
// the distro is down. After "daemon_up" a mapped container must not use the
// cached port and credentials before the daemon has given them again: it
// fails closed until refresh() has fetched them (markUp).
test("Windows: daemon_up keeps mapped containers closed until credentials are refetched", async () => {
  const st = { ...base(), windows: true };
  onDaemonDown(st, now);
  assert.equal(st.profiles.work.socks, undefined);
  onDaemonUp(st);
  assert.equal(st.daemonUp, false);
  assert.deepEqual(decideWithReason({ cookieStoreId: "firefox-container-1" }, st, now).slice(0, 2), [FAIL_CLOSED_WINDOWS, "daemon-down"]);
  // The daemon could not take its port back: the fetch fails.
  await applyStatus(st, [{ name: "work", state: "up", autostart: "on-use", socks_port: 700 }], true, async () => {
    throw new Error("no SOCKS listener");
  });
  markUp(st);
  assert.deepEqual(decideWithReason({ cookieStoreId: "firefox-container-1" }, st, now).slice(0, 2), [FAIL_CLOSED_WINDOWS, "no-credentials"]);
});

test("Windows: daemon_up with the cached credentials still set never proxies them", () => {
  const st = { ...base(), windows: true };
  onDaemonUp(st);
  const [r] = decideWithReason({ cookieStoreId: "firefox-container-1" }, st, now);
  assert.deepEqual(r, FAIL_CLOSED_WINDOWS);
});

test("Linux: daemon_up keeps the cached credentials in use (#145)", () => {
  const st = base();
  onDaemonDown(st, now);
  assert.equal(st.profiles.work.socks.username, "u");
  onDaemonUp(st);
  assert.equal(st.daemonUp, true);
  assert.equal(decideWithReason({ cookieStoreId: "firefox-container-1" }, st, now)[1], "proxied");
});

test("login-needed fails closed with its own reason (OC7)", () => {
  const st = base();
  st.profiles.work = { state: "login-needed", autostart: "on-use", socks, login: { command: "vpncell login work" } };
  const [r, reason, profile] = decideWithReason({ cookieStoreId: "firefox-container-1" }, st, now);
  assert.deepEqual(r, FAIL_CLOSED);
  assert.equal(reason, "login-needed");
  assert.equal(profile, "work");
  // Back to up: proxied again.
  st.profiles.work.state = "up";
  assert.equal(decide({ cookieStoreId: "firefox-container-1" }, st, now).type, "socks");
});

test("login view from status and events (OC7)", async () => {
  const { loginFromStatus, loginReasonFromEvent, loginWhy } = await import("../build/decide.js");
  // The command is the daemon's, verbatim.
  assert.deepEqual(loginFromStatus({ name: "corp", state: "login-needed", login_command: "vpncell login corp" }), { command: "vpncell login corp", reason: undefined });
  // The event's reason survives the status refresh while login is needed.
  assert.deepEqual(loginFromStatus({ name: "corp", state: "login-needed", login_command: "vpncell login corp" }, { command: "x", reason: "expired" }), { command: "vpncell login corp", reason: "expired" });
  // Other states have no login view; a stale reason is dropped.
  assert.equal(loginFromStatus({ name: "corp", state: "up" }, { command: "x", reason: "expired" }), undefined);
  assert.equal(loginFromStatus({ name: "corp", state: "connecting" }), undefined);
  assert.equal(loginFromStatus(undefined), undefined);
  // No login_command (older daemon): the fixed command for a plain name; never for an odd one.
  assert.equal(loginFromStatus({ name: "corp", state: "login-needed" }).command, "vpncell login corp");
  assert.equal(loginFromStatus({ name: "a b; rm -rf /", state: "login-needed" }), undefined);
  const { loginCommandFor } = await import("../build/decide.js");
  assert.equal(loginCommandFor("corp-1.x"), "vpncell login corp-1.x");
  assert.equal(loginCommandFor("-rf"), undefined);
  assert.equal(loginCommandFor("a b"), undefined);
  assert.equal(loginCommandFor(undefined), undefined);
  assert.equal(loginReasonFromEvent({ state: "login-needed", reason: "cookie-rejected" }), "cookie-rejected");
  assert.equal(loginReasonFromEvent({ state: "up", reason: "expired" }), undefined);
  assert.equal(loginReasonFromEvent({ state: "login-needed" }), undefined);
  assert.match(loginWhy("expired"), /expired/);
  assert.match(loginWhy("cookie-rejected"), /ended/);
  assert.match(loginWhy("login-refused"), /refused/);
  assert.match(loginWhy("login-failed"), /did not work/);
  assert.match(loginWhy("login-used"), /one connection/);
  assert.match(loginWhy("no-login"), /needed/);
  assert.match(loginWhy(undefined), /needed/);
});
