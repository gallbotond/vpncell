import { test } from "node:test";
import assert from "node:assert/strict";
import { decide, decideWithReason, FAIL_CLOSED, DIRECT, isLoopbackHost, applyStatus } from "../build/decide.js";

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
