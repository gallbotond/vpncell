// The proxy decision for one request. Pure, so it can be unit-tested; the
// background page calls it from proxy.onRequest with its in-memory cache.
import {
  DAEMON_GRACE_MS,
  DAEMON_GRACE_MS_WINDOWS,
  FAIL_CLOSED_HOST,
  FAIL_CLOSED_HOST_WINDOWS,
  FAIL_CLOSED_PORT,
} from "./constants.js";

export interface SocksDetails {
  host: string;
  port: number;
  username: string;
  password: string;
}

export interface ProfileView {
  state: string; // down | connecting | up | login-needed | failed: ...
  autostart: string; // boot | on-use | manual
  socks?: SocksDetails;
  exitIP?: string;
  problem?: TunnelProblem;
  reach?: ReachView;
  login?: LoginView;
}

// Profiles whose login a user runs, in state "login-needed": OpenConnect
// interactive/sso (DESIGN.md §4.5.5, §11, OC7) and typed IKEv2 logins (§4.6.7): the command that logs in, from `status` login_command,
// and why, from the profile_changed event's reason (no-login,
// cookie-rejected, expired, login-refused, login-failed, login-used; `status`
// does not carry it).
export const LOGIN_NEEDED = "login-needed";

export interface LoginView {
  command: string; // e.g. "vpncell login work"
  reason?: string;
}

// A profile name the daemon accepts is safe to show in a command; anything
// else is not made into one.
const SAFE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

// The command for a profile name, only for a plain name.
export function loginCommandFor(name: unknown): string | undefined {
  return typeof name === "string" && SAFE_NAME.test(name) ? `vpncell login ${name}` : undefined;
}

// The login view for a status entry; `old` is the profile's previous view,
// whose event reason is kept while the state stays login-needed.
export function loginFromStatus(s: any, old?: LoginView): LoginView | undefined {
  if (!s || s.state !== LOGIN_NEEDED) return undefined;
  let command = typeof s.login_command === "string" ? s.login_command.trim() : "";
  // An older or odd daemon: the command is fixed by the design.
  if (!command) command = loginCommandFor(s.name) ?? "";
  if (!command) return undefined;
  return { command, reason: old?.reason };
}

// The reason from a profile_changed event, kept for the popup.
export function loginReasonFromEvent(ev: { state?: string; reason?: string }): string | undefined {
  return ev.state === LOGIN_NEEDED && typeof ev.reason === "string" && ev.reason ? ev.reason : undefined;
}

// One line saying why a login is needed.
export function loginWhy(reason: string | undefined): string {
  switch (reason) {
    case "expired":
      return "The login has expired.";
    case "cookie-rejected":
      return "The gateway ended the login.";
    case "login-refused":
      return "The gateway refused the login.";
    case "login-failed":
      return "The login did not work; the status of the profile says why.";
    case "login-used":
      return "The tunnel ended, and the login was good for one connection only.";
    default:
      return "A login is needed before this profile can connect.";
  }
}

// What a profile reaches through its tunnel (issue #15).
export interface ReachView {
  text: string; // e.g. "only 172.30.0.0/16; no IPv6"
  source: string; // "allowed-ips" (WireGuard, hard limit) | "pushed" (OpenVPN)
  split: boolean;
  redirectGateway: boolean;
  noDNS: boolean;
  dnsUnreachable: string[];
}

export function reachFromStatus(s: any): ReachView | undefined {
  if (!s || s.state === "down") return undefined;
  const v: ReachView = {
    text: typeof s.reaches === "string" ? s.reaches : "",
    source: typeof s.routes_source === "string" ? s.routes_source : "",
    split: s.split_tunnel === true,
    redirectGateway: s.redirect_gateway === true,
    noDNS: s.no_dns === true,
    dnsUnreachable: Array.isArray(s.dns_unreachable) ? s.dns_unreachable.filter((x: unknown) => typeof x === "string") : [],
  };
  if (!v.text && !v.noDNS) return undefined;
  return v;
}

// Short notes for the popup: only what limits the profile. A full tunnel
// with DNS gives nothing.
// `summary` is one short line; a long route list is replaced by a count and
// returned in `routes` for an expandable list. `warnings` become chips.
export interface ReachSummary {
  summary: string;
  routes: string[];
  warnings: { label: string; title: string }[];
}

const MAX_INLINE_ROUTES = 3;
const CIDR = /^[0-9a-f.:]+\/\d+$/i; // not labels such as "IPv6 internet (2000::/3)"

export function describeReach(r: ReachView | undefined): ReachSummary | null {
  if (!r) return null;
  let summary = "";
  const routes: string[] = [];
  if (r.split && r.text) {
    // Daemon text: "<IPv4 part>; <IPv6 part>", e.g. "only 10.0.0.0/8, ...; no IPv6".
    const parts = r.text.split("; ").map((part, i) => {
      const items = part.replace(/^only /, "").split(", ");
      const cidrs = items.filter((x) => CIDR.test(x));
      if (cidrs.length <= MAX_INLINE_ROUTES) return part;
      routes.push(...cidrs);
      const kept = [...items.filter((x) => !CIDR.test(x)), `${cidrs.length} ${i === 0 ? "IPv4" : "IPv6"} networks`];
      return `${part.startsWith("only ") ? "only " : ""}${kept.join(", ")}`;
    });
    summary = r.source === "pushed" ? `server routes: ${parts.join("; ")} (no redirect-gateway)` : `reaches ${parts.join("; ")}`;
  }
  const warnings: ReachSummary["warnings"] = [];
  if (r.noDNS) warnings.push({ label: "no DNS", title: "No DNS server: hostnames fail" });
  else if (r.dnsUnreachable.length > 0) warnings.push({ label: "DNS unreachable", title: `DNS ${r.dnsUnreachable.join(", ")} not reachable through the tunnel` });
  if (!summary && warnings.length === 0) return null;
  return { summary, routes, warnings };
}

// Why a tunnel is not connected, from `status` (daemon fields reason,
// reason_text, hint, retries, reason_at, log; issue #14).
export interface TunnelProblem {
  reason: string;
  text: string;
  hint?: string;
  retries?: number;
  at?: number; // unix seconds
  log?: string;
}

export function problemFromStatus(s: any): TunnelProblem | undefined {
  if (!s || typeof s.reason !== "string" || s.reason === "" || s.state === "up") return undefined;
  return {
    reason: s.reason,
    text: typeof s.reason_text === "string" && s.reason_text ? s.reason_text : s.reason,
    hint: typeof s.hint === "string" && s.hint ? s.hint : undefined,
    retries: typeof s.retries === "number" ? s.retries : undefined,
    at: typeof s.reason_at === "number" ? s.reason_at : undefined,
    log: typeof s.log === "string" && s.log ? s.log : undefined,
  };
}

// One line for the popup, e.g. "no reply from the server (3 failed
// attempts)", and the longer hint with the log command.
export function describeProblem(p: TunnelProblem | undefined): { summary: string; detail: string } | null {
  if (!p) return null;
  let summary = p.text;
  if (p.retries && p.retries > 0) summary += ` (${p.retries} failed attempt${p.retries === 1 ? "" : "s"})`;
  const detail = [p.hint, p.log ? `Log: ${p.log}` : ""].filter(Boolean).join(". ");
  return { summary, detail };
}

export interface State {
  ready: boolean;
  mapping: Record<string, string>; // cookieStoreId -> profile
  profiles: Record<string, ProfileView>;
  daemonUp: boolean;
  daemonDownSince: number; // ms epoch, 0 if up
  // Running on Windows: no grace period and another fail-closed target
  // (constants.ts). Unset means Linux or macOS.
  windows?: boolean;
}

/** Windows Firefox, from the values of navigator.platform and
 * navigator.userAgent (both available synchronously: the proxy listener must
 * never run with the wrong fail-closed target, and browser.runtime.
 * getPlatformInfo() is asynchronous). */
export function isWindowsPlatform(platform: string, userAgent: string): boolean {
  return /^win/i.test(platform) || /\bWindows\b/.test(userAgent);
}

/**
 * Updates the cached profiles from a `status` reply. Credentials are fetched
 * (fetchSocks) for profiles that have none, whose port moved, or all of them
 * when refetch is set (after "daemon_up" or "credentials_changed"). Until a
 * fetch returns, the old credentials stay in use: replacing them only when
 * the new ones arrive means a request made meanwhile is never failed closed
 * for "no credentials" (#145). The old ones are still right after a daemon
 * restart; when they are not (after a reboot), the proxy refuses them,
 * which also fails closed. A failed fetch removes the credentials.
 */
export async function applyStatus(
  st: State,
  status: any[],
  refetch: boolean,
  fetchSocks: (profile: string) => Promise<SocksDetails>,
): Promise<void> {
  const seen = new Set<string>();
  for (const s of status) {
    seen.add(s.name);
    const old = st.profiles[s.name];
    const v: ProfileView = { state: s.state, autostart: s.autostart, exitIP: s.exit_ip || undefined, socks: old?.socks, problem: problemFromStatus(s), reach: reachFromStatus(s), login: loginFromStatus(s, old?.login) };
    st.profiles[s.name] = v;
    if (refetch || !v.socks || v.socks.port !== s.socks_port) {
      try {
        const c = await fetchSocks(s.name);
        v.socks = { host: c.host, port: c.port, username: c.username, password: c.password };
      } catch {
        v.socks = undefined;
      }
    }
  }
  for (const name of Object.keys(st.profiles)) if (!seen.has(name)) delete st.profiles[name];
}

/**
 * What a "daemon_up" event changes. On Linux and macOS the daemon counts as
 * up at once, and the cached credentials stay in use while refresh() fetches
 * them again (#145): the SOCKS ports (700-799) are root-only and stay bound
 * in systemd's fd store across a restart, so nobody else holds them.
 *
 * On Windows any process can bind 127.0.0.1:<port> while the distro is down
 * (DESIGN.md §17.4), and the daemon then fails to listen there. Sending a
 * mapped container to the cached port would give that process the requests
 * and the profile's SOCKS credentials. So the cached credentials are dropped,
 * and the daemon counts as up only when refresh() has fetched new ones
 * (markUp); until then a mapped container fails closed.
 */
export function onDaemonUp(st: State): void {
  if (st.windows) {
    forgetCredentials(st);
    return;
  }
  markUp(st);
}

/** Called when the daemon or the native host goes away. On Windows the
 * cached credentials are dropped (see onDaemonUp). */
export function onDaemonDown(st: State, now: number): void {
  if (st.daemonUp || st.daemonDownSince === 0) {
    st.daemonUp = false;
    st.daemonDownSince = now;
  }
  if (st.windows) forgetCredentials(st);
}

export function markUp(st: State): void {
  st.daemonUp = true;
  st.daemonDownSince = 0;
}

function forgetCredentials(st: State): void {
  for (const p of Object.values(st.profiles)) p.socks = undefined;
}

export type ProxyResult =
  | { type: "direct" }
  | {
      type: "socks";
      host: string;
      port: number;
      username: string;
      password: string;
      proxyDNS: true;
      failoverTimeout?: number;
    };

export const DIRECT: ProxyResult = { type: "direct" };

export const FAIL_CLOSED: ProxyResult = {
  type: "socks",
  host: FAIL_CLOSED_HOST,
  port: FAIL_CLOSED_PORT,
  username: "-",
  password: "-",
  proxyDNS: true,
};

/** The fail-closed proxy of Windows (see FAIL_CLOSED_HOST_WINDOWS). */
export const FAIL_CLOSED_WINDOWS: ProxyResult = { ...FAIL_CLOSED, host: FAIL_CLOSED_HOST_WINDOWS };

export function failClosedFor(st: State): ProxyResult {
  return st.windows ? FAIL_CLOSED_WINDOWS : FAIL_CLOSED;
}

export function graceMsFor(st: State): number {
  return st.windows ? DAEMON_GRACE_MS_WINDOWS : DAEMON_GRACE_MS;
}

/** What proxy.onRequest returns: one proxy, or an array of failovers. */
export type ProxyAnswer = ProxyResult | (ProxyResult | null)[];

/** Ends a SOCKS answer with `null`. Without it Firefox fails a request over to
 * the browser-defined proxy when the first one is unreachable (MDN,
 * proxy.onRequest): a system proxy, a PAC file or a manual proxy, for
 * example a corporate proxy. A mapped container whose profile fails must
 * fail, not leave through that proxy outside the VPN (DESIGN.md §17.10;
 * found by test/winbrowser, TestWinSystemProxyFallback). */
export function noFailover(r: ProxyResult): ProxyAnswer {
  return r.type === "socks" ? [r, null] : r;
}

export interface RequestView {
  cookieStoreId?: string;
  incognito?: boolean;
}

/** Only Multi-Account Containers can be mapped. */
export function isMappableContainer(id: string | undefined): boolean {
  return !!id && id.startsWith("firefox-container-");
}

export type Reason = "direct" | "proxied" | "not-ready" | "unknown-profile" | "daemon-down" | "no-credentials" | "profile-down" | "login-needed";

export function decideWithReason(req: RequestView, st: State, now: number): [ProxyResult, Reason, string?] {
  // Private windows and default tabs always connect directly.
  if (req.incognito) return [DIRECT, "direct"];
  const id = req.cookieStoreId;
  if (!isMappableContainer(id)) return [DIRECT, "direct"];
  const profile = st.mapping[id!];
  if (!profile) return [DIRECT, "direct"];
  // From here on the container is mapped: never direct.
  const closed = failClosedFor(st);
  if (!st.ready) return [closed, "not-ready", profile];
  const p = st.profiles[profile];
  if (!p) return [closed, "unknown-profile", profile];
  const grace = graceMsFor(st);
  if (!st.daemonUp && (grace === 0 || now - st.daemonDownSince > grace)) return [closed, "daemon-down", profile];
  if (!p.socks) return [closed, "no-credentials", profile];
  // OpenConnect: nothing can connect until the user logs in (the namespace
  // has no tunnel, so the proxy would only fail). Fail closed here, so the
  // badge and popup say what to do.
  if (p.state === LOGIN_NEEDED) return [closed, "login-needed", profile];
  if (p.state === "down" && p.autostart === "manual") return [closed, "profile-down", profile];
  return [
    {
      type: "socks",
      host: p.socks.host,
      port: p.socks.port,
      username: p.socks.username,
      password: p.socks.password,
      proxyDNS: true,
      failoverTimeout: 1,
    },
    "proxied",
    profile,
  ];
}

export function decide(req: RequestView, st: State, now: number): ProxyResult {
  return decideWithReason(req, st, now)[0];
}

/** Hosts that Firefox never sends through a proxy (allow_hijacking_localhost
 * is false by default). Requests to them from mapped containers are
 * cancelled, so a container never reaches the host's loopback. */
export function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  if (/^127\.\d+\.\d+\.\d+$/.test(h)) return true;
  if (h === "0.0.0.0" || h === "::" || h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
  if (/^::ffff:127\./.test(h)) return true;
  // Decimal/hex/octal IPv4 forms of 127.x are normalised by Firefox's URL
  // parser before the request reaches the extension.
  return false;
}
