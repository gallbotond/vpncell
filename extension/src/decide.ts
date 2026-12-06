// The proxy decision for one request. Pure, so it can be unit-tested; the
// background page calls it from proxy.onRequest with its in-memory cache.
import { DAEMON_GRACE_MS, FAIL_CLOSED_PORT } from "./constants.js";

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

// OpenConnect interactive/sso profiles in state "login-needed" (DESIGN.md
// §4.5.5, §11, OC7): the command that logs in, from `status` login_command,
// and why, from the profile_changed event's reason (no-login,
// cookie-rejected, expired; `status` does not carry it).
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
  host: "127.0.0.1",
  port: FAIL_CLOSED_PORT,
  username: "-",
  password: "-",
  proxyDNS: true,
};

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
  if (!st.ready) return [FAIL_CLOSED, "not-ready", profile];
  const p = st.profiles[profile];
  if (!p) return [FAIL_CLOSED, "unknown-profile", profile];
  if (!st.daemonUp && now - st.daemonDownSince > DAEMON_GRACE_MS) return [FAIL_CLOSED, "daemon-down", profile];
  if (!p.socks) return [FAIL_CLOSED, "no-credentials", profile];
  // OpenConnect: nothing can connect until the user logs in (the namespace
  // has no tunnel, so the proxy would only fail). Fail closed here, so the
  // badge and popup say what to do.
  if (p.state === LOGIN_NEEDED) return [FAIL_CLOSED, "login-needed", profile];
  if (p.state === "down" && p.autostart === "manual") return [FAIL_CLOSED, "profile-down", profile];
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
