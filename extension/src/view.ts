// Pure helpers for the popup's layout and the toolbar badge, so they can be
// unit-tested.
import { decideWithReason, LOGIN_NEEDED, RequestView, State } from "./decide.js";

// The exit IP shows under the state pill, not in a column of its own (issue
// #36): the daemon probes it only when the profile sets [status]
// exit_ip_url, so for most profiles there is none. `title` explains that on
// the pill of a connected profile without one.
export function exitIPView(p: { state: string; exitIP?: string } | undefined): { text: string; title: string } | null {
  if (!p) return null;
  if (p.exitIP) return { text: `exit IP ${p.exitIP}`, title: "Exit IP, probed through the tunnel ([status] exit_ip_url)" };
  if (p.state === "up") return { text: "", title: "No exit IP shown: set [status] exit_ip_url in the profile to probe it" };
  return null;
}

export interface Badge {
  text: string; // "" = no badge
  color: string;
  title: string; // "" = the default title
}

export const BADGE_UP = "#1d7d22";
export const BADGE_WAIT = "#b26a00";
export const BADGE_DOWN = "#6e6e6e";
export const BADGE_BLOCKED = "#d70022";
export const BADGE_LOGIN = "#0060df"; // a login is needed: act, not a failure

// Why a mapped tab cannot connect, in a few words.
export function blockedReason(reason: string, command?: string): string {
  switch (reason) {
    case "login-needed":
      return command ? `login needed, run: ${command}` : "login needed";
    case "daemon-down":
      return "vpncelld is not reachable";
    case "unknown-profile":
      return "profile unknown or not allowed";
    case "profile-down":
      return "profile is down";
    case "no-credentials":
      return "no proxy credentials";
    case "not-ready":
      return "starting";
  }
  return reason;
}

// The toolbar badge for one tab (issue #37), from its container's mapping:
// direct tabs get none; a mapped tab gets the profile's initial, green when
// the tunnel is up, amber while connecting, grey when down (it comes up on
// use), a blue "!" when a login is needed (the title has the command, OC7),
// and a red "!" when the tab is blocked (fail closed).
export function badgeFor(req: RequestView, st: State, now: number): Badge {
  const [, reason, profile] = decideWithReason(req, st, now);
  if (reason === "direct" || !profile) return { text: "", color: BADGE_DOWN, title: "" };
  if (reason === "login-needed") {
    const cmd = st.profiles[profile]?.login?.command;
    return { text: "!", color: BADGE_LOGIN, title: `${profile}: ${blockedReason(reason, cmd)}` };
  }
  if (reason !== "proxied") return { text: "!", color: BADGE_BLOCKED, title: `${profile}: blocked (${blockedReason(reason)})` };
  const state = st.profiles[profile]?.state ?? "";
  const initial = profile.charAt(0).toUpperCase();
  if (state === "up") return { text: initial, color: BADGE_UP, title: `${profile}: up` };
  if (state.startsWith("connecting")) return { text: initial, color: BADGE_WAIT, title: `${profile}: connecting` };
  if (state === "down") return { text: initial, color: BADGE_DOWN, title: `${profile}: down (comes up when this tab connects)` };
  // failed: …: the tab cannot connect, and never goes direct.
  return { text: "!", color: BADGE_BLOCKED, title: `${profile}: ${state}` };
}

// Which containers use each profile (issue #34), in container order.
export function profileUsers(mapping: Record<string, string>, containers: { id: string; name: string }[]): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const c of containers) {
    const p = mapping[c.id];
    if (p) (out[p] ??= []).push(c.name);
  }
  return out;
}

// Profile cards: the ones containers use first, then the others; each group
// sorted by name.
export function profileOrder(names: string[], users: Record<string, string[]>): string[] {
  const used = names.filter((n) => users[n]?.length).sort();
  const rest = names.filter((n) => !users[n]?.length).sort();
  return [...used, ...rest];
}

// Container rows: the current tab's container first (issue #35), then the
// mapped ones, then the direct ones; otherwise in Firefox's order.
export function orderContainers<C extends { id: string }>(containers: C[], mapping: Record<string, string>, current?: string): C[] {
  const rank = (c: C) => (c.id === current ? 0 : mapping[c.id] ? 1 : 2);
  return [...containers].sort((a, b) => rank(a) - rank(b)); // stable
}

// The "this tab" line at the top of the popup (issue #35).
export function thisTab(
  tab: { cookieStoreId?: string; incognito?: boolean } | undefined,
  containers: { id: string; name: string }[],
  mapping: Record<string, string>,
): { kind: "direct"; text: string } | { kind: "container"; container: string; profile?: string } {
  if (!tab || tab.incognito) return { kind: "direct", text: "This private window connects directly" };
  const c = containers.find((x) => x.id === tab.cookieStoreId);
  if (!c) return { kind: "direct", text: "This tab connects directly (not in a container)" };
  return { kind: "container", container: c.name, profile: mapping[c.id] };
}

// A container icon (issue #39): Firefox's own SVG, used as a CSS mask over
// the container colour (the icons use context-fill, which an <img> in an
// extension page does not get). Only Firefox's icon URLs are used.
export function containerIcon(iconUrl: string | undefined, color: string | undefined): { mask: string; color: string } | null {
  if (!iconUrl || !/^resource:\/\/usercontext-content\/[a-z0-9_-]+\.svg$/.test(iconUrl)) return null;
  const c = color && /^#[0-9a-fA-F]{3,8}$/.test(color) ? color : "currentColor";
  return { mask: `url("${iconUrl}")`, color: c };
}

export const CONTAINERS_NOTE = "Only Multi-Account Containers can be mapped. Default tabs and private windows always connect directly.";

// The header bar (issue #40): a status dot and the daemon state. When the
// daemon is unreachable the message stays prominent: mapped containers are
// blocked, never direct.
export function headerView(daemonUp: boolean): { cls: "ok" | "bad"; text: string } {
  return daemonUp ? { cls: "ok", text: "vpncelld connected" } : { cls: "bad", text: "vpncelld not reachable — mapped containers are blocked" };
}

// The popup's pill: the state word, "login needed" for a profile that waits
// for a login (OC7), "blocked" when a mapped container cannot connect.
export function pillView(state: string, blocked: string | undefined): { cls: "up" | "down" | "connecting" | "login" | "bad"; text: string } {
  if (state === LOGIN_NEEDED) return { cls: "login", text: "login needed" };
  if (blocked) return { cls: "bad", text: "blocked" };
  const word = state.split(":")[0];
  const cls = word === "up" ? "up" : word === "down" ? "down" : word === "connecting" ? "connecting" : "bad";
  return { cls, text: word };
}
