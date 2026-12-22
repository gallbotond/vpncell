// Package backend defines the interface every VPN type implements. A backend
// only has to produce "a configured tunnel interface inside the profile
// namespace plus a status". DNS files, nftables and SOCKS are handled by the
// daemon around it.
package backend

import (
	"context"
	"net/netip"
	"time"

	"github.com/gallbotond/vpncell/internal/profile"
)

// Status is what a backend reports about a running tunnel.
type Status struct {
	State         string // "up", "connecting", "failed: <reason>"
	LastHandshake time.Time
	ConnectedAt   time.Time
	// Endpoints: the server addresses the tunnel sends to (WireGuard: the
	// peers' current endpoints). Empty when the backend does not report them.
	Endpoints    []netip.AddrPort
	RxBytes      uint64
	TxBytes      uint64
	Addresses    []netip.Prefix
	PushedDNS    []netip.Addr
	PushedSearch []string
	Present      bool // the tunnel interface exists in the namespace
	// Terminal: the tunnel failed in a way that is not retried until the
	// next `vpncell up` (OpenConnect: a hook failure, a refused login, a
	// pin mismatch; DESIGN.md §4.5.3). The supervisor leaves it alone.
	Terminal bool

	// Why the tunnel is not (or was not) connected (issue #14). Set by
	// backends that know; empty otherwise.
	Reason     string    // short code, e.g. "no-reply", "auth-failure"
	ReasonText string    // one line for people, e.g. "no reply from the server"
	Hint       string    // what to check
	ReasonAt   time.Time // when the last attempt failed
	Retries    int       // failed attempts since the last successful connection
	// LostAt is when a connected tunnel lost its connection (zero if it
	// has not connected since it was started).
	LostAt time.Time
	// LogHint is a command that shows the tunnel's log.
	LogHint string
	// LoginExpires: OpenConnect, when the gateway ends the login (zero:
	// unknown or never).
	LoginExpires time.Time

	// What the tunnel carries (issue #15). WireGuard: the peers'
	// AllowedIPs, a hard limit (RoutesSource "allowed-ips"). OpenVPN: the
	// routes the server pushed plus the tunnel subnet, and whether it
	// pushed redirect-gateway (RoutesSource "pushed"); advisory, since
	// vpncell sends everything into the tunnel and only the server knows
	// what it forwards. Empty RoutesSource: unknown.
	Routes          []netip.Prefix
	RoutesSource    string
	RedirectGateway bool
	// ExcludedRoutes: OpenConnect's split exclude routes (the gateway does
	// not carry them; vpncell still sends them into the tunnel, so they
	// fail). SplitDNS: domains the gateway wants resolved through it.
	ExcludedRoutes []netip.Prefix
	SplitDNS       []string
}

const (
	StateDown       = "down"
	StateConnecting = "connecting"
	StateUp         = "up"
	// StateLoginNeeded: an OpenConnect interactive/sso profile that cannot
	// come up until a user logs in (DESIGN.md §4.5.5). Fail closed.
	StateLoginNeeded = "login-needed"
)

// Backend is one VPN implementation.
type Backend interface {
	// Up creates the tunnel, moves it into the profile namespace and
	// configures it there. The namespace already exists.
	Up(ctx context.Context, p *profile.Profile, ifname string) error
	// Down removes the tunnel.
	Down(ctx context.Context, p *profile.Profile, ifname string) error
	// Adopt reports whether a tunnel left by a previous daemon is present and
	// usable.
	Adopt(ctx context.Context, p *profile.Profile, ifname string) (bool, error)
	// Status reports the current state.
	Status(ctx context.Context, p *profile.Profile, ifname string) (Status, error)
	// OnHostNetworkChange is called after a host network change or resume.
	OnHostNetworkChange(ctx context.Context, p *profile.Profile, ifname string)
	// IfPrefix is the interface name prefix (followed by a small index).
	IfPrefix() string
}
