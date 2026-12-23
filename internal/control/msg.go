package control

import (
	"encoding/json"
	"fmt"
)

// Version is the protocol version.
const Version = 1

// Request is the envelope of every client request. Only the fields of the
// given type are used.
type Request struct {
	Type    string `json:"type"`
	Version int    `json:"version,omitempty"`
	Profile string `json:"profile,omitempty"`
	Force   bool   `json:"force,omitempty"`
	Kill    bool   `json:"kill,omitempty"`

	Exec   *ExecRequest   `json:"exec,omitempty"`
	Import *ImportRequest `json:"import,omitempty"`
	// Login: OpenConnect interactive/sso login (DESIGN.md §4.5.8, §11), or
	// the typed password of an IKEv2 profile (§4.6.7). Without a cookie or
	// secret it asks for the login parameters.
	Login *LoginRequest `json:"login,omitempty"`
}

// LoginRequest carries what `openconnect --authenticate` printed. Cookie
// is a secret: it goes only from the client to the daemon.
type LoginRequest struct {
	Cookie      string `json:"cookie,omitempty"`
	ConnectURL  string `json:"connect_url,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Resolve     string `json:"resolve,omitempty"`
	// Secret is the password or one-time code a user typed (IKEv2).
	Secret string `json:"secret,omitempty"`
}

// LoginParams are the profile's login parameters (reply to a login
// request without a cookie); the user never chooses the gateway.
type LoginParams struct {
	Backend    string   `json:"backend,omitempty"` // "ikev2"; empty: openconnect
	Gateway    string   `json:"gateway"`
	Protocol   string   `json:"protocol"`
	ServerCert []string `json:"server_cert"`
	Usergroup  string   `json:"usergroup,omitempty"`
	User       string   `json:"user,omitempty"`
	Method     string   `json:"method"` // "interactive" | "sso"
	// Reuse: IKEv2, the secret is a password that is used for reconnects.
	Reuse bool `json:"reuse,omitempty"`
}

// TunnelSecret is the reply to tunnel_secret (root, only from the
// profile's own unit): what oc-exec passes to openconnect.
type TunnelSecret struct {
	Cookie     string `json:"cookie"`
	ConnectURL string `json:"connect_url"`
	Resolve    string `json:"resolve,omitempty"`
}

// ExecRequest starts a command in a profile. For non-TTY sessions the client
// attaches stdin, stdout and stderr (in that order) as descriptors.
type ExecRequest struct {
	Argv    []string `json:"argv"`
	Env     []string `json:"env"`
	Cwd     string   `json:"cwd"`
	TTY     bool     `json:"tty"`
	Term    string   `json:"term,omitempty"`
	Rows    uint16   `json:"rows,omitempty"`
	Cols    uint16   `json:"cols,omitempty"`
	Umask   int      `json:"umask"`
	IsShell bool     `json:"is_shell,omitempty"`
}

// ImportRequest carries a config and the files it references.
type ImportRequest struct {
	Name      string            `json:"name"`
	Kind      string            `json:"kind"` // "wireguard" | "openvpn" | "openconnect" | "ikev2"
	Config    string            `json:"config"`
	Files     map[string]string `json:"files,omitempty"`     // referenced path -> content
	AuthFile  string            `json:"auth_file,omitempty"` // content of a user/pass file
	Replace   bool              `json:"replace,omitempty"`
	Users     []string          `json:"users,omitempty"`
	Groups    []string          `json:"groups,omitempty"`
	Autostart string            `json:"autostart,omitempty"`
	// DefaultUser is allowed on a new profile when Users and Groups are
	// empty ($SUDO_USER). A replaced profile keeps its [access] instead.
	DefaultUser string `json:"default_user,omitempty"`
	// OpenConnect settings (Kind "openconnect"; DESIGN.md §10.2).
	OpenConnect *OpenConnectImport `json:"openconnect,omitempty"`
}

// OpenConnectImport carries `vpncell import NAME --openconnect URL …`.
// Every field comes from a flag with a fixed meaning. Password is the
// content of --password-file (a secret, like AuthFile).
type OpenConnectImport struct {
	URL         string   `json:"url"`
	Protocol    string   `json:"protocol,omitempty"`
	ServerCert  []string `json:"server_cert,omitempty"`
	AllowHosts  []string `json:"allow_hosts,omitempty"`
	Usergroup   string   `json:"usergroup,omitempty"`
	User        string   `json:"user,omitempty"`
	Login       string   `json:"login,omitempty"`
	Password    string   `json:"password,omitempty"`
	HasPassword bool     `json:"has_password,omitempty"`
	// Cert and Key: contents of --cert (PEM or PKCS#12) and --key.
	Cert             []byte `json:"cert,omitempty"`
	Key              []byte `json:"key,omitempty"`
	NoDTLS           bool   `json:"no_dtls,omitempty"`
	ReconnectTimeout int    `json:"reconnect_timeout,omitempty"`
}

// Response is the envelope of every reply and event.
type Response struct {
	Type  string `json:"type"` // "ok", "error", "hello", "event", "started", "exit"
	Error *Error `json:"error,omitempty"`

	// hello
	ServerVersion int    `json:"server_version,omitempty"`
	UID           uint32 `json:"uid,omitempty"`
	Admin         bool   `json:"admin,omitempty"`

	Profiles []ProfileInfo     `json:"profiles,omitempty"`
	Status   []ProfileStatus   `json:"status,omitempty"`
	Socks    *SocksInfo        `json:"socks,omitempty"`
	Report   *ImportReport     `json:"report,omitempty"`
	Event    *Event            `json:"event,omitempty"`
	Message  string            `json:"message,omitempty"`
	Debug    map[string]uint64 `json:"debug,omitempty"`

	// session
	SessionID string `json:"session_id,omitempty"`
	// Chain: the new session's nesting chain, outermost first ("started").
	Chain []SessionRef `json:"chain,omitempty"`
	// Current: reply to "current".
	Current  *CurrentInfo `json:"current,omitempty"`
	ExitCode *int         `json:"exit_code,omitempty"`
	Signal   int          `json:"signal,omitempty"`

	// OpenConnect logins.
	Login  *LoginParams  `json:"login,omitempty"`
	Secret *TunnelSecret `json:"secret,omitempty"`
}

type Error struct {
	Code     string        `json:"code"`
	Message  string        `json:"message"`
	Sessions []SessionInfo `json:"sessions,omitempty"`
}

func (e *Error) Error() string { return e.Message }

// Error codes.
const (
	ErrBadRequest  = "bad_request"
	ErrDenied      = "permission_denied"
	ErrNotFound    = "not_found"
	ErrProfileDown = "profile_down"
	ErrBusy        = "sessions_active"
	ErrInternal    = "internal"
	ErrImport      = "import_rejected"
	ErrUnsupported = "unsupported"
	// ErrAlreadyUp: a login is in use (a cookie held or the tunnel
	// running); it is never replaced (DESIGN.md §4.5.8).
	ErrAlreadyUp = "already_up"
	// ErrLoginNeeded: the profile cannot come up until a user logs in.
	ErrLoginNeeded = "login_needed"
)

func Errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

type ProfileInfo struct {
	Name    string `json:"name"`
	Backend string `json:"backend"`
	State   string `json:"state"`
}

type ProfileStatus struct {
	Name          string `json:"name"`
	Backend       string `json:"backend"`
	State         string `json:"state"` // down, connecting, up, failed: <reason>
	Autostart     string `json:"autostart"`
	ExitIP        string `json:"exit_ip,omitempty"`
	LastHandshake int64  `json:"last_handshake,omitempty"` // unix seconds
	ConnectedAt   int64  `json:"connected_at,omitempty"`   // only in state "up"
	// TryingSince: not up, since when (unix seconds): when the connection
	// was lost, or when the profile was brought up if it never connected.
	TryingSince int64 `json:"trying_since,omitempty"`
	// Why the tunnel is not connected (OpenVPN; issue #14).
	Reason     string `json:"reason,omitempty"`      // code: no-reply, stalled-after-server-cert, tls-error, auth-failure, ping-restart, …
	ReasonText string `json:"reason_text,omitempty"` // one line for people
	Hint       string `json:"hint,omitempty"`        // what to check
	ReasonAt   int64  `json:"reason_at,omitempty"`   // unix seconds of the last failed attempt
	Retries    int    `json:"retries,omitempty"`     // failed attempts since the last connection
	Log        string `json:"log,omitempty"`         // command that shows the tunnel's log
	// What the profile reaches through its tunnel (issue #15).
	// routes_source "allowed-ips" (WireGuard): a hard limit. "pushed"
	// (OpenVPN): the routes the server pushed; advisory.
	Reaches         string   `json:"reaches,omitempty"` // e.g. "only 172.30.0.0/16; no IPv6"
	Routes          []string `json:"routes,omitempty"`
	RoutesSource    string   `json:"routes_source,omitempty"`
	RedirectGateway bool     `json:"redirect_gateway,omitempty"`
	SplitTunnel     bool     `json:"split_tunnel,omitempty"` // not every IPv4 address is reachable
	// OpenConnect: routes the gateway excludes from the tunnel, and its
	// split DNS domains (reported only).
	ExcludedRoutes []string `json:"excluded_routes,omitempty"`
	SplitDNS       []string `json:"split_dns,omitempty"`
	NoDNS          bool     `json:"no_dns,omitempty"` // no DNS servers: hostnames fail
	// DNS servers outside the reachable networks (lookups to them fail).
	DNSUnreachable []string      `json:"dns_unreachable,omitempty"`
	RxBytes        uint64        `json:"rx_bytes"`
	TxBytes        uint64        `json:"tx_bytes"`
	SocksPort      int           `json:"socks_port"`
	Interface      string        `json:"interface,omitempty"`
	Addresses      []string      `json:"addresses,omitempty"`
	DNS            []string      `json:"dns,omitempty"`
	Sessions       []SessionInfo `json:"sessions"`
	// Connections outside vpncell that use the same client identity
	// (issue #19); not while the profile is down.
	Warnings []string `json:"warnings,omitempty"`
	// OpenConnect (DESIGN.md §4.5.5, §11): when the login expires (unix
	// seconds), who logged in (interactive/sso), and the command that logs
	// in while one is needed.
	LoginExpires int64  `json:"login_expires,omitempty"`
	LoginUser    string `json:"login_user,omitempty"`
	LoginCommand string `json:"login_command,omitempty"`
}

type SessionInfo struct {
	ID      string   `json:"id"`
	Profile string   `json:"profile"`
	UID     uint32   `json:"uid"`
	PID     int      `json:"pid"`
	Command []string `json:"command"`
	Started int64    `json:"started"`
	Scope   string   `json:"scope,omitempty"`
	// Parent is the session the starting command ran in (nested sessions;
	// issue #12). Empty: started from outside any session.
	Parent string `json:"parent,omitempty"`
	// Current marks the caller's own session; Outer an outer session of
	// it (status, issue #12).
	Current bool `json:"current,omitempty"`
	Outer   bool `json:"outer,omitempty"`
}

// SessionRef names one session of a nesting chain.
type SessionRef struct {
	ID      string `json:"id"`
	Profile string `json:"profile"`
}

// CurrentInfo answers "where am I?" (`vpncell current`, issue #12). The
// daemon finds the caller's session from its cgroup and its network from
// its network namespace (SO_PEERCRED pid); environment variables are not
// trusted.
type CurrentInfo struct {
	// Session is the caller's session; nil outside any session.
	Session *SessionInfo `json:"session,omitempty"`
	// Chain lists the sessions from the outermost to the caller's own.
	Chain []SessionRef `json:"chain,omitempty"`
	// Network is the profile whose namespace the caller is in, "host",
	// or "unknown" (another namespace).
	Network string `json:"network"`
	// State is the state of that profile (empty for host/unknown).
	State string `json:"state,omitempty"`
}

type SocksInfo struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type ImportReport struct {
	Profile  string   `json:"profile"`
	Kept     []string `json:"kept"`
	Stripped []string `json:"stripped"`
	Warnings []string `json:"warnings,omitempty"`
	// With --replace (issue #16): settings taken over from the old profile,
	// e.g. `autostart = "boot"`, `[access]`; and old secret files that the
	// new config does not use and were deleted.
	KeptSettings []string `json:"kept_settings,omitempty"`
	RemovedFiles []string `json:"removed_files,omitempty"`
	// Access of the written profile.
	Users  []string `json:"users,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

type Event struct {
	Kind    string `json:"kind"` // profile_changed, credentials_changed
	Profile string `json:"profile"`
	State   string `json:"state,omitempty"`
	// Reason with state "login-needed": no-login, cookie-rejected, expired.
	Reason string `json:"reason,omitempty"`
}

// Session messages exchanged between client and session helper after
// "started".
type SessionMsg struct {
	Type   string `json:"type"` // "signal", "exit", "started"
	Signal int    `json:"signal,omitempty"`
	Code   *int   `json:"code,omitempty"`
}

// Decode helper.
func Decode(raw json.RawMessage, v any) error { return json.Unmarshal(raw, v) }
