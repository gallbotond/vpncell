package openconnect

import "strings"

// Reasons (DESIGN.md §4.5.6).
const (
	ReasonServerCert     = "server-cert"
	ReasonAuthFailure    = "auth-failure"
	ReasonLoginFailed    = "login-failed"
	ReasonLoginNeeded    = "login-needed"
	ReasonCookieRejected = "cookie-rejected"
	ReasonUnreachable    = "unreachable"
	ReasonServerEnded    = "server-ended"
	ReasonExpired        = "expired"
	ReasonLost           = "lost"
	ReasonHook           = "hook"
	ReasonProfile        = "profile"
)

// Unit exit codes (DESIGN.md §4.5.3; RestartPreventExitStatus=2 3 4 5).
const (
	ExitRetry       = 1 // transport failure or lost tunnel: systemd restarts the unit
	ExitLoginNeeded = 2
	ExitLogin       = 3 // login refused or not understood: never retried
	ExitServerCert  = 4
	ExitProfile     = 5
)

// Output lines of openconnect 9.12 (DESIGN.md §4.5.1, §4.5.6). They are
// not a stable API; OC3 pins them in tests against the lab server.
var (
	certMismatch = []string{"fingerprint(s) specified via --servercert match"}
	// "Login failed." and "401 Authentication failed": AnyConnect (ocserv).
	// "Invalid credentials; try again.": Fortinet, after its 405 (seen
	// against OpenConnect's fake FortiGate, OC8). The other protocols'
	// refusals (GlobalProtect: HTTP 512 and a new prompt) are not
	// positively known, so they end as login-failed, which is not retried
	// either.
	authFailed = []string{"Login failed.", "401 Authentication failed", "Invalid credentials; try again."}
	// Transport failures before the server answered.
	transport = []string{
		"Failed to open HTTPS connection",
		"Connection refused",
		"Connection timed out",
		"No route to host",
		"Network is unreachable",
		"getaddrinfo failed",
		"Failed to resolve",
		"Temporary failure in name resolution",
		"Name or service not known",
		// The connection was dropped before TLS was established ("SSL
		// negotiation with" alone does not mean the server answered).
		"SSL connection failure",
	}
	// Lines that show a TLS session with the gateway was established in
	// this attempt: after them, a failure may come from the server's forms
	// and is not retried. "Server certificate verify failed" is not one:
	// openconnect prints it for every gateway whose certificate is not
	// system-trusted, before it checks the pin, and the handshake can
	// still fail after it (a refused client certificate).
	serverAnswered = []string{
		"Connected to HTTPS on",
		"Got HTTP response",
		"XML POST enabled",
	}
	cookieRejected = []string{"Cookie was rejected by server", "Cookie is not acceptable"}
	serverEnded    = []string{"Session terminated by server"}
	lostTunnel     = []string{"CSTP reconnect failed", "Reconnect failed"}
)

func hasAny(line string, subs []string) bool {
	for _, s := range subs {
		if strings.Contains(line, s) {
			return true
		}
	}
	return false
}

// ClassifyLogin maps the stderr lines of a failed `openconnect
// --authenticate` to a reason and the unit's exit code. Only a transport
// failure before the server answered is retried (exit 1); unknown output
// is never retried (DESIGN.md §4.5.6), because a retry sends the password
// again and could lock the account.
func ClassifyLogin(lines []string) (reason string, code int) {
	answered, trans, auth := false, false, false
	for _, l := range lines {
		switch {
		case hasAny(l, certMismatch):
			return ReasonServerCert, ExitServerCert
		case hasAny(l, authFailed):
			auth = true
		}
		if hasAny(l, serverAnswered) {
			answered = true
		}
		if hasAny(l, transport) {
			trans = true
		}
	}
	switch {
	case auth:
		return ReasonAuthFailure, ExitLogin
	case trans && !answered:
		return ReasonUnreachable, ExitRetry
	default:
		return ReasonLoginFailed, ExitLogin
	}
}

// ClassifyTunnel returns the reason shown by the tunnel phase's output
// lines (the last one that matches), or "".
func ClassifyTunnel(lines []string) string {
	r := ""
	for _, l := range lines {
		switch {
		case hasAny(l, certMismatch):
			// Sticky: a pin mismatch on a reconnect ends in "reconnect
			// failed" lines, and must still not be retried (DESIGN.md
			// §4.5.6).
			return ReasonServerCert
		case hasAny(l, cookieRejected):
			r = ReasonLoginNeeded
		case hasAny(l, serverEnded):
			r = ReasonServerEnded
		case hasAny(l, lostTunnel):
			r = ReasonLost
		case hasAny(l, transport):
			if r == "" {
				r = ReasonUnreachable
			}
		}
	}
	return r
}

// TunnelExit maps the end of the tunnel openconnect to the unit's exit code
// (DESIGN.md §4.5.3 step 4). code is openconnect's exit status (-1 if it
// was killed by a signal), reason ClassifyTunnel's result, connected
// whether the hook reported a connection in this run, and automatic
// whether the login is password-file/certificate (the unit logs in by
// itself).
func TunnelExit(code int, reason string, connected, automatic bool) int {
	switch {
	case reason == ReasonServerCert:
		return ExitServerCert
	case code < 0:
		return ExitRetry
	case code == 2 && automatic && connected:
		return ExitRetry // the session expired: log in again
	case code == 2 && automatic:
		return ExitLogin // a cookie the unit just got was refused
	case code == 2:
		return ExitLoginNeeded
	case code == 0 || code == 1:
		return code
	default:
		// Unknown exit codes: the tunnel phase uses only the cookie, so a
		// retry cannot lock an account (DESIGN.md §4.5.6).
		return ExitRetry
	}
}
