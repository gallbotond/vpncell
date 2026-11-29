package openconnect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/gallbotond/vpncell/internal/brand"
)

// Phases of oc-state.json (DESIGN.md §4.5.4).
const (
	PhaseStarting     = "starting"
	PhaseConnected    = "connected"
	PhaseReconnecting = "reconnecting"
	PhaseDisconnected = "disconnected"
	PhaseFailed       = "failed"
)

// State is /run/vpncell/profiles/<p>/oc-state.json, written by oc-exec and
// oc-hook (inside the unit), read by the daemon. It holds no secrets.
type State struct {
	Phase string `json:"phase"`
	// Error is set only with PhaseFailed.
	Error string `json:"error,omitempty"`
	// At is when the phase was written (unix seconds).
	At int64 `json:"at"`
	// ConnectedAt is set by the hook's first connect since "starting".
	ConnectedAt int64 `json:"connected_at,omitempty"`
	// LoginExpires: now + X-CSTP-Session-Timeout-Remaining (absent when
	// the gateway sends 0 or none).
	LoginExpires int64 `json:"login_expires,omitempty"`
	// Reason and Exit: how oc-exec's last run ended (DESIGN.md §4.5.6),
	// written by oc-exec when it exits; Reason "hook" is written by the
	// hook. With PhaseFailed the failure is not retried until the next
	// start or `vpncell down`.
	Reason string `json:"reason,omitempty"`
	Exit   int    `json:"exit,omitempty"`
}

func runDir(p string) string { return brand.ProfileRunDir(p) }

// StatePath is oc-state.json of profile p.
func StatePath(p string) string { return filepath.Join(runDir(p), "oc-state.json") }

// PushedPath is pushed.json (same format as OpenVPN's).
func PushedPath(p string) string { return filepath.Join(runDir(p), "pushed.json") }

// UnitName is the profile's systemd unit.
func UnitName(p string) string { return brand.OpenConnectUnit + p + ".service" }

// ReadState returns the profile's oc-state.json; ok is false if it is
// missing or unreadable.
func ReadState(p string) (State, bool) {
	var s State
	data, err := os.ReadFile(StatePath(p))
	if err != nil || json.Unmarshal(data, &s) != nil {
		return State{}, false
	}
	return s, true
}

// WriteState replaces oc-state.json atomically (mode 0600).
func WriteState(p string, s State) error {
	if s.At == 0 {
		s.At = time.Now().Unix()
	}
	data, _ := json.Marshal(s)
	if err := os.MkdirAll(runDir(p), 0o755); err != nil {
		return err
	}
	tmp := StatePath(p) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, StatePath(p))
}

// RemoveState deletes oc-state.json (vpncell down; DESIGN.md §4.5.7).
func RemoveState(p string) { os.Remove(StatePath(p)) }
