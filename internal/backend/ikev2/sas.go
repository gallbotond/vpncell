package ikev2

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/strongswan/govici/vici"
)

// SA is one IKE_SA from vici's list-sas, with its CHILD_SAs.
type SA struct {
	Name  string
	State string // CONNECTING, ESTABLISHED, REKEYING, DELETING…
	// UniqueID is charon's number for the IKE_SA. SPI is the initiator's
	// SPI: a rekey changes it.
	UniqueID, SPI string
	// Active are the tasks whose request waits for the gateway's answer.
	Active     []string
	LocalVIPs  []netip.Addr
	RemoteHost string
	RemotePort int
	// Established is how many seconds the IKE_SA has been up.
	Established int64
	Children    []ChildSA
}

// ChildSA is one CHILD_SA of an SA.
type ChildSA struct {
	Name      string
	State     string // INSTALLED, REKEYING, …
	Encap     bool   // ESP in UDP (NAT-T)
	BytesIn   uint64
	BytesOut  uint64
	IfIDIn    uint32
	IfIDOut   uint32
	RemoteTS  []netip.Prefix
	LocalTS   []netip.Prefix
	UniqueID  string
	PacketsIn uint64
}

// Established reports whether the IKE_SA is established.
func (s SA) IsEstablished() bool { return s.State == "ESTABLISHED" }

// Installed returns the first INSTALLED CHILD_SA (the one carrying
// traffic), if any.
func (s SA) Installed() (ChildSA, bool) {
	for _, c := range s.Children {
		if c.State == "INSTALLED" {
			return c, true
		}
	}
	return ChildSA{}, false
}

// current picks the IKE_SA that carries the traffic. A connection has two
// for a moment while charon logs in again (reauthentication).
func current(sas []SA) SA {
	for _, sa := range sas {
		if _, ok := sa.Installed(); ok && sa.IsEstablished() {
			return sa
		}
	}
	return sas[0]
}

// ParseSAs parses one list-sa event message ({<ike name>: {…}, …}). Unknown
// keys and values that do not parse are ignored: charon's output is not
// trusted to be well-formed, and Status must not fail on a field it does
// not need.
func ParseSAs(m *vici.Message) []SA {
	var out []SA
	for _, k := range m.Keys() {
		sec, ok := m.Get(k).(*vici.Message)
		if !ok {
			continue
		}
		sa := SA{Name: k, State: str(sec.Get("state")), RemoteHost: str(sec.Get("remote-host")),
			UniqueID: str(sec.Get("uniqueid")), SPI: str(sec.Get("initiator-spi")), Active: list(sec.Get("tasks-active"))}
		sa.RemotePort, _ = strconv.Atoi(str(sec.Get("remote-port")))
		sa.Established, _ = strconv.ParseInt(str(sec.Get("established")), 10, 64)
		for _, v := range list(sec.Get("local-vips")) {
			if a, err := netip.ParseAddr(v); err == nil {
				sa.LocalVIPs = append(sa.LocalVIPs, a.Unmap())
			}
		}
		if ch, ok := sec.Get("child-sas").(*vici.Message); ok {
			for _, ck := range ch.Keys() {
				cs, ok := ch.Get(ck).(*vici.Message)
				if !ok {
					continue
				}
				c := ChildSA{Name: str(cs.Get("name")), State: str(cs.Get("state")), Encap: str(cs.Get("encap")) == "yes", UniqueID: str(cs.Get("uniqueid"))}
				c.BytesIn, _ = strconv.ParseUint(str(cs.Get("bytes-in")), 10, 64)
				c.BytesOut, _ = strconv.ParseUint(str(cs.Get("bytes-out")), 10, 64)
				c.PacketsIn, _ = strconv.ParseUint(str(cs.Get("packets-in")), 10, 64)
				// vici prints the if_ids in hex, with or without 0x.
				in, _ := strconv.ParseUint(strings.TrimPrefix(str(cs.Get("if-id-in")), "0x"), 16, 32)
				out, _ := strconv.ParseUint(strings.TrimPrefix(str(cs.Get("if-id-out")), "0x"), 16, 32)
				c.IfIDIn, c.IfIDOut = uint32(in), uint32(out)
				c.RemoteTS = prefixes(list(cs.Get("remote-ts")))
				c.LocalTS = prefixes(list(cs.Get("local-ts")))
				sa.Children = append(sa.Children, c)
			}
		}
		out = append(out, sa)
	}
	return out
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func list(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case string:
		return []string{x}
	}
	return nil
}

func prefixes(ss []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		if pf, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pf.Masked())
		}
	}
	return out
}

// ListSAs returns the IKE_SAs of one connection (empty conn: all).
func ListSAs(ctx context.Context, s *vici.Session, conn string) ([]SA, error) {
	req := vici.NewMessage()
	if conn != "" {
		if err := req.Set("ike", conn); err != nil {
			return nil, err
		}
	}
	var out []SA
	for m, err := range s.CallStreaming(ctx, "list-sas", "list-sa", req) {
		if err != nil {
			return nil, fmt.Errorf("list-sas: %w", err)
		}
		out = append(out, ParseSAs(m)...)
	}
	return out, nil
}

// loadedConns returns the names of charon's connections. It reads the whole
// stream: leaving a streamed vici call early (govici then unregisters the
// event while more arrive) would hand a stale event to the next call on the
// same session.
func loadedConns(ctx context.Context, s *vici.Session) ([]string, error) {
	var names []string
	for m, err := range s.CallStreaming(ctx, "list-conns", "list-conn", vici.NewMessage()) {
		if err != nil {
			return nil, fmt.Errorf("list-conns: %w", err)
		}
		names = append(names, m.Keys()...)
	}
	return names, nil
}

// connLoaded reports whether charon has a connection of that name.
func connLoaded(ctx context.Context, s *vici.Session, conn string) (bool, error) {
	names, err := loadedConns(ctx, s)
	if err != nil {
		return false, err
	}
	for _, k := range names {
		if k == conn {
			return true, nil
		}
	}
	return false, nil
}

// otherVpncellConn reports whether charon has a vpncell connection other
// than conn.
func otherVpncellConn(ctx context.Context, s *vici.Session, conn string) bool {
	names, err := loadedConns(ctx, s)
	if err != nil {
		return true // unknown: assume yes, never unload on a guess
	}
	for _, k := range names {
		if k != conn && strings.HasPrefix(k, "vpncell-") {
			return true
		}
	}
	return false
}

// since returns when an SA that has been up for secs seconds came up.
func since(secs int64) time.Time {
	if secs <= 0 {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(secs) * time.Second)
}

// failureLine picks the most useful line of charon's log for a failed
// initiate: the last one that is not noise. Lines are charon's own text,
// never a secret, but they come from the network (identities, hosts), so
// the caller prints them with control characters removed.
func failureLine(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l != "" {
			return l
		}
	}
	return ""
}
