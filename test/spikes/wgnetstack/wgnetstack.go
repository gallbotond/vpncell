// Package wgnetstack is a spike for issue #69: a vpncell profile without a
// network namespace. Each profile is a wireguard-go device whose "tun" is a
// gVisor network stack inside the process (golang.zx2c4.com/wireguard/tun/netstack),
// so the profile has its own addresses, routes and sockets and creates no
// adapter, route or DNS setting on the host. The existing SOCKS server
// (internal/socks) reaches the profile through a Dialer on that stack.
//
// The spike is portable Go (CGO_ENABLED=0) and must build for linux,
// windows and darwin. It is test code, not product code.
package wgnetstack

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/gallbotond/vpncell/internal/socks"
)

// Key is a WireGuard (X25519) key pair, generated at runtime. The spike
// never stores or prints private keys.
type Key struct {
	priv *ecdh.PrivateKey
}

// NewKey generates a key pair.
func NewKey() (Key, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	return Key{priv: k}, err
}

func (k Key) privHex() string { return hex.EncodeToString(k.priv.Bytes()) }

// PublicHex is the public key in wireguard-go's IPC (hex) form.
func (k Key) PublicHex() string { return hex.EncodeToString(k.priv.PublicKey().Bytes()) }

// Peer is the remote end of a tunnel.
type Peer struct {
	PublicHex  string
	AllowedIPs []netip.Prefix
	// Endpoint is the peer's UDP address. Empty with a channel bind (the
	// endpoint is fixed by the bind) or for a server that waits for the
	// client.
	Endpoint string
}

// Config is one end of a tunnel.
type Config struct {
	Name      string
	Key       Key
	Addresses []netip.Addr // tunnel addresses inside the stack
	MTU       int
	Peer      Peer
	// Bind carries the encrypted packets. nil means conn.NewDefaultBind(),
	// i.e. real UDP sockets on the host (the product case); tests may use
	// bindtest.NewChannelBinds() for no host networking at all.
	Bind       conn.Bind
	ListenPort int // 0 = random (default bind only)
}

// Tunnel is one running wireguard-go device on its own userspace stack.
type Tunnel struct {
	Name string
	Net  *netstack.Net
	dev  *device.Device
}

// Start creates the stack and the device and brings it up.
func Start(c Config, log *slog.Logger) (*Tunnel, error) {
	mtu := c.MTU
	if mtu == 0 {
		mtu = 1420
	}
	tdev, tnet, err := netstack.CreateNetTUN(c.Addresses, nil, mtu)
	if err != nil {
		return nil, err
	}
	bind := c.Bind
	if bind == nil {
		bind = conn.NewDefaultBind()
	}
	lg := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(f string, a ...any) {
			log.Debug("wireguard", "tunnel", c.Name, "msg", fmt.Sprintf(f, a...))
		},
	}
	dev := device.NewDevice(tdev, bind, lg)
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", c.Key.privHex())
	if c.ListenPort != 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)
	}
	fmt.Fprintf(&b, "public_key=%s\n", c.Peer.PublicHex)
	if c.Peer.Endpoint != "" {
		fmt.Fprintf(&b, "endpoint=%s\n", c.Peer.Endpoint)
	}
	fmt.Fprintf(&b, "persistent_keepalive_interval=25\n")
	for _, p := range c.Peer.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p)
	}
	if err := dev.IpcSet(b.String()); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure %s: %w", c.Name, err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("up %s: %w", c.Name, err)
	}
	return &Tunnel{Name: c.Name, Net: tnet, dev: dev}, nil
}

// ListenPort is the device's UDP port (default bind only).
func (t *Tunnel) ListenPort() (int, error) {
	s, err := t.dev.IpcGet()
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, "listen_port="); ok {
			var p int
			_, err := fmt.Sscan(v, &p)
			return p, err
		}
	}
	return 0, errors.New("no listen_port")
}

// LastHandshake reports the peer's last handshake time (zero if none).
func (t *Tunnel) LastHandshake() time.Time {
	s, err := t.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	var sec, nsec int64
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, "last_handshake_time_sec="); ok {
			fmt.Sscan(v, &sec)
		}
		if v, ok := strings.CutPrefix(l, "last_handshake_time_nsec="); ok {
			fmt.Sscan(v, &nsec)
		}
	}
	if sec == 0 && nsec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

// Close tears the device and its stack down. Sockets on the stack fail
// afterwards; nothing falls back to the host network.
func (t *Tunnel) Close() { t.dev.Close() }

// Dialer is a socks.Dialer on the tunnel's stack: every connection,
// including DNS, is made inside the profile's userspace stack. There is no
// code path to the host's sockets.
type Dialer struct{ Net *netstack.Net }

// Dial implements socks.Dialer.
func (d Dialer) Dial(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	switch network {
	case "tcp":
		return d.Net.DialContextTCPAddrPort(ctx, dst)
	case "udp":
		return d.Net.DialUDPAddrPort(netip.AddrPort{}, dst)
	}
	return nil, fmt.Errorf("unsupported network %q", network)
}

// ErrDown is returned while the profile is down.
var ErrDown = errors.New("profile is down")

// Profile is the daemon-side view of one profile: a SOCKS backend that
// hands out the tunnel's dialer and resolver while it is up, and fails
// closed otherwise (the same contract as on Linux).
type Profile struct {
	Name       string
	DNSServers []netip.Addr
	Search     []string

	mu sync.Mutex
	t  *Tunnel
}

// SetTunnel marks the profile up with t (nil = down).
func (p *Profile) SetTunnel(t *Tunnel) {
	p.mu.Lock()
	p.t = t
	p.mu.Unlock()
}

// Get implements socks.Backend.
func (p *Profile) Get(context.Context) (socks.Dialer, *socks.Resolver, error) {
	p.mu.Lock()
	t := p.t
	p.mu.Unlock()
	if t == nil {
		return nil, nil, ErrDown
	}
	d := Dialer{Net: t.Net}
	return d, &socks.Resolver{Dialer: d, Servers: p.DNSServers, Search: p.Search, Timeout: 2 * time.Second}, nil
}
