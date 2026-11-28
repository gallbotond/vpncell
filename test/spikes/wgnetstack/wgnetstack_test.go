package wgnetstack

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/proxy"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"

	"github.com/gallbotond/vpncell/internal/socks"
)

// The lab: every profile's server answers on the same addresses, as in
// DESIGN.md §15.1 (10.99.0.0/24 behind every profile).
var (
	clientAddr = netip.MustParseAddr("10.99.0.2")
	webAddr    = netip.MustParseAddr("10.99.0.10")
	dnsAddr    = netip.MustParseAddr("10.99.0.53")
	labNet     = netip.MustParsePrefix("10.99.0.0/24")
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// lab is one profile: client tunnel + its own server tunnel + SOCKS server.
type lab struct {
	name    string
	client  *Tunnel
	server  *Tunnel
	profile *Profile
	socks   *socks.Server
	addr    string // SOCKS listener
	user    string
	pass    string
}

// startServer runs the profile's server peer: an HTTP responder on
// 10.99.0.10:80 that names the profile and a DNS server on 10.99.0.53 that
// answers web.lab.test with 10.99.0.10 and who.lab.test with a
// profile-specific address (same name, different answer per profile).
func startServer(t testing.TB, name string, key Key, clientPub string, bind conn.Bind) *Tunnel {
	t.Helper()
	srv, err := Start(Config{
		Name: name + "-server", Key: key, Addresses: []netip.Addr{webAddr, dnsAddr},
		Peer: Peer{PublicHex: clientPub, AllowedIPs: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)}},
		Bind: bind,
	}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := srv.Net.ListenTCPAddrPort(netip.AddrPortFrom(webAddr, 80))
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "server %s, you are %s", name, r.RemoteAddr)
	})}
	go hs.Serve(ln)
	pc, err := srv.Net.ListenUDPAddrPort(netip.AddrPortFrom(dnsAddr, 53))
	if err != nil {
		t.Fatal(err)
	}
	who := map[string]string{"a": "10.99.0.11", "b": "10.99.0.12"}[name]
	ds := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		for _, qq := range q.Question {
			var ip string
			switch qq.Name {
			case "web.lab.test.":
				ip = webAddr.String()
			case "who.lab.test.":
				ip = who
			}
			if ip != "" && qq.Qtype == dns.TypeA {
				rr, _ := dns.NewRR(qq.Name + " 60 IN A " + ip)
				m.Answer = append(m.Answer, rr)
			}
		}
		if len(m.Answer) == 0 {
			m.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(m)
	})}
	go ds.ActivateAndServe()
	t.Cleanup(func() { hs.Close(); ds.Shutdown(); srv.Close() })
	return srv
}

// newLab builds profile name with channel binds (no host networking), or
// with real UDP sockets on 127.0.0.1 when udp is true.
func newLab(t testing.TB, name string, udp bool) *lab {
	t.Helper()
	ck, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	var cb, sb conn.Bind
	if !udp {
		b := bindtest.NewChannelBinds()
		cb, sb = b[0], b[1]
	}
	srv := startServer(t, name, sk, ck.PublicHex(), sb)
	peer := Peer{PublicHex: sk.PublicHex(), AllowedIPs: []netip.Prefix{labNet}}
	if udp {
		port, err := srv.ListenPort()
		if err != nil {
			t.Fatal(err)
		}
		peer.Endpoint = fmt.Sprintf("127.0.0.1:%d", port)
	} else {
		// bindtest endpoints are channel numbers written as an address;
		// 1 is the first bind's channel to the second. No socket exists.
		peer.Endpoint = "127.0.0.1:1"
	}
	cl, err := Start(Config{Name: name, Key: ck, Addresses: []netip.Addr{clientAddr}, Peer: peer, Bind: cb}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Close)
	p := &Profile{Name: name, DNSServers: []netip.Addr{dnsAddr}, Search: []string{"lab.test"}}
	p.SetTunnel(cl)
	s := &socks.Server{Profile: name, Log: quietLog(), Backend: p}
	l := &lab{name: name, client: cl, server: srv, profile: p, socks: s,
		user: "u-" + name, pass: "p-" + name}
	s.SetCredentials(l.user, l.pass)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.addr = ln.Addr().String()
	go s.Serve(ln)
	t.Cleanup(s.Stop)
	return l
}

// get fetches url through the lab's SOCKS server with remote DNS, the way
// Firefox does with proxyDNS.
func (l *lab) get(ctx context.Context, url string) (string, error) {
	d, err := proxy.SOCKS5("tcp", l.addr, &proxy.Auth{User: l.user, Password: l.pass}, proxy.Direct)
	if err != nil {
		return "", err
	}
	tr := &http.Transport{
		DialContext:       d.(proxy.ContextDialer).DialContext,
		DisableKeepAlives: true,
	}
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// dialOnly asks the SOCKS server for a raw connection to addr.
func (l *lab) dialOnly(ctx context.Context, addr string) error {
	d, err := proxy.SOCKS5("tcp", l.addr, &proxy.Auth{User: l.user, Password: l.pass}, proxy.Direct)
	if err != nil {
		return err
	}
	c, err := d.(proxy.ContextDialer).DialContext(ctx, "tcp", addr)
	if err == nil {
		c.Close()
	}
	return err
}

func ifaceNames(t *testing.T) []string {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range ifs {
		out = append(out, i.Name)
	}
	slices.Sort(out)
	return out
}

func waitUp(t testing.TB, l *lab) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		if _, err := l.get(ctx, "http://web.lab.test/"); err == nil {
			return
		} else if ctx.Err() != nil {
			t.Fatalf("%s never came up: %v", l.name, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Two profiles with the same addresses (10.99.0.0/24) and the same names
// work at the same time, each reaching only its own server, by name (DNS
// through the tunnel) and by address. Neither adds a host interface.
func TestOverlapIsolation(t *testing.T) {
	before := ifaceNames(t)
	a, b := newLab(t, "a", false), newLab(t, "b", false)
	waitUp(t, a)
	waitUp(t, b)
	ctx := context.Background()
	for _, l := range []*lab{a, b} {
		for _, u := range []string{"http://web.lab.test/", "http://web/", "http://10.99.0.10/"} {
			got, err := l.get(ctx, u)
			if err != nil {
				t.Fatalf("%s %s: %v", l.name, u, err)
			}
			want := "server " + l.name + ", you are 10.99.0.2:"
			if !strings.HasPrefix(got, want) {
				t.Fatalf("%s %s: got %q, want prefix %q", l.name, u, got, want)
			}
		}
	}
	// Same name, different answer per profile: the resolver used the
	// profile's own DNS server through its own tunnel.
	_, resA, _ := a.profile.Get(ctx)
	_, resB, _ := b.profile.Get(ctx)
	ipA, errA := resA.Lookup(ctx, "who")
	ipB, errB := resB.Lookup(ctx, "who")
	if errA != nil || errB != nil {
		t.Fatalf("lookup: %v %v", errA, errB)
	}
	if ipA[0].String() != "10.99.0.11" || ipB[0].String() != "10.99.0.12" {
		t.Fatalf("who.lab.test: a=%v b=%v", ipA, ipB)
	}
	if after := ifaceNames(t); !slices.Equal(before, after) {
		t.Fatalf("host interfaces changed: %v -> %v", before, after)
	}
}

// Concurrent requests across both profiles: every answer names the
// profile the request was sent to (the userspace counterpart of the
// "no connection from the wrong namespace" stress test, DESIGN.md §15.4).
func TestConcurrentNoCrossTalk(t *testing.T) {
	a, b := newLab(t, "a", false), newLab(t, "b", false)
	waitUp(t, a)
	waitUp(t, b)
	const n = 400
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		l := a
		if i%2 == 1 {
			l = b
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := l.get(context.Background(), "http://web.lab.test/")
			if err != nil {
				errs <- fmt.Errorf("%s: %v", l.name, err)
				return
			}
			if !strings.HasPrefix(got, "server "+l.name+",") {
				errs <- fmt.Errorf("cross-talk: request to %s answered %q", l.name, got)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// Fail closed: a profile that is down, a tunnel that died under a profile
// still marked up, a destination outside AllowedIPs and IPv6 without a
// tunnel address all fail; nothing is sent through the host instead.
func TestFailClosed(t *testing.T) {
	a, b := newLab(t, "a", false), newLab(t, "b", false)
	waitUp(t, a)
	waitUp(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	short := func() (context.Context, context.CancelFunc) { return context.WithTimeout(ctx, 3*time.Second) }

	// Outside AllowedIPs (TEST-NET-1): WireGuard has no peer for it.
	c1, cl1 := short()
	if err := a.dialOnly(c1, "192.0.2.1:80"); err == nil {
		t.Fatal("dial outside AllowedIPs succeeded")
	}
	cl1()
	// IPv6: the profile has no IPv6 address, so no IPv6 route.
	c2, cl2 := short()
	if err := a.dialOnly(c2, "[2001:db8::1]:80"); err == nil {
		t.Fatal("IPv6 dial without a tunnel address succeeded")
	}
	cl2()
	// A name the profile's DNS does not know is not resolved elsewhere.
	c3, cl3 := short()
	if _, err := a.get(c3, "http://localhost-only.invalid/"); err == nil {
		t.Fatal("unknown name resolved")
	}
	cl3()

	// Tunnel dies while the profile is still marked up.
	a.client.Close()
	c4, cl4 := short()
	if _, err := a.get(c4, "http://10.99.0.10/"); err == nil {
		t.Fatal("request through a closed tunnel succeeded")
	}
	cl4()
	// Profile marked down: the SOCKS backend refuses.
	a.profile.SetTunnel(nil)
	c5, cl5 := short()
	if _, err := a.get(c5, "http://web.lab.test/"); err == nil {
		t.Fatal("request through a down profile succeeded")
	}
	cl5()
	// The other profile is unaffected.
	if got, err := b.get(ctx, "http://web.lab.test/"); err != nil || !strings.HasPrefix(got, "server b,") {
		t.Fatalf("b after a went down: %q %v", got, err)
	}
}

// The server side goes away (peer unreachable): requests time out inside
// the tunnel instead of going direct.
func TestPeerGone(t *testing.T) {
	a := newLab(t, "a", false)
	waitUp(t, a)
	a.server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := a.get(ctx, "http://10.99.0.10/"); err == nil {
		t.Fatal("request succeeded with the server gone")
	}
}

// Real UDP transport on 127.0.0.1 (conn.NewDefaultBind: RIO on Windows,
// plain sockets on macOS and Linux). The encrypted packets use host UDP
// sockets, as a real profile would; the plaintext never leaves the stack.
func TestDefaultBindLoopback(t *testing.T) {
	before := ifaceNames(t)
	a, b := newLab(t, "a", true), newLab(t, "b", true)
	waitUp(t, a)
	waitUp(t, b)
	for _, l := range []*lab{a, b} {
		got, err := l.get(context.Background(), "http://web.lab.test/")
		if err != nil || !strings.HasPrefix(got, "server "+l.name+",") {
			t.Fatalf("%s: %q %v", l.name, got, err)
		}
		if l.client.LastHandshake().IsZero() {
			t.Fatalf("%s: no handshake recorded", l.name)
		}
	}
	if after := ifaceNames(t); !slices.Equal(before, after) {
		t.Fatalf("host interfaces changed: %v -> %v", before, after)
	}
}

// Throughput of one TCP stream through SOCKS, the client stack, WireGuard
// over UDP on 127.0.0.1 and the server stack (two userspace stacks and two
// wireguard-go devices in one process, so a lower bound for one profile).
func BenchmarkThroughputLoopback(b *testing.B) {
	l := newLabB(b)
	const size = 32 << 20
	b.SetBytes(size)
	b.ResetTimer()
	for range b.N {
		d, _ := proxy.SOCKS5("tcp", l.addr, &proxy.Auth{User: l.user, Password: l.pass}, proxy.Direct)
		c, err := d.Dial("tcp", "10.99.0.10:9")
		if err != nil {
			b.Fatal(err)
		}
		n, err := io.Copy(io.Discard, io.LimitReader(c, size))
		c.Close()
		if err != nil || n != size {
			b.Fatalf("%d %v", n, err)
		}
	}
}

// newLabB is newLab for benchmarks, with a "chargen" service on port 9 of
// the server that streams zeros.
func newLabB(b *testing.B) *lab {
	l := newLab(b, "a", true)
	ln, err := l.server.Net.ListenTCPAddrPort(netip.AddrPortFrom(webAddr, 9))
	if err != nil {
		b.Fatal(err)
	}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	b.Cleanup(func() { ln.Close() })
	waitUp(b, l)
	return l
}

// No host access (DESIGN.md §15.4 "No host or LAN access"): a listener on
// the host's 127.0.0.1 is not reachable through a profile. Inside the
// profile's stack, 127.0.0.1 is not the host, and the only way out of the
// stack is the tunnel (AllowedIPs here: 10.99.0.0/24, so it is dropped).
func TestNoHostAccess(t *testing.T) {
	host, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	var reached sync.WaitGroup
	hit := make(chan struct{}, 1)
	reached.Add(1)
	go func() {
		defer reached.Done()
		if c, err := host.Accept(); err == nil {
			hit <- struct{}{}
			c.Close()
		}
	}()
	a := newLab(t, "a", false)
	waitUp(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := a.dialOnly(ctx, host.Addr().String()); err == nil {
		t.Fatal("profile reached a host listener on 127.0.0.1")
	}
	host.Close()
	reached.Wait()
	select {
	case <-hit:
		t.Fatal("host listener accepted a connection from the profile")
	default:
	}
}
