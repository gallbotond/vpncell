package lab

import (
	"io"
	"net"
	"sync"
	"time"
)

// A forwarder makes a server that listens inside a lab namespace reachable
// on the host loopback, without adding addresses or routes to the host
// namespace (DESIGN.md §15.1). It listens on hostAddr in the host namespace
// and opens one connection per client from inside the lab namespace to
// nsAddr, for TCP and for UDP (one upstream socket per client address).
//
// It is used for servers that create their tunnel devices in their own
// namespace and cannot take a socket from the host namespace: ocserv gives
// each DTLS client a new UDP socket that it binds and connects itself, in
// its own namespace.
type forwarder struct {
	ns       string
	ln       net.Listener
	pc       net.PacketConn
	mu       sync.Mutex
	conns    map[io.Closer]bool
	udpPeers map[string]*net.UDPConn
	closed   bool
	wg       sync.WaitGroup
}

// udpIdle closes a UDP client's upstream socket after this long without
// traffic in either direction.
const udpIdle = 5 * time.Minute

func newForwarder(ns, hostAddr, nsAddr string, tcp, udp bool) (*forwarder, error) {
	f := &forwarder{ns: ns, conns: map[io.Closer]bool{}, udpPeers: map[string]*net.UDPConn{}}
	if tcp {
		ln, err := net.Listen("tcp", hostAddr)
		if err != nil {
			return nil, err
		}
		f.ln = ln
		f.wg.Add(1)
		go f.serveTCP(nsAddr)
	}
	if udp {
		pc, err := net.ListenPacket("udp", hostAddr)
		if err != nil {
			f.Close()
			return nil, err
		}
		f.pc = pc
		f.wg.Add(1)
		go f.serveUDP(nsAddr)
	}
	return f, nil
}

func (f *forwarder) track(c io.Closer) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		c.Close()
		return false
	}
	f.conns[c] = true
	return true
}

func (f *forwarder) untrack(c io.Closer) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
	c.Close()
}

// dialNS opens a connection from inside the lab namespace.
func (f *forwarder) dialNS(network, addr string) (net.Conn, error) {
	var c net.Conn
	err := inNS(f.ns, func() error {
		var err error
		c, err = net.DialTimeout(network, addr, 10*time.Second)
		return err
	})
	return c, err
}

func (f *forwarder) serveTCP(nsAddr string) {
	defer f.wg.Done()
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		// Counted in wg (Add while serveTCP's own count holds it above
		// zero), so Close waits until every connection is untracked.
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			if !f.track(c) {
				return
			}
			defer f.untrack(c)
			up, err := f.dialNS("tcp", nsAddr)
			if err != nil {
				return
			}
			if !f.track(up) {
				return
			}
			defer f.untrack(up)
			done := make(chan struct{}, 2)
			pipe := func(dst, src net.Conn) {
				io.Copy(dst, src)
				if tc, ok := dst.(*net.TCPConn); ok {
					tc.CloseWrite()
				}
				done <- struct{}{}
			}
			go pipe(up, c)
			go pipe(c, up)
			<-done
			<-done
		}()
	}
}

func (f *forwarder) serveUDP(nsAddr string) {
	defer f.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		key := from.String()
		f.mu.Lock()
		up := f.udpPeers[key]
		f.mu.Unlock()
		if up == nil {
			c, err := f.dialNS("udp", nsAddr)
			if err != nil {
				continue
			}
			up = c.(*net.UDPConn)
			f.mu.Lock()
			if f.closed {
				f.mu.Unlock()
				up.Close()
				return
			}
			f.udpPeers[key] = up
			f.wg.Add(1)
			f.mu.Unlock()
			go f.udpReturn(key, from, up)
		}
		up.SetReadDeadline(time.Now().Add(udpIdle))
		up.Write(buf[:n])
	}
}

// udpReturn copies the server's datagrams back to the client until the
// upstream socket is idle or closed.
func (f *forwarder) udpReturn(key string, client net.Addr, up *net.UDPConn) {
	defer f.wg.Done()
	defer func() {
		f.mu.Lock()
		if f.udpPeers[key] == up {
			delete(f.udpPeers, key)
		}
		f.mu.Unlock()
		up.Close()
	}()
	buf := make([]byte, 65535)
	for {
		up.SetReadDeadline(time.Now().Add(udpIdle))
		n, err := up.Read(buf) // a timeout means idle: give the client up
		if err != nil {
			return
		}
		if _, err := f.pc.WriteTo(buf[:n], client); err != nil {
			return
		}
	}
}

// rebind closes the upstream sockets: the next datagram of a client leaves
// from a new port, like a NAT that forgot its mapping.
func (f *forwarder) rebind() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, u := range f.udpPeers {
		u.Close()
		delete(f.udpPeers, k)
	}
}

// Close stops listening, closes every forwarded connection and waits until
// all of the forwarder's goroutines have finished.
func (f *forwarder) Close() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	for c := range f.conns {
		c.Close()
	}
	for _, u := range f.udpPeers {
		u.Close()
	}
	f.mu.Unlock()
	if f.ln != nil {
		f.ln.Close()
	}
	if f.pc != nil {
		f.pc.Close()
	}
	f.wg.Wait()
}
