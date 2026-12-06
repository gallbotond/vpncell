package lab

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
)

// FakeServersDir holds OpenConnect 9.12's fake servers (lab-setup.sh
// unpacks them from the signed tarball, each script's sha256 pinned).
const FakeServersDir = "/opt/vpncell-lab/openconnect-tests"

// FakePort is the TCP port of every fake server, in its lab namespace and
// on the host loopback.
const FakePort = 4443

// FakeKind is one of OpenConnect's fake servers (OC8, DESIGN.md §4.5.10).
type FakeKind struct {
	// Script is the file in FakeServersDir; Protocol is the openconnect
	// --protocol value it speaks.
	Script, Protocol string
}

// FakeKinds are the fake servers that serve a login: GlobalProtect, F5,
// Fortinet and Juniper Network Connect (protocol nc). They cover the login
// phase and the first steps of the tunnel (the configuration the gateway
// pushes); at the tunnel request they answer with an error, so no tunnel
// is ever up. There is none for Pulse (the Juniper stub answers its
// IF-T/TLS request with 501) and none for Array.
var FakeKinds = map[string]FakeKind{
	"gp":       {"fake-gp-server.py", "gp"},
	"f5":       {"fake-f5-server.py", "f5"},
	"fortinet": {"fake-fortinet-server.py", "fortinet"},
	"nc":       {"fake-juniper-server.py", "nc"},
}

// fakeShim runs a fake server after repairing one incompatibility with
// the Werkzeug that Ubuntu 26.04 ships (3.1): the F5, Fortinet and Juniper
// stubs pass bytes to Response.set_cookie, which Werkzeug 3 refuses (the
// server answers the login with HTTP 500). The pinned scripts stay as they
// are; the shim decodes the bytes and runs the script. It also switches off
// Werkzeug's debugger and reloader, which the stubs turn on (debug=True):
// the server is reachable on the host loopback.
const fakeShim = `# Written by the vpncell test lab (test/lab/fake.go).
import runpy, sys
from werkzeug.sansio import response as _r
_orig = _r.Response.set_cookie
def _set_cookie(self, key, value="", *a, **kw):
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("ascii")
    return _orig(self, key, value, *a, **kw)
_r.Response.set_cookie = _set_cookie
# The stubs run Flask in debug mode (Werkzeug's debugger and reloader).
# The server is reachable on the host loopback, so the debugger and the
# reloader child are switched off.
from werkzeug import serving as _s
_run = _s.run_simple
def _run_simple(*a, **kw):
    kw["use_debugger"] = False
    kw["use_reloader"] = False
    return _run(*a, **kw)
_s.run_simple = _run_simple
script = sys.argv[1]
sys.argv = [script] + sys.argv[2:]
runpy.run_path(script, run_name="__main__")
`

// AddFake starts one of OpenConnect's fake servers (kind: "gp", "f5",
// "fortinet" or "nc") in its own lab namespace: a login server for the
// login-phase tests of the other vendors' protocols (OC8, DESIGN.md
// §4.5.10). Any non-empty user and password logs in (the stubs only check
// that the fields are there); Server.User, Password and PasswordFile are
// generated at runtime like ocserv's.
//
// The server (Flask, run as nobody through setpriv) listens on
// 127.0.99.<index>:FakePort inside the namespace; a forwarder in the test
// process offers the same address on the host loopback, so the host
// namespace gets no addresses or routes. Server.URL is that address;
// Server.Pin is the key's pin. For GlobalProtect the stub names its own
// listen address as the gateway ("<host>:<port>" in the portal's reply), so
// a second forwarder gives the same server another host,
// 127.0.98.<index>: Server.PortalURL. A profile that uses it as the portal
// gets a gateway on another host, as with a real GlobalProtect.
func (l *Lab) AddFake(name string, index int, kind string) (*Server, error) {
	if err := checkIndex("fake", index); err != nil {
		return nil, err
	}
	k, ok := FakeKinds[kind]
	if !ok {
		return nil, fmt.Errorf("fake server kind %q: want gp, f5, fortinet or nc", kind)
	}
	script := filepath.Join(FakeServersDir, k.Script)
	if _, err := os.Stat(script); err != nil {
		return nil, fmt.Errorf("fake server %s: %v (run test/scripts/lab-setup.sh)", kind, err)
	}
	s := &Server{Name: name, Kind: "fake-" + kind, Index: index, Port: FakePort, lab: l,
		Gateway: fmt.Sprintf("127.0.99.%d", index), Protocol: k.Protocol}
	s.URL = "https://" + net.JoinHostPort(s.Gateway, fmt.Sprint(FakePort)) + "/"
	if err := createNS(name); err != nil {
		return nil, err
	}
	l.Servers[name] = s
	err := inNS(name, func() error {
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		return netlink.LinkSetUp(lo)
	})
	if err != nil {
		return nil, fmt.Errorf("fake server %s: lo: %w", name, err)
	}
	p, err := newPKI(name)
	if err != nil {
		return nil, err
	}
	if s.Pin, err = pinSHA256(p.srvCert); err != nil {
		return nil, err
	}
	dir := s.Dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// The stub runs as nobody: it reads the certificate, the key and the
	// shim; the directories are traverse-only (0711) and the log is the
	// parent's file descriptor.
	for _, d := range []string{l.Dir, filepath.Join(l.Dir, "servers"), dir} {
		if err := os.Chmod(d, 0o711); err != nil {
			return nil, err
		}
	}
	for f, b := range map[string][]byte{"server.pem": p.srvCert, "server.key": p.srvKey, "shim.py": []byte(fakeShim)} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			return nil, err
		}
	}
	s.User = "vclab-" + randHex(4)
	s.Password = randPassword()
	s.PasswordFile = filepath.Join(dir, "password")
	if err := os.WriteFile(s.PasswordFile, []byte(s.Password+"\n"), 0o600); err != nil {
		return nil, err
	}

	logPath := filepath.Join(dir, "fake.log")
	os.Remove(logPath)
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer logf.Close()
	// `ip netns exec` execs setpriv, which execs python (no forks): the
	// process is the stub's own (the shim switches the reloader off).
	cmd := exec.Command("ip", "netns", "exec", NetnsPrefix+name,
		"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", "--",
		"python3", "-I", filepath.Join(dir, "shim.py"), script,
		s.Gateway, fmt.Sprint(FakePort), filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "HOME=/nonexistent", "PYTHONDONTWRITEBYTECODE=1"}
	cmd.Stdout, cmd.Stderr = logf, logf
	pr, err := startProc(cmd)
	if err != nil {
		return nil, err
	}
	s.procs = append(s.procs, pr)

	// Ready when the stub answers HTTPS inside the namespace.
	var last error
	for i := 0; i < 150; i++ {
		select {
		case <-pr.done:
			log, _ := os.ReadFile(logPath)
			return nil, fmt.Errorf("fake server %s exited at start:\n%s", name, log)
		default:
		}
		if last = s.fakeGet("/CONFIGURE", nil); last == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if last != nil {
		log, _ := os.ReadFile(logPath)
		return nil, fmt.Errorf("fake server %s did not come up (%v):\n%s", name, last, log)
	}

	nsAddr := net.JoinHostPort(s.Gateway, fmt.Sprint(FakePort))
	hosts := []string{s.Gateway}
	if kind == "gp" {
		portal := fmt.Sprintf("127.0.98.%d", index)
		hosts = append(hosts, portal)
		s.PortalURL = "https://" + net.JoinHostPort(portal, fmt.Sprint(FakePort)) + "/"
	}
	for _, h := range hosts {
		f, err := newForwarder(name, net.JoinHostPort(h, fmt.Sprint(FakePort)), nsAddr, true, false)
		if err != nil {
			return nil, fmt.Errorf("fake server %s: forwarder on %s in the host namespace: %w", name, h, err)
		}
		s.fwd = append(s.fwd, f)
	}
	return s, nil
}

// fakeClient talks to the stub from inside its namespace. (The forwarders
// pass every path, /CONFIGURE included, to the host loopback: any local user
// can change a running stub's behaviour. They are test servers on a test
// host.)
func (s *Server) fakeClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // the stub's own certificate, inside its namespace
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var c net.Conn
			err := inNS(s.Name, func() error {
				var err error
				c, err = (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
				return err
			})
			return c, err
		},
	}}
}

func (s *Server) fakeGet(path string, form url.Values) error {
	u := "https://" + net.JoinHostPort(s.Gateway, fmt.Sprint(FakePort)) + path
	var resp *http.Response
	var err error
	if form == nil {
		resp, err = s.fakeClient().Get(u)
	} else {
		resp, err = s.fakeClient().PostForm(u, form)
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
	}
	return nil
}

// FakeConfigure sets the stub's behaviour through its /CONFIGURE endpoint
// (the form fields are the stub's own: e.g. portal_2fa and gw_2fa for
// GlobalProtect, want_2fa for Fortinet). An empty form resets it.
func (s *Server) FakeConfigure(form url.Values) error {
	if !strings.HasPrefix(s.Kind, "fake-") {
		return fmt.Errorf("%s is not a fake server", s.Name)
	}
	if form == nil {
		form = url.Values{}
	}
	return s.fakeGet("/CONFIGURE", form)
}

// FakeLog returns the stub's log: Werkzeug's access log (one line per
// request, `"POST /ssl-vpn/login.esp HTTP/1.1" 200`) and its messages.
func (s *Server) FakeLog() string {
	b, _ := os.ReadFile(filepath.Join(s.Dir(), "fake.log"))
	return ansiRE.ReplaceAllString(string(b), "")
}

// Werkzeug colours the request lines of some responses.
var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

// FakeRequests counts the requests the stub logged for method and path
// (the path without its query).
func (s *Server) FakeRequests(method, path string) int {
	n := 0
	for _, l := range strings.Split(s.FakeLog(), "\n") {
		if strings.Contains(l, `"`+method+" "+path+" HTTP/") || strings.Contains(l, `"`+method+" "+path+"?") {
			n++
		}
	}
	return n
}

// FakePID returns the pid of the stub's main process (its reloader's child
// serves the requests).
func (s *Server) FakePID() int {
	if !strings.HasPrefix(s.Kind, "fake-") || len(s.procs) == 0 {
		return 0
	}
	return s.procs[0].cmd.Process.Pid
}
