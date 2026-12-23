package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/importer"
	"github.com/gallbotond/vpncell/internal/nmimport"
	"github.com/gallbotond/vpncell/internal/profile"
	"golang.org/x/term"
)

// ocFlags are the OpenConnect options of `vpncell import` (DESIGN.md
// §10.2). Every flag has a fixed meaning; there is no passthrough to
// openconnect.
type ocFlags struct {
	url          string
	protocol     string
	servercert   multi
	allowHosts   multi
	usergroup    string
	loginUser    string
	passwordFile string
	cert, key    string
	login        string
	noDTLS       bool
	reconnect    int

	// import --from-nm: cert and key are paths from the NetworkManager
	// connection, not from the command line, so they are read as nmReaders
	// (readNMFile, issue #134).
	nmCert, nmKey bool
	nmReaders     []string
}

func addOCFlags(fs *flag.FlagSet) *ocFlags {
	o := &ocFlags{}
	fs.StringVar(&o.url, "openconnect", "", "OpenConnect: the gateway URL, https://host[:port][/path]")
	fs.StringVar(&o.protocol, "protocol", "", "OpenConnect: protocol ("+profile.ProtocolList()+"; default anyconnect)")
	fs.Var(&o.servercert, "servercert", "OpenConnect: the gateway's pin-sha256: pin (repeatable); without it, the certificate is shown for confirmation")
	fs.Var(&o.allowHosts, "allow-host", "OpenConnect: a host the login may be redirected to (repeatable)")
	fs.StringVar(&o.usergroup, "usergroup", "", "OpenConnect: user group (authgroup)")
	fs.StringVar(&o.loginUser, "login-user", "", "OpenConnect, IKEv2 with --from-nm: the user name to log in to the gateway with")
	fs.StringVar(&o.passwordFile, "password-file", "", "OpenConnect, IKEv2 with --from-nm: file whose first line is the gateway password (stored root-only)")
	fs.StringVar(&o.cert, "cert", "", "OpenConnect: client certificate, PEM (may include the key) or PKCS#12 without a passphrase")
	fs.StringVar(&o.key, "key", "", "OpenConnect: the client certificate's private key (PEM, not encrypted)")
	fs.StringVar(&o.login, "login", "", "OpenConnect: login method (password-file, certificate; default from the other options)")
	fs.BoolVar(&o.noDTLS, "no-dtls", false, "OpenConnect: TLS only, no DTLS")
	fs.IntVar(&o.reconnect, "reconnect-timeout", 0, "OpenConnect: seconds openconnect keeps reconnecting before it gives up (default 300)")
	return o
}

func (o *ocFlags) used() bool {
	return o.protocol != "" || len(o.servercert) > 0 || len(o.allowHosts) > 0 || o.usergroup != "" ||
		o.loginUser != "" || o.passwordFile != "" || o.login != "" || o.noDTLS || o.reconnect != 0 || o.cert != "" || o.key != ""
}

// withNM fills the options from a NetworkManager-openconnect connection
// (`import --from-nm`, DESIGN.md §10.2). What the user gave on the command
// line wins, so a different login method, user, group or pin can be chosen.
// The certificate and key are paths NetworkManager keeps them at.
func (o ocFlags) withNM(nm *nmimport.OpenConnect) ocFlags {
	o.url = nm.URL
	if o.protocol == "" {
		o.protocol = nm.Protocol
	}
	if o.usergroup == "" {
		o.usergroup = nm.Usergroup
	}
	if o.loginUser == "" {
		o.loginUser = nm.User
	}
	// A password file with the NetworkManager certificate means both
	// (login chosen by the importer); otherwise NetworkManager's choice.
	if o.login == "" && o.passwordFile == "" {
		o.login = nm.Login
	}
	// interactive and sso store no certificate: NetworkManager's is not
	// taken (and a --cert given with them is the importer's to refuse).
	if o.login != "interactive" && o.login != "sso" && o.cert == "" {
		o.cert, o.nmCert = nm.Cert, true
		if o.key == "" {
			o.key, o.nmKey = nm.Key, true
		}
	}
	o.noDTLS = o.noDTLS || nm.NoDTLS
	return o
}

func (o *ocFlags) build(name string) (*control.ImportRequest, error) {
	in := &control.OpenConnectImport{URL: o.url, Protocol: o.protocol, ServerCert: o.servercert, AllowHosts: o.allowHosts,
		Usergroup: o.usergroup, User: o.loginUser, Login: o.login, NoDTLS: o.noDTLS, ReconnectTimeout: o.reconnect}
	if err := profile.CheckGatewayURL(o.url); err != nil {
		return nil, fmt.Errorf("gateway URL: %w", err)
	}
	if o.passwordFile != "" {
		pw, err := readLimited(o.passwordFile)
		if err != nil {
			return nil, err
		}
		in.Password, in.HasPassword = pw, true
	}
	for _, f := range []struct {
		path   string
		fromNM bool
		dst    *[]byte
	}{{o.cert, o.nmCert, &in.Cert}, {o.key, o.nmKey, &in.Key}} {
		if f.path == "" {
			continue
		}
		read := readLimited // the administrator typed the path
		if f.fromNM {
			read = func(p string) (string, error) { return readNMFile(p, o.nmReaders) }
		}
		b, err := read(f.path)
		if err != nil {
			return nil, err
		}
		*f.dst = []byte(b)
	}
	if len(in.ServerCert) == 0 {
		// Check everything else first, so a refusal (an unsupported protocol,
		// a bad option) comes before the connection and the question. The
		// pin here is a placeholder of the right form.
		dry := importer.OCInput{URL: in.URL, Protocol: in.Protocol, ServerCert: []string{"pin-sha256:" + strings.Repeat("A", 43) + "="},
			AllowHosts: in.AllowHosts, Usergroup: in.Usergroup, User: in.User, Login: in.Login, Password: in.Password,
			HasPasswordFile: in.HasPassword, Cert: in.Cert, Key: in.Key, NoDTLS: in.NoDTLS, ReconnectTimeout: in.ReconnectTimeout}
		if _, _, err := importer.ParseOpenConnect(dry); err != nil {
			return nil, err
		}
		pin, err := trustOnFirstUse(o.url)
		if err != nil {
			return nil, err
		}
		in.ServerCert = []string{pin}
	}
	return &control.ImportRequest{Name: name, Kind: "openconnect", OpenConnect: in}, nil
}

// trustOnFirstUse shows the gateway's certificate and asks whether to pin
// it (DESIGN.md §10.2). It needs a terminal; non-interactive imports must
// pass --servercert.
func trustOnFirstUse(gw string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("no --servercert given and stdin is not a terminal: pass the gateway's pin with --servercert pin-sha256:…")
	}
	u, _ := url.Parse(gw)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	d := &net.Dialer{Timeout: 10 * time.Second}
	// Only to read the certificate: the pin is what is trusted, after
	// the user has looked at it.
	c, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: u.Hostname()})
	if err != nil {
		return "", fmt.Errorf("connect to %s to read its certificate: %w", addr, err)
	}
	certs := c.ConnectionState().PeerCertificates
	c.Close()
	if len(certs) == 0 {
		return "", fmt.Errorf("%s sent no certificate", addr)
	}
	pin := PinOf(certs[0])
	fmt.Print(describeCert(addr, certs[0], pin))
	fmt.Print("Trust this certificate for the profile? [y/N] ")
	ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
		return "", fmt.Errorf("certificate not trusted; nothing imported")
	}
	return pin, nil
}

// PinOf is openconnect's pin-sha256: of a certificate's public key.
func PinOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "pin-sha256:" + base64.StdEncoding.EncodeToString(sum[:])
}

func describeCert(addr string, c *x509.Certificate, pin string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "The gateway %s presents this certificate:\n", addr)
	fmt.Fprintf(&b, "  subject:  %s\n  issuer:   %s\n  valid:    %s to %s\n", clean(c.Subject.String()), clean(c.Issuer.String()),
		c.NotBefore.UTC().Format("2006-01-02"), c.NotAfter.UTC().Format("2006-01-02"))
	var names []string
	for _, n := range c.DNSNames {
		names = append(names, clean(n))
	}
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) > 0 {
		fmt.Fprintf(&b, "  names:    %s\n", strings.Join(names, ", "))
	}
	fmt.Fprintf(&b, "  pin:      %s\n", pin)
	return b.String()
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// parseInterspersed parses flags that may come before and after the
// positional arguments (`import NAME --openconnect URL …`). A "--" ends the
// flags.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if len(args) > len(rest) && args[len(args)-len(rest)-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}
