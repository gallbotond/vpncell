package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/nmimport"
	"github.com/gallbotond/vpncell/internal/platform"
	"github.com/godbus/dbus/v5"
)

// import --from-nm (issue #18): read a NetworkManager connection and import
// it like the equivalent .ovpn or wg-quick file. Nothing in NetworkManager
// is changed.

func nmConnect() (*dbus.Conn, context.Context, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, nil, nil, fmt.Errorf("NetworkManager: %w", err)
	}
	var running bool
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0,
		"org.freedesktop.NetworkManager").Store(&running); err == nil && !running {
		conn.Close()
		cancel()
		msg := "NetworkManager is not running, so there is nothing to import from; import the .ovpn or wg-quick file instead"
		if platform.WSL() {
			msg += " (a WSL2 distro has no NetworkManager)"
		}
		return nil, nil, nil, errors.New(msg)
	}
	return conn, ctx, cancel, nil
}

// listNM prints the VPN connections that can be imported.
func listNM() error {
	conn, ctx, cancel, err := nmConnect()
	if err != nil {
		return err
	}
	defer cancel()
	defer conn.Close()
	cs, err := nmimport.List(ctx, conn)
	if err != nil {
		return err
	}
	var ok, other []nmimport.Connection
	for _, c := range cs {
		if c.Importable() {
			ok = append(ok, c)
		} else {
			other = append(other, c)
		}
	}
	if len(ok) == 0 {
		fmt.Println("no NetworkManager OpenVPN, OpenConnect or WireGuard connections")
	} else {
		fmt.Println("NetworkManager connections you can import (sudo vpncell import --from-nm <connection> <name>):")
		for _, c := range ok {
			fmt.Printf("  %-30s %-10s %s\n", safe(c.ID), c.Kind, c.UUID)
		}
	}
	for _, c := range other {
		fmt.Printf("not supported: %s (%s)\n", safe(c.ID), c.Kind)
	}
	return nil
}

// safe shows a connection name with control characters escaped.
func safe(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Sprintf("%q", s)
	}
	return s
}

// buildImportNM builds the import request for NetworkManager connection
// conn as profile name.
func buildImportNM(name, connName, authFile string, tlsAuth bool, oc *ocFlags) (*control.ImportRequest, error) {
	if tlsAuth {
		return nil, fmt.Errorf("--tls-auth is for config files; a NetworkManager connection already says whether it uses tls-auth or tls-crypt")
	}
	conn, ctx, cancel, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer conn.Close()
	cs, err := nmimport.List(ctx, conn)
	if err != nil {
		return nil, err
	}
	c, err := nmimport.Find(cs, connName)
	if err != nil {
		return nil, err
	}
	r, err := nmimport.Read(ctx, conn, c)
	if err != nil {
		return nil, err
	}
	if r.Kind == "openconnect" {
		if authFile != "" {
			return nil, fmt.Errorf("--auth-file is for OpenVPN; for an OpenConnect connection use --password-file")
		}
		return buildImportNMOpenConnect(name, c, r, oc)
	}
	if oc.used() {
		return nil, fmt.Errorf("--servercert, --login-user and the other OpenConnect options apply to NetworkManager OpenConnect connections only; %q is %s", safe(c.ID), c.Kind)
	}
	if r.NeedsAuth && authFile == "" {
		return nil, fmt.Errorf("NetworkManager connection %q needs a username and password, and %s; pass --auth-file FILE (two lines: username, password)", safe(c.ID), r.AuthWhy)
	}
	req := &control.ImportRequest{Name: name, Kind: r.Kind, Config: r.Config, Files: map[string]string{}}
	for ref, p := range r.Files {
		content, err := readLimited(p)
		if err != nil {
			return nil, fmt.Errorf("NetworkManager connection %q: %w", safe(c.ID), err)
		}
		req.Files[ref] = content
	}
	switch {
	case authFile != "":
		if req.AuthFile, err = readLimited(authFile); err != nil {
			return nil, err
		}
	case r.Auth != "":
		req.AuthFile = r.Auth
	}
	fmt.Fprintf(os.Stdout, "read NetworkManager connection %q (%s)\n", safe(c.ID), r.Summary)
	return req, nil
}

// buildImportNMOpenConnect imports a NetworkManager-openconnect connection:
// the gateway, protocol, user group and user name, DTLS, and the client
// certificate files; the server certificate pin comes from `--servercert`
// or from the certificate the gateway shows (trust on first use), as for
// `--openconnect`. No secret is read from NetworkManager: the profile logs
// in with `vpncell login` (or a certificate, or a --password-file you give).
func buildImportNMOpenConnect(name string, c nmimport.Connection, r *nmimport.Result, oc *ocFlags) (*control.ImportRequest, error) {
	nm := r.OpenConnect
	o := oc.withNM(nm)
	// The files are read as root from paths an unprivileged user chose in
	// their own connection: say which, and never read vpncell's own.
	for _, f := range []string{o.cert, o.key} {
		if f == "" {
			continue
		}
		if real, err := filepath.EvalSymlinks(f); err == nil {
			f = real
		}
		if f == "/etc/vpncell" || strings.HasPrefix(f, "/etc/vpncell/") {
			return nil, fmt.Errorf("NetworkManager connection %q names %s, which is inside /etc/vpncell; refusing to read it", safe(c.ID), safe(f))
		}
	}
	fmt.Fprintf(os.Stdout, "read NetworkManager connection %q (%s)\n", safe(c.ID), r.Summary)
	for _, f := range []string{o.cert, o.key} {
		if f != "" {
			fmt.Printf("  reading %s\n", safe(f))
		}
	}
	req, err := o.build(name)
	if err != nil {
		return nil, fmt.Errorf("NetworkManager connection %q: %w", safe(c.ID), err)
	}
	if len(nm.NotCarried) > 0 {
		fmt.Println("not carried over from NetworkManager:")
		for _, n := range nm.NotCarried {
			fmt.Println("  " + n)
		}
	}
	if o.login == "interactive" {
		fmt.Println("no password was copied from NetworkManager; you sign in with `vpncell login " + name + "`." +
			" If the gateway uses single sign-on, import again with --replace --login sso.")
	}
	return req, nil
}
