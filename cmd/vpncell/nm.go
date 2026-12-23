package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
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
		fmt.Println("no NetworkManager OpenVPN, OpenConnect, IKEv2 (strongSwan) or WireGuard connections")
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
func buildImportNM(name, connName, authFile string, tlsAuth bool, oc *ocFlags, ss *ssFlags) (*control.ImportRequest, error) {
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
	if r.Kind == "ikev2" {
		if authFile != "" {
			return nil, fmt.Errorf("--auth-file is for OpenVPN; for an IKEv2 connection use --login-user and --password-file")
		}
		return buildImportNMStrongSwan(name, c, r, oc, ss)
	}
	if ss.used() {
		return nil, fmt.Errorf("--ca, --auth and --psk-file apply to NetworkManager strongSwan (IKEv2) connections only; %q is %s", safe(c.ID), c.Kind)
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
		content, err := readNMFile(p, nmFileReaders(r.Owners, os.Getenv("SUDO_USER")))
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

// nmFileReaders returns the users whose rights a NetworkManager connection's
// files are read with (issue #134; DECISIONS.md "Files an import reads"):
// whoever could choose their paths. A private connection
// (connection.permissions) can be changed by each of its users. A
// system-wide one also by local members of sudo or netdev (Ubuntu's polkit
// rule), so the administrator running `sudo vpncell import` vouches only for
// files they can read themselves. Empty means root: an import without
// SUDO_USER (`sudo env -u SUDO_USER`, or a root login; `sudo -i` keeps it).
func nmFileReaders(owners []string, sudoUser string) []string {
	if len(owners) > 0 {
		return owners
	}
	if sudoUser != "" && sudoUser != "root" {
		return []string{sudoUser}
	}
	return nil
}

// readNMFile reads path as each of readers (as root when there are none),
// so that the import, which runs as root, never stores a file that one of
// them cannot read, such as another profile's secrets or a root-only key.
func readNMFile(path string, readers []string) (string, error) {
	if len(readers) == 0 {
		return readLimited(path)
	}
	var content string
	for _, u := range readers {
		c, err := readAsUser(u, path)
		if err != nil {
			return "", fmt.Errorf("%s cannot read %s: %w (vpncell reads a NetworkManager connection's files as its users, or for a system-wide connection as the user running sudo; DECISIONS.md \"Files an import reads\")", u, path, err)
		}
		content = c
	}
	return content, nil
}

// readAsUser reads path with the rights of user name: its uid, primary
// group and supplementary groups (setpriv --init-groups, which resolves the
// user through NSS, also for directory users), with no privileges.
func readAsUser(name, path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > maxImportFile {
		return "", fmt.Errorf("%s is too large", path)
	}
	out, err := exec.Command("getent", "passwd", name).Output()
	if err != nil {
		return "", fmt.Errorf("no user %q", name)
	}
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(f) < 4 {
		return "", fmt.Errorf("no user %q", name)
	}
	uid, err1 := strconv.ParseUint(f[2], 10, 32)
	_, err2 := strconv.ParseUint(f[3], 10, 32)
	if err1 != nil || err2 != nil {
		return "", fmt.Errorf("user %q: no usable uid and gid", name)
	}
	if uid == 0 {
		return readLimited(path) // a connection private to root
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "setpriv",
		"--reuid="+f[2], "--regid="+f[3], "--init-groups", "--no-new-privs", "--inh-caps=-all", "--bounding-set=-all",
		"--", "cat", "--", path)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	b, rerr := io.ReadAll(io.LimitReader(stdout, maxImportFile+1))
	if len(b) > maxImportFile {
		cmd.Process.Kill()
		cmd.Wait()
		return "", fmt.Errorf("%s is too large", path)
	}
	if err := cmd.Wait(); err != nil || rerr != nil {
		msg := strings.TrimSpace(stderr.String())
		if i := strings.LastIndex(msg, ": "); i >= 0 {
			msg = msg[i+2:]
		}
		if msg == "" {
			msg = fmt.Sprint(err)
		}
		return "", errors.New(msg)
	}
	return string(b), nil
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
	// The connection's certificate and key are read as whoever could choose
	// their paths (readNMFile); say which files, and never read vpncell's
	// own, also when the import reads as root.
	o.nmReaders = nmFileReaders(r.Owners, os.Getenv("SUDO_USER"))
	for _, f := range []string{o.cert, o.key} {
		if f == "" {
			continue
		}
		if err := notVpncellFile(f); err != nil {
			return nil, fmt.Errorf("NetworkManager connection %q: %w", safe(c.ID), err)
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
