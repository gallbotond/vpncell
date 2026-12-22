//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/test/lab"
	"github.com/godbus/dbus/v5"
)

// nmOpenConnectConnection adds an inactive NetworkManager OpenConnect
// connection (autoconnect off, never activated) over D-Bus and deletes it when
// the test ends. NetworkManager-openconnect need not be installed: the
// connection is only read. secrets, if given, are stored in the connection
// like the plugin's auth dialog does (cookie, remembered form answers).
func nmOpenConnectConnection(t *testing.T, name string, data, secrets map[string]string) {
	t.Helper()
	if !strings.HasPrefix(name, "t-") {
		t.Fatalf("NetworkManager test connections must be named t-…, not %q", name)
	}
	vpn := map[string]dbus.Variant{
		"service-type": dbus.MakeVariant("org.freedesktop.NetworkManager.openconnect"),
		"data":         dbus.MakeVariant(data),
	}
	if len(secrets) > 0 {
		vpn["secrets"] = dbus.MakeVariant(secrets)
	}
	settings := map[string]map[string]dbus.Variant{
		"connection": {"id": dbus.MakeVariant(name), "uuid": dbus.MakeVariant(newUUID()), "type": dbus.MakeVariant("vpn"), "autoconnect": dbus.MakeVariant(false)},
		"vpn":        vpn,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	run("", "nmcli", "connection", "delete", name) // left over from an aborted run
	var path dbus.ObjectPath
	if err := c.Object("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager/Settings").
		CallWithContext(ctx, "org.freedesktop.NetworkManager.Settings.AddConnection", 0, settings).Store(&path); err != nil {
		t.Fatalf("AddConnection: %v", err)
	}
	t.Cleanup(func() {
		if out, err := run("", "nmcli", "connection", "delete", name); err != nil {
			t.Errorf("nmcli connection delete %s: %v %s", name, err, out)
		}
	})
	if out, _ := run("", "nmcli", "-g", "GENERAL.STATE", "connection", "show", name); strings.TrimSpace(out) != "" {
		t.Fatalf("%s is active", name)
	}
}

// OC7 (#88): `import --from-nm` for NetworkManager-openconnect connections.
// A connection with a client certificate becomes a certificate profile that
// connects to the lab gateway; one without becomes an interactive profile
// (nothing is copied from NetworkManager: the connection's cookie never
// reaches /etc/vpncell); a connection that needs Cisco Secure Desktop, a
// proxy or a token is refused. The connections are never activated.
func TestImportFromNMOpenConnect(t *testing.T) {
	needOC(t)
	requireNM(t)
	const name, idx = "nmoc", 47
	s := ocVariant(t, name, idx, lab.OcservOptions{CertAuth: true})
	cookie := "made-up-session-cookie-" + rand.Text()
	// The login form's remembered user name, made up at runtime.
	formUser := "u" + strings.ToLower(rand.Text()[:8])

	t.Run("certificate", func(t *testing.T) {
		const conn, p = "t-nmoc", "t-fromnmoc"
		// The lab's files are root-only; the connection's must be readable
		// by the user running sudo (issue #134), so it names copies.
		dir := t.TempDir()
		cert, key := filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
		for src, dst := range map[string]string{s.ClientCert: cert, s.ClientKey: key} {
			if err := os.WriteFile(dst, []byte(mustRead(t, src)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		nmOpenConnectConnection(t, conn, map[string]string{
			"gateway": s.URL, "authtype": "cert", "protocol": "anyconnect", "usercert": cert, "userkey": key,
			"cacert": s.ClientCert, "mtu": "1300", "prevent_invalid_cert": "yes", "stoken_source": "disabled", "enable_csd_trojan": "no",
		}, map[string]string{"cookie": cookie, "form:main:username": formUser})
		defer removeProfile(t, p)
		before := nmData(t, conn)

		r := root(t, "import", "--from-nm")
		if r.code != 0 || !strings.Contains(r.stdout, conn) || !strings.Contains(r.stdout, "openconnect") {
			t.Fatalf("list: %v", r)
		}
		if su := os.Getenv("SUDO_USER"); su != "" && su != "root" {
			// Root-only so far: refused, and nothing is imported.
			if r := root(t, "import", "--from-nm", "--user", userAllowed, "--servercert", s.Pin, conn, p); r.code == 0 || !strings.Contains(r.stderr, su+" cannot read "+cert) {
				t.Fatalf("import of a root-only certificate: %v", r)
			}
			if _, err := os.Stat("/etc/vpncell/profiles.d/" + p + ".toml"); err == nil {
				t.Fatalf("a refused import left %s", p)
			}
			for _, d := range []string{filepath.Dir(dir), dir} {
				if err := os.Chmod(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if out, err := run("", "chown", su, cert, key); err != nil {
				t.Fatalf("chown: %v %s", err, out)
			}
		}
		// Not interactive in the test: the pin must be given.
		if r := root(t, "import", "--from-nm", "--user", userAllowed, conn, p); r.code == 0 || !strings.Contains(r.stderr, "--servercert") {
			t.Fatalf("import without a pin: %v", r)
		}
		r = root(t, "import", "--from-nm", "--user", userAllowed, "--servercert", s.Pin, conn, p)
		if r.code != 0 {
			t.Fatalf("import --from-nm: %v", r)
		}
		for _, want := range []string{
			`read NetworkManager connection "t-nmoc" (OpenConnect, anyconnect, certificate login)`,
			"not carried over from NetworkManager:", "mtu:", "cacert:",
			"profile t-fromnmoc imported to /etc/vpncell/profiles.d/t-fromnmoc.toml",
			"login certificate",
		} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("output lacks %q:\n%s", want, r.stdout)
			}
		}
		prof := mustRead(t, "/etc/vpncell/profiles.d/"+p+".toml")
		for _, want := range []string{`backend`, `openconnect`, s.URL, s.Pin, `login       = "certificate"`} {
			if !strings.Contains(prof, want) {
				t.Errorf("profile lacks %q:\n%s", want, prof)
			}
		}
		for _, f := range []string{"cert.pem", "key.pem"} {
			st, err := os.Stat("/etc/vpncell/secrets/" + p + "/" + f)
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v %v", f, st, err)
			}
		}
		assertNoSecret(t, p, cookie)
		ensureUp(t, p)
		if st := statusOf(t, p); st.State != "up" {
			t.Fatalf("status %+v", st)
		}
		if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+name) {
			t.Fatalf("through %s: %v", p, r)
		}
		ensureDown(t, p)
		if after := nmData(t, conn); after != before {
			t.Errorf("NetworkManager connection changed:\nbefore %s\nafter  %s", before, after)
		}
	})

	t.Run("password", func(t *testing.T) {
		const conn, p = "t-nmoc-pw", "t-fromnmocpw"
		nmOpenConnectConnection(t, conn, map[string]string{
			"gateway": strings.TrimSuffix(s.URL, "/") + "/staff", "authtype": "password", "stoken_source": "disabled",
		}, map[string]string{"cookie": cookie, "form:main:username": formUser, "form:main:group_list": "Staff"})
		defer removeProfile(t, p)
		r := root(t, "import", "--from-nm", "--user", userAllowed, "--servercert", s.Pin, conn, p)
		if r.code != 0 {
			t.Fatalf("import --from-nm: %v", r)
		}
		for _, want := range []string{"(OpenConnect, anyconnect, interactive login)", "no password was copied from NetworkManager", "login interactive", "gateway user " + formUser, "user group Staff"} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("output lacks %q:\n%s", want, r.stdout)
			}
		}
		prof := mustRead(t, "/etc/vpncell/profiles.d/"+p+".toml")
		if !strings.Contains(prof, `login       = "interactive"`) || !strings.Contains(prof, "/staff") {
			t.Errorf("profile:\n%s", prof)
		}
		assertNoSecret(t, p, cookie)
		// Flags win: the same connection as a single-sign-on profile.
		r = root(t, "import", "--from-nm", "--replace", "--user", userAllowed, "--servercert", s.Pin, "--login", "sso", "--login-user", "bob", conn, p)
		if r.code != 0 || !strings.Contains(mustRead(t, "/etc/vpncell/profiles.d/"+p+".toml"), `login       = "sso"`) {
			t.Fatalf("--login sso: %v", r)
		}
	})

	t.Run("refused", func(t *testing.T) {
		for _, c := range []struct {
			conn string
			data map[string]string
			want string
		}{
			{"t-nmoc-csd", map[string]string{"gateway": s.URL, "enable_csd_trojan": "yes"}, "Secure Desktop"},
			{"t-nmoc-proxy", map[string]string{"gateway": s.URL, "proxy": "proxy.example.com:3128"}, "proxy"},
			{"t-nmoc-token", map[string]string{"gateway": s.URL, "stoken_source": "totp"}, "software token"},
			{"t-nmoc-unk", map[string]string{"gateway": s.URL, "frobnicate": "1"}, "frobnicate"},
		} {
			nmOpenConnectConnection(t, c.conn, c.data, nil)
			r := root(t, "import", "--from-nm", "--servercert", s.Pin, c.conn, "t-fromnmocbad")
			if r.code == 0 || !strings.Contains(r.stderr, c.want) {
				t.Errorf("%s: %v", c.conn, r)
			}
			if _, err := os.Stat("/etc/vpncell/profiles.d/t-fromnmocbad.toml"); err == nil {
				removeProfile(t, "t-fromnmocbad")
				t.Errorf("%s: a failed import left a profile", c.conn)
			}
		}
		// OpenConnect options do not apply to the other kinds.
		nmWireGuardConnection(t, "t-nmoc-wg", theLab.Servers["wg1"].ClientConfig)
		if r := root(t, "import", "--from-nm", "--login", "sso", "t-nmoc-wg", "t-fromnmocwg"); r.code == 0 || !strings.Contains(r.stderr, "OpenConnect") {
			t.Errorf("OpenConnect flag with a WireGuard connection: %v", r)
		}
	})
}

// assertNoSecret checks that a value from the NetworkManager connection
// (its session cookie) is nowhere in the profile or its secrets.
func assertNoSecret(t *testing.T, p, secret string) {
	t.Helper()
	files := []string{"/etc/vpncell/profiles.d/" + p + ".toml"}
	filepath.WalkDir("/etc/vpncell/secrets/"+p, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	for _, f := range files {
		if strings.Contains(mustRead(t, f), secret) {
			t.Errorf("%s contains a value from the NetworkManager connection's secrets", f)
		}
	}
}
