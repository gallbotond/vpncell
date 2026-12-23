package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/nmimport"
)

// ssFlags are the options of `import --from-nm` for a strongSwan (IKEv2)
// connection; --login-user, --password-file, --cert and --key are shared with
// OpenConnect (ocFlags).
type ssFlags struct {
	ca, auth, pskFile string
}

func addSSFlags(fs *flag.FlagSet) *ssFlags {
	s := &ssFlags{}
	fs.StringVar(&s.ca, "ca", "", "--from-nm, IKEv2: the CA certificate of the gateway (PEM or DER), if the connection has none")
	fs.StringVar(&s.auth, "auth", "", "--from-nm, IKEv2: the EAP method of a password login: eap-mschapv2 (default) or eap-gtc")
	fs.StringVar(&s.pskFile, "psk-file", "", "--from-nm, IKEv2: file whose first line is the pre-shared key (stored root-only)")
	return s
}

func (s *ssFlags) used() bool { return s.ca != "" || s.auth != "" || s.pskFile != "" }

// buildImportNMStrongSwan imports a NetworkManager-strongswan connection
// (DESIGN.md §10.2). No secret is read from NetworkManager: a password is
// typed at `vpncell login` or given with --password-file, a pre-shared key
// with --psk-file. The connection's files are read as whoever could choose
// their paths; those named on the command line as root.
func buildImportNMStrongSwan(name string, c nmimport.Connection, r *nmimport.Result, oc *ocFlags, ss *ssFlags) (*control.ImportRequest, error) {
	fail := func(format string, a ...any) (*control.ImportRequest, error) {
		return nil, fmt.Errorf("NetworkManager connection %q: %w", safe(c.ID), fmt.Errorf(format, a...))
	}
	s := r.StrongSwan
	if oc.protocol != "" || len(oc.servercert) > 0 || len(oc.allowHosts) > 0 || oc.usergroup != "" || oc.login != "" || oc.noDTLS || oc.reconnect != 0 {
		return fail("it is an IKEv2 connection; of the login options it takes --ca, --auth, --login-user, --password-file, --psk-file, --cert and --key")
	}
	if ss.auth != "" {
		if err := s.SetAuth(ss.auth); err != nil {
			return nil, err
		}
	}
	for _, f := range []struct{ flag, val, key string }{
		{"--ca", ss.ca, "ca"}, {"--psk-file", ss.pskFile, "psk_file"}, {"--password-file", oc.passwordFile, "password_file"},
		{"--login-user", oc.loginUser, "eap_identity"}, {"--cert", oc.cert, "cert"}, {"--key", oc.key, "key"},
	} {
		if f.val != "" && !s.NeedsKey(f.key) {
			return fail("%s is not used with its login (%s)", f.flag, s.Auth)
		}
	}
	if oc.loginUser != "" {
		s.EAPIdentity = oc.loginUser
	}
	if s.NeedsKey("eap_identity") && s.EAPIdentity == "" {
		return fail("it has no user name; pass --login-user NAME")
	}
	if s.NeedsKey("psk_file") && ss.pskFile == "" {
		return fail("it uses a pre-shared key, which vpncell does not read from NetworkManager; pass --psk-file FILE")
	}
	if s.NeedsKey("ca") && s.CA == "" && ss.ca == "" {
		return fail("it names no certificate, so NetworkManager trusts every CA of this computer; vpncell trusts only the CA you name: pass --ca FILE (the CA certificate of the gateway)")
	}

	readers := nmFileReaders(r.Owners, os.Getenv("SUDO_USER"))
	files := map[string]string{}
	var read []string
	for _, f := range []struct{ key, ref, flag, nm string }{
		{"ca", nmimport.SSCAFile, ss.ca, s.CA},
		{"cert", nmimport.SSCertFile, oc.cert, s.Cert},
		{"key", nmimport.SSKeyFile, oc.key, s.Key},
		{"psk_file", nmimport.SSPSKFile, ss.pskFile, ""},
		{"password_file", nmimport.SSPasswordFile, oc.passwordFile, ""},
	} {
		if !s.NeedsKey(f.key) || f.flag == "" && f.nm == "" {
			continue
		}
		var content string
		var err error
		if f.flag != "" {
			content, err = readLimited(f.flag)
		} else {
			if err := notVpncellFile(f.nm); err != nil {
				return fail("%w", err)
			}
			read = append(read, f.nm)
			content, err = readNMFile(f.nm, readers)
		}
		if err != nil {
			return fail("%w", err)
		}
		if f.key == "ca" || f.key == "cert" {
			content = certToPEM(content)
		}
		if f.key == "ca" && !isCA(content) {
			return fail("its certificate is not a CA certificate (NetworkManager also takes the gateway's own certificate); vpncell checks the gateway against its CA: pass --ca FILE")
		}
		files[f.ref] = content
	}
	text, err := s.Render(oc.passwordFile != "")
	if err != nil {
		return fail("%w", err)
	}

	fmt.Fprintf(os.Stdout, "read NetworkManager connection %q (%s)\n", safe(c.ID), r.Summary)
	for _, f := range read {
		fmt.Printf("  reading %s\n", safe(f))
	}
	if len(s.NotCarried) > 0 {
		fmt.Println("not carried over from NetworkManager:")
		for _, n := range s.NotCarried {
			fmt.Println("  " + n)
		}
	}
	if s.NeedsKey("password_file") && oc.passwordFile == "" {
		fmt.Println("no password was copied from NetworkManager; you type it with `vpncell login " + name + "`")
	}
	return &control.ImportRequest{Name: name, Kind: "ikev2", Config: text, Files: files}, nil
}

// notVpncellFile refuses a path from a NetworkManager connection that leads
// into /etc/vpncell, also when the import reads as root.
func notVpncellFile(f string) error {
	real := filepath.Clean(f)
	if r, err := filepath.EvalSymlinks(f); err == nil {
		real = r
	}
	if real == "/etc/vpncell" || strings.HasPrefix(real, "/etc/vpncell/") {
		return fmt.Errorf("it names %s, which is inside /etc/vpncell; refusing to read it", safe(real))
	}
	return nil
}

// certToPEM turns a DER certificate into PEM (NetworkManager takes both);
// anything else is left for the importer to judge.
func certToPEM(s string) string {
	if strings.Contains(s, "-----BEGIN") {
		return s
	}
	c, err := x509.ParseCertificate([]byte(s))
	if err != nil {
		return s
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// isCA is false only for a file whose first certificate is readable and is
// not a CA's.
func isCA(pemText string) bool {
	b, _ := pem.Decode([]byte(pemText))
	if b == nil || b.Type != "CERTIFICATE" {
		return true
	}
	c, err := x509.ParseCertificate(b.Bytes)
	return err != nil || c.IsCA
}
