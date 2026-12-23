package ikev2

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/strongswan/govici/vici"
)

// Shared secrets and charon (DESIGN.md §4.6.7). One charon serves every
// profile, and it looks secrets up by identity, so each is loaded with an
// id of the profile and with the identities it belongs to as owners.

// SecretID is the vici id of a profile's PSK or password. It needs no
// file: a later daemon can unload it by name.
func SecretID(p string) string { return "vpncell-" + p + "-secret" }

// owners are the identities a profile's secret belongs to: its own and the
// gateway's.
func owners(p *profile.Profile) []string {
	o := &p.IKEv2
	var out []string
	id := o.LocalIdentity()
	if o.EAPIdentity != "" {
		id = o.EAPIdentity // charon looks the password up by the EAP identity
	}
	if id != "" {
		out = append(out, id)
	}
	return append(out, o.RemoteIdentity())
}

// loadSecret gives charon the profile's PSK or password.
func loadSecret(ctx context.Context, s *vici.Session, p *profile.Profile, c *Credentials) error {
	typ, data := "IKE", c.PSK
	if profile.IKEPasswordAuth(p.IKEv2.Auth) {
		typ, data = "EAP", c.Password
	}
	_, err := viciCall(ctx, s, "load-shared", msg("id", SecretID(p.Name), "type", typ, "data", data, "owners", owners(p)))
	return err
}

// unloadSecret takes the profile's secret out of charon (an error only
// says that there was none).
func unloadSecret(ctx context.Context, s *vici.Session, name string) {
	viciCall(ctx, s, "unload-shared", msg("id", SecretID(name)))
}

// gatewayProved reports whether a line of charon's log for this attempt
// says that the gateway proved the profile's remote identity with its
// certificate.
//
// It guards the password. MSCHAPv2 can be attacked offline by whoever
// sees one exchange, so it may only be spoken to the real gateway. charon
// does not see to that: a gateway may leave its certificate out ("EAP-only",
// RFC 5998), and charon then checks after the exchange whether the method
// was mutual (test/ikspike, TestLogins). So the daemon loads the password
// only after this line. If it comes too late, charon finds no password and
// the attempt fails: nothing is sent. receive_delay in strongswan.conf
// (for IKE_AUTH responses) leaves time for it. A gateway that puts its
// certificate and the challenge in one message leaves none: vpncell cannot
// log in there (ReasonWithheld).
//
// The gateway chooses parts of the log (identities, certificate subjects),
// so the line must match from its first to its last character. charon
// writes it only for a certificate it trusts, and checks the pinned CA
// before it handles the next message.
func gatewayProved(line, remoteID string) bool {
	rest, ok := strings.CutPrefix(line, "authentication of '")
	if !ok || len(rest) <= len(remoteID) {
		return false
	}
	id := rest[:len(remoteID)]
	if a, err := netip.ParseAddr(remoteID); err == nil {
		// Addresses are printed in their canonical form.
		c := a.Unmap().String()
		if len(rest) <= len(c) {
			return false
		}
		id, remoteID = rest[:len(c)], c
	}
	if !strings.EqualFold(id, remoteID) {
		return false
	}
	scheme, ok := strings.CutPrefix(rest[len(remoteID):], "' with ")
	if !ok {
		return false
	}
	if scheme, ok = strings.CutSuffix(scheme, " successful"); !ok {
		return false
	}
	return certSchemeRE.MatchString(scheme)
}

// certSchemeRE matches what charon names a certificate login: the methods
// of RFC 7296 and the signature schemes of RFC 7427. Not "pre-shared key"
// and not "EAP".
var certSchemeRE = regexp.MustCompile(`^((RSA|ECDSA-(256|384|521)) signature|RSA_EMSA_[A-Z0-9_]+|ECDSA_WITH_[A-Z0-9_]+|ECDSA-(256|384|521)|ED25519|ED448)$`)

// secretSent reports whether a line of charon's log says that charon wrote a
// message with the password in it (EAP-GTC) or made from it (EAP-MSCHAPv2).
// From then on the login needs it no more. charon would answer another
// request with it, so the daemon takes it away: a gateway that wants a second
// secret must not get the first one again, as a wrong code.
func secretSent(line string) bool {
	if !strings.HasPrefix(line, "generating IKE_AUTH request ") {
		return false
	}
	f := strings.Fields(line)
	return slices.Contains(f, "EAP/RES/GTC") || slices.Contains(f, "EAP/RES/MSCHAPV2")
}

// login is what charon uses to choose a credential for a profile, kept in
// memory while the profile is up: charon chooses by identity among all it
// has loaded, not by connection.
type login struct {
	auth   string
	owners []string
	secret string
	// certificate logins: the certificate, the identity vpncell sends and
	// every name of the certificate.
	cert  string
	id    string
	names []string
}

func loginOf(p *profile.Profile, c *Credentials) login {
	l := login{auth: p.IKEv2.Auth, id: p.IKEv2.LocalID}
	// A typed password is not kept here, and need not be: a password is in
	// charon only during its own login (enterLogin), and a one-time code
	// differs every time.
	if p.IKEv2.Interactive() {
		return l
	}
	if l.secret = c.PSK + c.Password; l.secret != "" {
		l.owners = owners(p)
	}
	if len(c.Certs) > 0 {
		l.cert = c.Certs[0]
		if b, _ := pem.Decode([]byte(c.Certs[0])); b != nil {
			if cert, err := x509.ParseCertificate(b.Bytes); err == nil {
				l.names = certNames(cert)
			}
		}
		if l.id == "" && len(l.names) > 0 {
			l.id = l.names[0] // the subject
		}
	}
	return l
}

// certNames returns the names charon finds a certificate by: the subject
// first, then the alternative names.
func certNames(c *x509.Certificate) []string {
	out := append([]string{c.Subject.String()}, c.DNSNames...)
	out = append(out, c.EmailAddresses...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func hasFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

func subsetFold(a, b []string) bool {
	for _, v := range a {
		if !hasFold(b, v) {
			return false
		}
	}
	return len(a) > 0
}

// conflict says why charon could use one login's credential for the other
// ("" if it cannot). Both ways round.
func conflict(a, b login) string {
	if a.auth == b.auth && a.secret != "" && a.secret != b.secret &&
		(subsetFold(a.owners, b.owners) || subsetFold(b.owners, a.owners)) {
		return "the same identities with a different secret"
	}
	// EAP-TLS takes any loaded certificate with the identity's name.
	tls := func(a, b login) bool {
		return a.auth == profile.IKEAuthEAPTLS && b.cert != "" && b.cert != a.cert && hasFold(b.names, a.id)
	}
	if tls(a, b) || tls(b, a) {
		return "a different client certificate for the same identity"
	}
	return ""
}

// claim records a profile's login, or refuses it when charon could mix it
// up with the one of another profile that is up. Callers hold b.mu.
func (b *Backend) claim(name string, l login) error {
	for other, o := range b.logins {
		if other == name {
			continue
		}
		if why := conflict(l, o); why != "" {
			return fmt.Errorf("profile %s is up and has %s; strongSwan chooses credentials by identity and could send one gateway the other's. Bring %s down first, or give the two profiles different identities", other, why, other)
		}
	}
	b.logins[name] = l
	return nil
}

// enterLogin waits until no other profile is logging in with a password
// that charon could take for this one's, and returns the function that ends
// this login.
//
// charon uses a secret when *either* owner matches (the best match wins),
// so a password of the same user at another gateway would do. While a
// profile's gateway has not proved itself, no such password may be loaded,
// or that gateway would get a response made with it.
func (b *Backend) enterLogin(ctx context.Context, name string, own []string) (leave func(), err error) {
	for {
		b.inMu.Lock()
		busy := ""
		for other, o := range b.inLogin {
			for _, id := range own {
				if other != name && hasFold(o, id) {
					busy = other
				}
			}
		}
		if busy == "" {
			b.inLogin[name] = own
			b.inMu.Unlock()
			return func() {
				b.inMu.Lock()
				delete(b.inLogin, name)
				b.inMu.Unlock()
			}, nil
		}
		b.inMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("profile %s is logging in with the same user name or gateway; vpncell does one such login at a time", busy)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// keyInUse reports whether another profile's loaded key has this vici id
// (two profiles may use the same key).
func keyInUse(name, id string) bool {
	paths, _ := filepath.Glob(KeyIDPath("*"))
	for _, p := range paths {
		if p == KeyIDPath(name) {
			continue
		}
		if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) == id {
			return true
		}
	}
	return false
}

// eapPlugins are the strongSwan plugins of the EAP logins and the Ubuntu
// packages that ship them. charon-systemd does not depend on those.
var eapPlugins = map[string][]struct{ plugin, pkg string }{
	profile.IKEAuthEAPMSCHAPv2: {{"eap-identity", "libcharon-extra-plugins"}, {"eap-mschapv2", "libcharon-extauth-plugins"}},
	profile.IKEAuthEAPGTC:      {{"eap-identity", "libcharon-extra-plugins"}, {"eap-gtc", "libcharon-extra-plugins"}},
	profile.IKEAuthEAPTLS:      {{"eap-identity", "libcharon-extra-plugins"}, {"eap-tls", "libcharon-extra-plugins"}},
}

var pluginDir = "/usr/lib/ipsec/plugins"

// MissingPlugins names the packages to install for a login method.
func MissingPlugins(auth string) []string {
	var pkgs []string
	for _, p := range eapPlugins[auth] {
		if _, err := os.Stat(filepath.Join(pluginDir, "libstrongswan-"+p.plugin+".so")); err != nil && !hasFold(pkgs, p.pkg) {
			pkgs = append(pkgs, p.pkg)
		}
	}
	return pkgs
}

// ErrMissingPlugins is the message for MissingPlugins.
func ErrMissingPlugins(auth string, pkgs []string) error {
	return fmt.Errorf("auth = %q needs strongSwan plugins that are not installed: run `sudo apt install %s`", auth, strings.Join(pkgs, " "))
}

// pluginsLoaded reports whether the running charon has a method's plugins:
// one that was started before they were installed (or by an older vpncell)
// does not.
func pluginsLoaded(ctx context.Context, s *vici.Session, auth string) (bool, error) {
	if len(eapPlugins[auth]) == 0 {
		return true, nil
	}
	out, err := viciCall(ctx, s, "stats", nil)
	if err != nil {
		return false, err
	}
	have := list(out.Get("plugins"))
	for _, p := range eapPlugins[auth] {
		if !hasFold(have, p.plugin) {
			return false, nil
		}
	}
	return true, nil
}
