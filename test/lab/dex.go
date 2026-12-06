package lab

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Under /opt/vpncell-lab, from test/scripts/lab-setup.sh (DESIGN.md §15.5).
const (
	OcservSSOBin = "/opt/vpncell-lab/ocserv-1.6.0/sbin/ocserv"
	DexBin       = "/opt/vpncell-lab/bin/dex"
	// DexPort and the issuer: ocserv, inside the lab namespace, reaches Dex
	// at 127.0.0.1; the provider must be reached at the address it announces
	// as its issuer (the OIDC documentation of ocserv).
	DexPort   = 5556
	dexIssuer = "http://127.0.0.1:5556/dex"
)

// setupSSO prepares the SSO variant of an ocserv lab server: Dex in the
// lab namespace (static client for ocserv, one generated account), a
// forwarder to it on the host loopback, ocserv 1.6's OIDC config, and the
// auth line. It returns the auth line for ocserv.conf.
func (s *Server) setupSSO(dir string, port int) (string, error) {
	for _, b := range []string{OcservSSOBin, DexBin} {
		if st, err := os.Stat(b); err != nil || st.Mode()&0o111 == 0 {
			return "", fmt.Errorf("%s is missing: run test/scripts/lab-setup.sh", b)
		}
	}
	s.ocBin = OcservSSOBin
	s.SSOUser = "vcsso-" + randHex(3)
	s.SSOLogin = s.SSOUser + "@lab.test" // Dex's local login takes the email address
	s.SSOPassword = randPassword()
	hash, err := bcrypt.GenerateFromPassword([]byte(s.SSOPassword), 10) // Dex refuses a lower cost
	if err != nil {
		return "", err
	}
	redirect := "https://" + s.Gateway + "/sso/callback"
	if port != 443 {
		redirect = "https://" + net.JoinHostPort(s.Gateway, fmt.Sprint(port)) + "/sso/callback"
	}
	q := func(v string) string { b, _ := json.Marshal(v); return string(b) } // YAML accepts JSON strings
	conf := strings.Join([]string{
		"issuer: " + q(dexIssuer),
		"storage: {type: memory}",
		"web: {http: 127.0.0.1:" + fmt.Sprint(DexPort) + "}",
		"oauth2: {skipApprovalScreen: true}",
		"logger: {level: info, format: text}",
		"enablePasswordDB: true",
		"staticClients:",
		"- id: ocserv-lab",
		"  name: ocserv lab",
		"  public: true",
		"  redirectURIs: [" + q(redirect) + "]",
		"staticPasswords:",
		"- email: " + q(s.SSOLogin),
		"  hash: " + q(string(hash)),
		"  username: " + q(s.SSOUser),
		"  userID: " + q("0b1c2d3e-0000-4000-8000-"+randHex(6)),
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "dex.yaml"), []byte(conf), 0o600); err != nil {
		return "", err
	}
	// 0600 like ocserv.log: Dex's log has the account's name.
	logf, err := os.OpenFile(filepath.Join(dir, "dex.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer logf.Close()
	dx := exec.Command("ip", "netns", "exec", NetnsPrefix+s.Name, DexBin, "serve", filepath.Join(dir, "dex.yaml"))
	dx.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	dx.Dir = dir
	dx.Stdout, dx.Stderr = logf, logf
	pr, err := startProc(dx)
	if err != nil {
		return "", err
	}
	s.procs = append(s.procs, pr)
	ready := false
	for i := 0; i < 100 && !ready; i++ {
		select {
		case <-pr.done:
			i = 100
			continue
		default:
		}
		// A plain dial and a hand-written request on this thread: net/http
		// would dial from other threads, which are in the host namespace.
		inNS(s.Name, func() error {
			c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(DexPort)), time.Second)
			if err != nil {
				return nil
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			fmt.Fprintf(c, "GET /dex/.well-known/openid-configuration HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
			line, _ := bufio.NewReader(c).ReadString('\n')
			ready = strings.Contains(line, " 200 ")
			return nil
		})
		if !ready {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !ready {
		out, _ := os.ReadFile(filepath.Join(dir, "dex.log"))
		return "", fmt.Errorf("dex in lab server %s did not come up:\n%s", s.Name, out)
	}
	s.DexAddr = net.JoinHostPort(s.Gateway, fmt.Sprint(DexPort))
	f, err := newForwarder(s.Name, s.DexAddr, net.JoinHostPort("127.0.0.1", fmt.Sprint(DexPort)), true, false)
	if err != nil {
		return "", fmt.Errorf("forwarder to dex on %s: %w", s.DexAddr, err)
	}
	s.fwd = append(s.fwd, f)
	// For debugging by hand (labcmd): the account and Dex's host address.
	env := fmt.Sprintf("SSO_USER=%s\nSSO_PASSWORD=%s\nDEX_ADDR=%s\nGATEWAY=%s\n", s.SSOLogin, s.SSOPassword, s.DexAddr, s.Gateway)
	if err := os.WriteFile(filepath.Join(dir, "sso.env"), []byte(env), 0o600); err != nil {
		return "", err
	}
	oidc := map[string]any{
		"openid_configuration_url": dexIssuer + "/.well-known/openid-configuration",
		// ocserv asks for scope "openid" only; "sub" is always in the token.
		"user_name_claim": "sub",
		"required_claims": map[string]string{"iss": dexIssuer},
		"client_id":       "ocserv-lab",
		"redirect_uri":    redirect,
	}
	b, _ := json.Marshal(oidc)
	if err := os.WriteFile(filepath.Join(dir, "oidc.json"), b, 0o600); err != nil {
		return "", err
	}
	// ocserv's workers run as nobody and read the OIDC config.
	os.Chmod(filepath.Join(dir, "oidc.json"), 0o644)
	return fmt.Sprintf(`auth = "oidc[config=%s/oidc.json,mode=browser]"`, dir), nil
}
