//go:build integration

package ikspike

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/strongswan/govici/vici"
)

func randSecret() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// TestLogins is the IK3 spike (#94): PSK, EAP-MSCHAPv2 and EAP-TLS with
// vpncell's plugin list, a CA pinned per connection, secrets bound to
// their owners, IPv6 virtual IPs, narrowed selectors, and what charon
// says for each kind of failure (the lines classify() looks for).
func TestLogins(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o711)
	hook := filepath.Join(dir, "hook.sh")
	os.WriteFile(hook, []byte("#!/bin/sh\n{ echo \"=== $PLUTO_VERB\"; env | grep -E '^PLUTO_' | sort; } >> \"$1\"\n"), 0o700)
	setupNamespaces(t)
	resp := startCharon(t, "resp", nsResp, dir, 500, 4500)
	cli := startCharonTable(t, "client", nsHost, dir, 0, 0, "routing_table = 0\n  receive_delay = 50\n  receive_delay_type = 35\n  receive_delay_request = no\n  load = "+plugins+" vcspike-missing")

	ca, otherCA := newCA(t, "vcspike CA"), newCA(t, "vcspike other CA")
	cliCert, cliKey := ca.issue(t, "client.vcspike.test", false)
	rogueCert, rogueKey := otherCA.issue(t, "client.vcspike.test", false)
	cli.loadKey(t, cliKey)
	cli.loadKey(t, rogueKey)

	resp.call(t, "load-pool", msg(t, "p4", msg(t, "addrs", "10.97.0.0/24", "dns", []string{"10.99.0.53"}, "25", []string{"0x6c61622e74657374"})))
	resp.call(t, "load-pool", msg(t, "p6", msg(t, "addrs", "fd97::/112", "dns", []string{"fd99::53"})))
	shared := func(c *charon, id, typ, data string, owners ...string) {
		c.call(t, "load-shared", msg(t, "id", id, "type", typ, "data", data, "owners", owners))
	}
	pskA, pwA, pwB := randSecret(), randSecret(), randSecret()

	// Responder connections, chosen by the gateway identity the client asks for.
	gw := func(name string, remote *vici.Message, localAuth string, pools []string, ts []string, extra ...any) {
		id := name + ".vcspike.test"
		local := msg(t, "auth", localAuth, "id", id)
		if localAuth == "pubkey" {
			cert, key := ca.issue(t, id, true)
			resp.loadKey(t, key)
			local = msg(t, "auth", localAuth, "id", id, "certs", []string{string(cert)})
		}
		kv := append([]any{"version", "2", "pools", pools, "local", local, "remote", remote,
			"children", msg(t, name, msg(t, "local_ts", ts))}, extra...)
		resp.call(t, "load-conn", msg(t, name, msg(t, kv...)))
	}
	both, v4 := []string{"p4", "p6"}, []string{"p4"}
	full := []string{"0.0.0.0/0", "::/0"}
	gw("psk", msg(t, "auth", "psk", "id", "alice"), "psk", both, full)
	gw("eapa", msg(t, "auth", "eap-mschapv2", "eap_id", "%any"), "pubkey", both, full)
	gw("eapb", msg(t, "auth", "eap-mschapv2", "eap_id", "%any"), "pubkey", both, full)
	gw("tls", msg(t, "auth", "eap-tls", "eap_id", "%any"), "pubkey", both, full)
	gw("only4", msg(t, "auth", "psk", "id", "alice"), "psk", v4, full)
	gw("split", msg(t, "auth", "psk", "id", "alice"), "psk", both, []string{"10.99.0.0/24", "10.98.0.0/16", "fd99::/64"})
	gw("nopool", msg(t, "auth", "psk", "id", "alice"), "psk", nil, full)
	// A gateway that skips its certificate (EAP-only, RFC 5998).
	gw("eaponly", msg(t, "auth", "eap-mschapv2", "eap_id", "%any"), "eap-mschapv2", both, full)
	// A gateway that sends no EAP identity request (RFC 7296 §3.16 advises
	// against it): its certificate and the MSCHAPv2 challenge come in one
	// message. It uses the IKE identity as the user name.
	gw("noid", msg(t, "auth", "eap-mschapv2", "id", "bob"), "pubkey", both, full)
	gw("strict", msg(t, "auth", "psk", "id", "alice"), "psk", both, full, "proposals", []string{"aes256-sha512-ecp521"})
	gw("cert", msg(t, "auth", "pubkey", "cacerts", []string{string(ca.caPEM)}), "pubkey", both, full)
	shared(resp, "psk-alice", "IKE", pskA, "alice")
	shared(resp, "eap-a", "EAP", pwA, "bob", "eapa.vcspike.test")
	shared(resp, "eap-noid", "EAP", pwA, "bob", "noid.vcspike.test")
	shared(resp, "eap-b", "EAP", pwB, "bob", "eapb.vcspike.test")
	resp.loadCert(t, ca.caPEM, true) // the responder's side of EAP-TLS

	shared(cli, "c-psk", "IKE", pskA, "alice", "psk.vcspike.test")
	for _, n := range []string{"only4", "split", "nopool", "strict"} {
		shared(cli, "c-"+n, "IKE", pskA, "alice", n+".vcspike.test")
	}
	shared(cli, "c-eaponly", "EAP", pwA, "bob", "eaponly.vcspike.test")
	// Same user name at two gateways with different passwords.
	shared(cli, "c-eapa", "EAP", pwA, "bob", "eapa.vcspike.test")
	shared(cli, "c-eapb", "EAP", pwB, "bob", "eapb.vcspike.test")

	pinned := func(name string, c *pki) *vici.Message {
		return msg(t, "auth", "pubkey", "id", name+".vcspike.test", "cacerts", []string{string(c.caPEM)})
	}
	psk := func(name string) *vici.Message { return msg(t, "auth", "psk", "id", name+".vcspike.test") }
	alice := func() *vici.Message { return msg(t, "auth", "psk", "id", "alice") }
	bob := func() *vici.Message { return msg(t, "auth", "eap-mschapv2", "id", "bob", "eap_id", "bob") }
	tlsNoID := func() *vici.Message { return msg(t, "auth", "eap-tls", "certs", []string{string(cliCert)}) }
	tls := func(cert []byte) *vici.Message {
		return msg(t, "auth", "eap-tls", "id", "client.vcspike.test", "certs", []string{string(cert)})
	}
	// A plugin of the list whose package is not installed does not stop
	// charon; vici's stats lists what loaded.
	if pl := cli.call(t, "stats", vici.NewMessage()).Get("plugins"); strings.Contains(fmt.Sprint(pl), "vcspike-missing") || !strings.Contains(fmt.Sprint(pl), "eap-mschapv2") {
		t.Errorf("plugins: %v", pl)
	}
	var gate func(name, line string)
	gateName := ""
	n := 0
	try := func(what, server string, local, remote *vici.Message, wantUp bool, before func(), extraConn []any, extraChild []any) {
		t.Run(what, func(t *testing.T) {
			if before != nil {
				before()
			}
			n++
			conn, hlog := fmt.Sprintf("c%d", n), filepath.Join(dir, fmt.Sprintf("hook%d.log", n))
			child := append([]any{"remote_ts", full, "if_id_in", fmt.Sprint(100 + n), "if_id_out", fmt.Sprint(100 + n), "updown", hook + " " + hlog, "start_action", "none"}, extraChild...)
			kv := append([]any{"version", "2", "remote_addrs", []string{server}, "vips", []string{"0.0.0.0", "::"},
				"local", local, "remote", remote, "children", msg(t, conn, msg(t, child...))}, extraConn...)
			cli.call(t, "load-conn", msg(t, conn, msg(t, kv...)))
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var lines []string
			var ierr error
			for m, err := range cli.sess.CallStreaming(ctx, "initiate", "control-log", msg(t, "child", conn, "ike", conn, "timeout", "8000", "loglevel", "1")) {
				if err != nil {
					ierr = err
					break
				}
				if s, ok := m.Get("msg").(string); ok {
					lines = append(lines, s)
					if gate != nil {
						gate(gateName, s)
					}
				}
			}
			env, _ := os.ReadFile(hlog)
			t.Logf("err: %v\nlog:\n  %s\nhook:\n%s", ierr, strings.Join(lines, "\n  "), env)
			if (ierr == nil) != wantUp {
				t.Errorf("up = %v, want %v", ierr == nil, wantUp)
			}
			cli.try("terminate", msg(t, "ike", conn, "force", "yes", "timeout", "2000"))
			cli.try("unload-conn", msg(t, "name", conn))
		})
	}
	ok, bad := true, false
	try("psk", respAddr4, alice(), psk("psk"), ok, nil, nil, nil)
	try("psk-over-ipv6", respAddr6, alice(), psk("psk"), ok, nil, nil, nil)
	try("ipv4-only-gateway", respAddr4, alice(), psk("only4"), ok, nil, nil, nil)
	try("split", respAddr4, alice(), psk("split"), ok, nil, nil, nil)
	try("mschapv2-a", respAddr4, bob(), pinned("eapa", ca), ok, nil, nil, nil)
	try("mschapv2-b", respAddr4, bob(), pinned("eapb", ca), ok, nil, nil, nil)
	try("eap-tls-pinned-only", respAddr4, tls(cliCert), pinned("tls", ca), ok, nil, nil, nil)
	try("eap-tls-no-id", respAddr4, tlsNoID(), pinned("tls", ca), ok, nil, nil, nil)
	// The gateway must prove its certificate before any EAP answer leaves.
	try("eap-only-gateway", respAddr4, bob(), pinned("eaponly", ca), bad, nil, nil, nil)
	// Found here: charon does not wait for that proof (it checks after EAP is
	// done), so with the password loaded the gateway gets an MSCHAPv2
	// response it can attack offline.
	if b, _ := os.ReadFile(resp.logPath()); !strings.Contains(string(b), "EAP/RES/MSCHAPV2") {
		t.Error("the responder's log shows no MSCHAPv2 response at all")
	}
	// So vpncell loads the password only when charon has verified the
	// gateway's certificate for this attempt. Without it charon sends no
	// response; with receive_delay on IKE_AUTH responses there is time to
	// load it before the challenge is processed.
	gate = func(name, line string) {
		if strings.HasPrefix(line, "authentication of '"+name+".vcspike.test' with ") && strings.HasSuffix(line, " successful") {
			s, err := vici.NewSession(vici.WithSocketPath(cli.socket()))
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			if _, err := s.Call(context.Background(), "load-shared", msg(t, "id", "c-"+name, "type", "EAP", "data", pwA, "owners", []string{"bob", name + ".vcspike.test"})); err != nil {
				t.Error(err)
			}
		}
	}
	unload := func(name string) func() {
		return func() { cli.call(t, "unload-shared", msg(t, "id", "c-"+name)) }
	}
	for i := 0; i < 20; i++ {
		gateName = "eapa"
		try("gated-password", respAddr4, bob(), pinned("eapa", ca), ok, unload("eapa"), nil, nil)
	}
	logBefore, _ := os.ReadFile(resp.logPath())
	gateName = "eaponly"
	try("gated-password-eap-only-gateway", respAddr4, bob(), pinned("eaponly", ca), bad, func() { unload("eaponly")(); unload("eapb")(); unload("eapa")() }, nil, nil)
	if b, _ := os.ReadFile(resp.logPath()); strings.Contains(string(b[len(logBefore):]), "EAP/RES/MSCHAPV2") {
		t.Errorf("an MSCHAPv2 response reached a gateway that proved nothing:\n%s", b[len(logBefore):])
	}
	// No next message to hold back: the password cannot be there in time.
	// charon sends nothing, so this fails safe, and vpncell cannot log in
	// at such a gateway.
	logBefore, _ = os.ReadFile(resp.logPath())
	gateName = "noid"
	try("gated-password-no-identity-request", respAddr4, bob(), pinned("noid", ca), bad, nil, nil, nil)
	if b, _ := os.ReadFile(resp.logPath()); strings.Contains(string(b[len(logBefore):]), "EAP/RES/MSCHAPV2") {
		t.Errorf("an MSCHAPv2 response was sent:\n%s", b[len(logBefore):])
	}
	gateName, gate = "", nil
	shared(cli, "c-noid", "EAP", pwA, "bob", "noid.vcspike.test")
	try("no-identity-request-password-loaded", respAddr4, bob(), pinned("noid", ca), ok, nil, nil, nil)
	shared(cli, "c-eapa", "EAP", pwA, "bob", "eapa.vcspike.test")
	try("cert-other-ca-pinned", respAddr4, msg(t, "auth", "pubkey", "id", "client.vcspike.test", "certs", []string{string(cliCert)}), pinned("cert", otherCA), bad, nil, nil, nil)
	// Found here: EAP-TLS takes the client certificate and key by identity
	// from everything charon has loaded, not from the connection's certs. This
	// connection names a certificate the gateway must refuse, and connects
	// with the other one of the same name. So vpncell refuses to load two
	// profiles whose certificates share an EAP-TLS identity.
	try("eap-tls-same-identity-uses-the-other-certificate", respAddr4, tls(rogueCert), pinned("tls", ca), ok, nil, nil, nil)
	try("cert-rogue-client", respAddr4, msg(t, "auth", "pubkey", "id", "client.vcspike.test", "certs", []string{string(rogueCert)}), pinned("cert", ca), bad, nil, nil, nil)
	try("no-pool", respAddr4, alice(), psk("nopool"), bad, nil, nil, nil)
	try("wrong-gateway-id", respAddr4, alice(), psk("nosuch"), bad, nil, nil, nil)
	try("ike-proposal", respAddr4, alice(), psk("strict"), bad, nil, []any{"proposals", []string{"aes128-sha256-ecp256"}}, nil)
	try("esp-proposal", respAddr4, alice(), psk("psk"), bad, nil, nil, []any{"esp_proposals", []string{"camellia128-sha512"}})
	try("ts-unacceptable", respAddr4, alice(), psk("split"), bad, nil, nil, []any{"remote_ts", []string{"172.31.0.0/16"}})
	try("unresolvable", "nosuch.invalid", alice(), psk("psk"), bad, nil, nil, nil)
	try("silent", "198.51.100.77", alice(), psk("psk"), bad, nil, nil, nil)
	try("wrong-password", respAddr4, bob(), pinned("eapa", ca), bad, func() { shared(cli, "c-eapa", "EAP", randSecret(), "bob", "eapa.vcspike.test") }, nil, nil)
	try("no-password", respAddr4, msg(t, "auth", "eap-mschapv2", "id", "carol", "eap_id", "carol"), pinned("eapa", ca), bad, nil, nil, nil)
	try("wrong-psk", respAddr4, alice(), psk("psk"), bad, func() { shared(cli, "c-psk", "IKE", randSecret(), "alice", "psk.vcspike.test") }, nil, nil)
	try("eap-tls-only-other-cas-loaded", respAddr4, tls(cliCert), pinned("tls", otherCA), bad, nil, nil, nil)
}
