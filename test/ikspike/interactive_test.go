//go:build integration

package ikspike

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/strongswan/govici/vici"
)

// TestInteractive is the IK6 spike (#97): EAP-GTC and EAP-MSCHAPv2 with a
// secret that must be used once. It is loaded when the gateway has proved its
// certificate and unloaded at charon's log line about the message that uses
// it; what gateways see that prove nothing, ask at once, or want the other
// method; and that a loaded secret would be sent again.
func TestInteractive(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o711)
	setupNamespaces(t)
	resp := startCharonTable(t, "resp", nsResp, dir, 500, 4500, "routing_table = 0\n  load = "+plugins+" xauth-generic\n  dos_protection = no\n  plugins {\n    eap-gtc {\n      backend = generic\n    }\n  }")
	cli := startCharonTable(t, "client", nsHost, dir, 0, 0, "routing_table = 0\n  receive_delay = 50\n  receive_delay_type = 35\n  receive_delay_request = no")
	ca := newCA(t, "vcspike CA")
	resp.call(t, "load-pool", msg(t, "p4", msg(t, "addrs", "10.97.0.0/24")))
	secret := randSecret()
	gw := func(name, auth string, remote *vici.Message, localAuth string) {
		id := name + ".vcspike.test"
		local := msg(t, "auth", localAuth, "id", id)
		if localAuth == "pubkey" {
			cert, key := ca.issue(t, id, true)
			resp.loadKey(t, key)
			local = msg(t, "auth", localAuth, "id", id, "certs", []string{string(cert)})
		}
		resp.call(t, "load-conn", msg(t, name, msg(t, "version", "2", "pools", []string{"p4"}, "local", local, "remote", remote,
			"children", msg(t, name, msg(t, "local_ts", []string{"0.0.0.0/0"})))))
		resp.call(t, "load-shared", msg(t, "id", name, "type", "EAP", "data", secret, "owners", []string{"bob", id}))
	}
	for _, a := range []string{"eap-gtc", "eap-mschapv2"} {
		s := strings.TrimPrefix(a, "eap-")
		gw(s, a, msg(t, "auth", a, "eap_id", "%any"), "pubkey")
		gw(s+"-only", a, msg(t, "auth", a, "eap_id", "%any"), a)
		gw(s+"-noid", a, msg(t, "auth", a, "id", "bob"), "pubkey")
	}

	s2, err := vici.NewSession(vici.WithSocketPath(cli.socket()))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	call := func(cmd string, m *vici.Message) *vici.Message {
		out, err := s2.Call(context.Background(), cmd, m)
		if err != nil {
			t.Errorf("%s: %v", cmd, err)
		}
		return out
	}
	loaded := func() bool {
		keys, _ := call("get-shared", vici.NewMessage()).Get("keys").([]string)
		return slices.Contains(keys, "typed")
	}
	n := 0
	// login runs one login; res are the EAP answers with the secret that the
	// gateway got.
	login := func(t *testing.T, name, auth, typed string, unload bool) (up bool, res int, lines []string) {
		t.Helper()
		n++
		conn, id := fmt.Sprintf("i%d", n), name+".vcspike.test"
		cli.call(t, "load-conn", msg(t, conn, msg(t, "version", "2", "remote_addrs", []string{respAddr4}, "vips", []string{"0.0.0.0"},
			"local", msg(t, "auth", auth, "id", "bob", "eap_id", "bob"),
			"remote", msg(t, "auth", "pubkey", "id", id, "cacerts", []string{string(ca.caPEM)}),
			"children", msg(t, conn, msg(t, "remote_ts", []string{"0.0.0.0/0"}, "if_id_in", fmt.Sprint(300+n), "if_id_out", fmt.Sprint(300+n), "start_action", "none")))))
		before, _ := os.ReadFile(resp.logPath())
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		up = true
		var sentAt time.Time
		for m, err := range cli.sess.CallStreaming(ctx, "initiate", "control-log", msg(t, "child", conn, "ike", conn, "timeout", "8000", "loglevel", "1")) {
			if err != nil {
				up = false
				break
			}
			l, _ := m.Get("msg").(string)
			if l == "" {
				continue
			}
			lines = append(lines, l)
			if strings.HasPrefix(l, "authentication of '"+id+"' with ") && !strings.Contains(l, "with EAP") && strings.HasSuffix(l, " successful") {
				call("load-shared", msg(t, "id", "typed", "type", "EAP", "data", typed, "owners", []string{"bob"}))
			}
			if unload && strings.HasPrefix(l, "generating IKE_AUTH request ") && (strings.Contains(l, " EAP/RES/GTC ") || strings.Contains(l, " EAP/RES/MSCHAPV2 ")) && sentAt.IsZero() {
				sentAt = time.Now()
				call("unload-shared", msg(t, "id", "typed"))
				if loaded() {
					t.Error("the secret is still loaded")
				}
				t.Logf("unloaded %s after the log line", time.Since(sentAt))
			}
		}
		t.Logf("up %v\n  %s", up, strings.Join(lines, "\n  "))
		cli.try("terminate", msg(t, "ike", conn, "force", "yes", "timeout", "2000"))
		cli.try("unload-conn", msg(t, "name", conn))
		if loaded() {
			call("unload-shared", msg(t, "id", "typed"))
		}
		after, _ := os.ReadFile(resp.logPath())
		new := string(after[len(before):])
		return up, strings.Count(new, "EAP/RES/GTC") + strings.Count(new, "EAP/RES/MSCHAPV2"), lines
	}
	has := func(lines []string, sub string) bool {
		return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, sub) })
	}
	if pl := fmt.Sprint(cli.call(t, "stats", vici.NewMessage()).Get("plugins")); !strings.Contains(pl, "eap-gtc") {
		t.Fatalf("plugins: %s", pl)
	}
	for _, a := range []struct{ name, auth, other string }{{"gtc", "eap-gtc", "mschapv2"}, {"mschapv2", "eap-mschapv2", "gtc"}} {
		t.Run(a.name+" unloaded after sending", func(t *testing.T) {
			for i := 0; i < 20; i++ {
				if up, _, _ := login(t, a.name, a.auth, secret, true); !up {
					t.Fatal("no login")
				}
			}
		})
		t.Run(a.name+" refused", func(t *testing.T) {
			up, res, _ := login(t, a.name, a.auth, randSecret(), true)
			if up || res != 1 {
				t.Errorf("up %v, %d answers, want one", up, res)
			}
		})
		t.Run(a.name+" gateway proves nothing", func(t *testing.T) {
			if up, res, _ := login(t, a.name+"-only", a.auth, secret, true); up || res != 0 {
				t.Errorf("up %v, %d answers", up, res)
			}
		})
		t.Run(a.name+" no identity request", func(t *testing.T) {
			if up, res, _ := login(t, a.name+"-noid", a.auth, secret, true); up || res != 0 {
				t.Errorf("up %v, %d answers", up, res)
			}
		})
		t.Run(a.name+" at a gateway with the other method", func(t *testing.T) {
			up, res, lines := login(t, a.other, a.auth, secret, true)
			if up || res != 0 || !has(lines, "sending EAP_NAK") {
				t.Errorf("up %v, %d answers", up, res)
			}
		})
	}
}
