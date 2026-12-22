//go:build integration

package ikspike

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/strongswan/govici/vici"
)

const nsNAT = "vcspike-iknat"

// robustConf is what §4.6.3 adds for IK4.
const robustConf = "routing_table = 0\n  retransmit_tries = 3"

// ikeSPI is the initiator SPI of a connection's IKE_SA ("" if none): it
// changes with a rekey and with a new IKE_SA.
func ikeSPI(t *testing.T, c *charon, conn string) string {
	spi := ""
	for m, err := range c.sess.CallStreaming(t.Context(), "list-sas", "list-sa", msg(t, "ike", conn)) {
		if err != nil {
			t.Fatal(err)
		}
		if sa, ok := m.Get(conn).(*vici.Message); ok {
			if s, _ := sa.Get("state").(string); s == "ESTABLISHED" {
				spi, _ = sa.Get("initiator-spi").(string)
			}
		}
	}
	return spi
}

// TestRobustness is the IK4 spike (#95): what charon does by itself when
// the gateway dies, when the host's address changes (with and without
// MOBIKE), when the gateway asks for reauthentication, behind a NAT, and
// next to a system strongSwan; and what vpncell's check (ikev2.CheckPath)
// adds to that.
func TestRobustness(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o711)
	setupNamespaces(t)
	sh(t, "ip", "-n", nsHost, "link", "add", "xfrm-ik1", "type", "xfrm", "dev", "lo", "if_id", "42")
	sh(t, "ip", "-n", nsHost, "link", "set", "xfrm-ik1", "netns", nsProf1)
	sh(t, "ip", "-n", nsProf1, "link", "set", "xfrm-ik1", "mtu", "1300", "up")
	sh(t, "ip", "-n", nsProf1, "route", "add", "default", "dev", "xfrm-ik1")
	hook, hlog := filepath.Join(dir, "hook.sh"), filepath.Join(dir, "hook.log")
	os.WriteFile(hook, []byte("#!/bin/sh\necho \"$(date +%T) $PLUTO_VERB $PLUTO_UNIQUEID $PLUTO_MY_SOURCEIP4_1\" >> "+hlog+"\n"+
		"[ $PLUTO_VERB = up-client ] && ip -n "+nsProf1+" addr flush dev xfrm-ik1 && ip -n "+nsProf1+" addr add $PLUTO_MY_SOURCEIP4_1/32 dev xfrm-ik1 && ip -n "+nsProf1+" route replace default dev xfrm-ik1\nexit 0\n"), 0o700)
	serveHTTP(t)
	resp := startCharon(t, "resp", nsResp, dir, 500, 4500)
	cli := startCharonTable(t, "client", nsHost, dir, 0, 0, robustConf)
	ca := newCA(t, "vcspike CA")
	secret, pw, sysSecret := randSecret(), randSecret(), randSecret()
	resp.call(t, "load-pool", msg(t, "p4", msg(t, "addrs", "10.97.0.0/24")))
	shared := func(c *charon, id, typ, data string, owners ...string) {
		c.call(t, "load-shared", msg(t, "id", id, "type", typ, "data", data, "owners", owners))
	}
	shared(resp, "psk", "IKE", secret, "alice")
	shared(resp, "eap", "EAP", pw, "bob")
	shared(resp, "sys", "IKE", sysSecret, "carol")
	shared(cli, "psk", "IKE", secret, "alice")
	gw := func(name string, extra ...any) {
		id := name + ".vcspike.test"
		local, remote := msg(t, "auth", "psk", "id", id), msg(t, "auth", "psk", "id", "alice")
		if strings.HasPrefix(name, "eap") {
			cert, key := ca.issue(t, id, true)
			resp.loadKey(t, key)
			local, remote = msg(t, "auth", "pubkey", "id", id, "certs", []string{string(cert)}), msg(t, "auth", "eap-mschapv2", "eap_id", "%any")
		}
		kv := append([]any{"version", "2", "pools", []string{"p4"}, "local", local, "remote", remote,
			"children", msg(t, name, msg(t, "local_ts", []string{"0.0.0.0/0"}))}, extra...)
		resp.call(t, "load-conn", msg(t, name, msg(t, kv...)))
	}
	gw("plain")
	gw("eap")
	resp.call(t, "load-conn", msg(t, "sys", msg(t, "version", "2", "pools", []string{"p4"},
		"local", msg(t, "auth", "psk", "id", "sys.vcspike.test"), "remote", msg(t, "auth", "psk", "id", "carol"),
		"children", msg(t, "sys", msg(t, "local_ts", []string{"0.0.0.0/0"})))))
	gw("reauth", "reauth_time", "12s", "over_time", "5s", "rand_time", "0s")
	gw("eapreauth", "reauth_time", "12s", "over_time", "5s", "rand_time", "0s")

	works := func() bool { _, err := fetch(nsProf1, "http://10.99.0.10/"); return err == nil }
	up := func(t *testing.T, gwName string, extra ...any) string {
		conn := gwName + fmt.Sprint(time.Now().UnixNano()%100000)
		eap := strings.HasPrefix(gwName, "eap")
		local, remote := msg(t, "auth", "psk", "id", "alice"), msg(t, "auth", "psk", "id", gwName+".vcspike.test")
		if eap {
			local = msg(t, "auth", "eap-mschapv2", "id", "bob", "eap_id", "bob")
			remote = msg(t, "auth", "pubkey", "id", gwName+".vcspike.test", "cacerts", []string{string(ca.caPEM)})
			shared(cli, "eap", "EAP", pw, "bob")
		}
		kv := append([]any{"version", "2", "remote_addrs", []string{respAddr4}, "vips", []string{"0.0.0.0"}, "dpd_delay", "3s", "over_time", "2s", "rand_time", "0s",
			"local", local, "remote", remote, "children", msg(t, conn, msg(t, "remote_ts", []string{"0.0.0.0/0"},
				"if_id_in", "42", "if_id_out", "42", "updown", hook, "start_action", "none", "dpd_action", "clear"))}, extra...)
		cli.call(t, "load-conn", msg(t, conn, msg(t, kv...)))
		cli.call(t, "initiate", msg(t, "child", conn, "ike", conn, "timeout", "8000"))
		if eap {
			// As vpncell: the password is gone once the login is done.
			cli.call(t, "unload-shared", msg(t, "id", "eap"))
		}
		t.Cleanup(func() {
			cli.try("terminate", msg(t, "ike", conn, "force", "yes", "timeout", "2000"))
			cli.try("unload-conn", msg(t, "name", conn))
		})
		if !works() {
			t.Fatal("no traffic after the start")
		}
		return conn
	}
	cliLog := func() int { b, _ := os.ReadFile(cli.logPath()); return len(b) }
	since := func(t *testing.T, from int) string {
		b, _ := os.ReadFile(cli.logPath())
		var out []string
		for _, l := range strings.Split(string(b[from:]), "\n") {
			for _, k := range []string{"MOBIKE", "address change", "retransmit", "giving up", "reauth", "established", "no EAP key", "restarting", "initiating", "path", "no route", "destroy", "peer not", "DPD", "failed", "deleting", "rekeyed"} {
				if strings.Contains(l, k) {
					out = append(out, l)
					break
				}
			}
		}
		h, _ := os.ReadFile(hlog)
		return strings.Join(out, "\n") + "\nhook:\n" + string(h)
	}
	block := func(on bool) {
		if on {
			nsRun(t, nsResp, "nft", "add table inet blk; add chain inet blk in { type filter hook input priority 0; }; add rule inet blk in iifname resp0 drop")
		} else {
			nsRun(t, nsResp, "nft", "delete table inet blk")
		}
	}
	// run measures how long the traffic takes to come back after do.
	run := func(t *testing.T, conn string, limit time.Duration, wantBack, wantSame bool, do func()) {
		os.Remove(hlog)
		from, spi0 := cliLog(), ikeSPI(t, cli, conn)
		do()
		start := time.Now()
		ok := false
		for time.Since(start) < limit && !ok {
			ok = works()
			time.Sleep(300 * time.Millisecond)
		}
		spi1 := ikeSPI(t, cli, conn)
		t.Logf("traffic back: %v after %s; SPI %s -> %s\n%s", ok, time.Since(start).Round(time.Second), spi0, spi1, since(t, from))
		if ok != wantBack || (spi0 == spi1) != wantSame {
			t.Errorf("traffic back %v, want %v; same IKE_SA %v, want %v", ok, wantBack, spi0 == spi1, wantSame)
		}
	}
	addr := hostAddr4
	move := func(to string) func() {
		return func() {
			sh(t, "ip", "-n", nsHost, "addr", "add", to+"/24", "dev", "host0")
			sh(t, "ip", "-n", nsHost, "addr", "del", addr+"/24", "dev", "host0")
			sh(t, "ip", "-n", nsHost, "addr", "replace", to+"/24", "dev", "host0")
			sh(t, "ip", "-n", nsResp, "route", "replace", "10.97.0.0/24", "via", to)
			addr = to
		}
	}
	// With MOBIKE charon moves the tunnel; no login, so no password needed.
	t.Run("mobike", func(t *testing.T) {
		run(t, up(t, "plain"), 10*time.Second, true, true, move("198.51.100.3"))
	})
	t.Run("mobike-eap", func(t *testing.T) {
		run(t, up(t, "eap"), 10*time.Second, true, true, move("198.51.100.4"))
	})
	// Without it charon logs in again.
	t.Run("no-mobike", func(t *testing.T) {
		run(t, up(t, "plain", "mobike", "no"), 10*time.Second, true, false, move("198.51.100.5"))
	})
	// That fails when it needs the password. charon then keeps an IKE_SA
	// that works from the new address, and ESP SAs with the old one: no
	// traffic, for good. vpncell's check drops the tunnel.
	t.Run("no-mobike-eap", func(t *testing.T) {
		conn := up(t, "eap", "mobike", "no")
		run(t, conn, 10*time.Second, false, true, move("198.51.100.6"))
		log := slog.New(slog.NewTextHandler(os.Stderr, nil))
		if err := inNS(nsHost, func() error {
			ikev2.CheckPath(t.Context(), log, cli.sess, conn, 42)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if spi := ikeSPI(t, cli, conn); spi != "" {
			t.Errorf("vpncell's check kept the IKE_SA %s", spi)
		}
	})
	// ... and keeps one that works.
	t.Run("check-after-mobike", func(t *testing.T) {
		conn := up(t, "eap")
		run(t, conn, 10*time.Second, true, true, move("198.51.100.8"))
		if err := inNS(nsHost, func() error {
			ikev2.CheckPath(t.Context(), slog.New(slog.NewTextHandler(os.Stderr, nil)), cli.sess, conn, 42)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if ikeSPI(t, cli, conn) == "" || !works() {
			t.Error("the check broke a tunnel that works")
		}
	})
	// Only IPv4 gone, the gateway has IPv6: the tunnel moves there.
	t.Run("ipv4-lost", func(t *testing.T) {
		run(t, up(t, "eap"), 10*time.Second, true, true, func() {
			sh(t, "ip", "-n", nsHost, "addr", "del", addr+"/24", "dev", "host0")
		})
		sh(t, "ip", "-n", nsHost, "addr", "add", addr+"/24", "dev", "host0")
	})
	t.Run("offline-15s", func(t *testing.T) {
		conn := up(t, "eap")
		run(t, conn, 20*time.Second, true, true, func() {
			sh(t, "ip", "-n", nsHost, "addr", "del", addr+"/24", "dev", "host0")
			// The gateway has IPv6 too: charon would move the tunnel there.
			sh(t, "ip", "-n", nsHost, "addr", "del", hostAddr6+"/64", "dev", "host0")
			time.Sleep(5 * time.Second)
			// Offline: vpncell's check leaves the tunnel to charon.
			inNS(nsHost, func() error {
				ikev2.CheckPath(t.Context(), slog.New(slog.NewTextHandler(os.Stderr, nil)), cli.sess, conn, 42)
				return nil
			})
			time.Sleep(10 * time.Second)
			sh(t, "ip", "-n", nsHost, "addr", "add", hostAddr6+"/64", "dev", "host0", "nodad")
			sh(t, "ip", "-n", nsHost, "addr", "add", "198.51.100.7/24", "dev", "host0")
			sh(t, "ip", "-n", nsResp, "route", "replace", "10.97.0.0/24", "via", "198.51.100.7")
			addr = "198.51.100.7"
		})
	})
	// The gateway limits the login (AUTH_LIFETIME): charon logs in again
	// before the end and deletes the old IKE_SA after that.
	t.Run("reauth", func(t *testing.T) {
		run(t, up(t, "reauth"), 5*time.Second, true, false, func() { time.Sleep(12 * time.Second) })
	})
	// Without the password it cannot; the gateway ends the tunnel.
	t.Run("reauth-eap", func(t *testing.T) {
		run(t, up(t, "eapreauth"), 5*time.Second, false, false, func() { time.Sleep(20 * time.Second) })
	})
	t.Run("rekey-ike", func(t *testing.T) {
		conn := up(t, "eap")
		run(t, conn, 5*time.Second, true, false, func() {
			cli.call(t, "rekey", msg(t, "ike", conn))
			time.Sleep(time.Second)
		})
	})
	t.Run("dead-gateway", func(t *testing.T) {
		conn := up(t, "plain")
		block(true)
		defer block(false)
		start := time.Now()
		waitFor(t, 70*time.Second, "charon gives up", func() bool { return ikeSPI(t, cli, conn) == "" })
		t.Logf("given up after %s", time.Since(start).Round(time.Second))
	})
	t.Run("nat", func(t *testing.T) {
		// A second path to the responder through a NAT: 192.0.2.0/24 on the
		// client's side, the NAT's own address on the responder's.
		delNS(nsNAT)
		t.Cleanup(func() { delNS(nsNAT) })
		sh(t, "ip", "netns", "add", nsNAT)
		sh(t, "ip", "-n", nsNAT, "link", "add", "in0", "type", "veth", "peer", "name", "nat0", "netns", nsHost)
		sh(t, "ip", "-n", nsNAT, "link", "add", "out0", "type", "veth", "peer", "name", "nat1", "netns", nsResp)
		for _, a := range [][]string{{nsNAT, "192.0.2.1/24", "in0"}, {nsHost, "192.0.2.2/24", "nat0"}, {nsNAT, "203.0.113.2/24", "out0"}, {nsResp, "203.0.113.1/24", "nat1"}} {
			sh(t, "ip", "-n", a[0], "addr", "add", a[1], "dev", a[2])
			sh(t, "ip", "-n", a[0], "link", "set", a[2], "up")
		}
		sh(t, "ip", "-n", nsHost, "route", "add", "203.0.113.0/24", "via", "192.0.2.1")
		nsRun(t, nsNAT, "sysctl", "-qw", "net.ipv4.ip_forward=1")
		nat := func(ports string) {
			nsTry(nsNAT, "nft", "delete table ip nat")
			nsRun(t, nsNAT, "nft", "add table ip nat; add chain ip nat post { type nat hook postrouting priority 100; }; add rule ip nat post oifname out0 meta l4proto udp masquerade to :"+ports)
		}
		nat("20000-20999")
		conn := up(t, "plain", "remote_addrs", []string{"203.0.113.1"})
		if st, _ := xfrm(t, nsHost); !strings.Contains(st, "encap type espinudp") {
			t.Errorf("no ESP in UDP behind a NAT:\n%s", st)
		}
		run(t, conn, 20*time.Second, true, true, func() {
			// The NAT forgets its mappings and gives new ports.
			nat("30000-30999")
			nsRun(t, nsNAT, "sh", "-c", "sysctl -qw net.netfilter.nf_conntrack_udp_timeout=1 net.netfilter.nf_conntrack_udp_timeout_stream=1; ip link set out0 down; sleep 3; ip link set out0 up; ip route show")
		})
		st, _ := xfrm(t, nsResp)
		t.Logf("responder: %s", grepLines(st, "encap"))
	})
	t.Run("system-strongswan", func(t *testing.T) {
		conn := up(t, "plain")
		before := nsRun(t, nsHost, "ip", "rule")
		spi := ikeSPI(t, cli, conn)
		// As the system's: Ubuntu's defaults except resolve and the paths.
		sys := startCharonTable(t, "system", nsHost, dir, 500, 4500, "install_routes = yes\n  install_virtual_ip = yes")
		t.Logf("rules: %s", nsRun(t, nsHost, "ip", "rule"))
		if !works() {
			t.Error("no traffic after the system charon started")
		}
		shared(sys, "psk", "IKE", sysSecret, "carol")
		sys.call(t, "load-conn", msg(t, "s", msg(t, "version", "2", "remote_addrs", []string{respAddr4}, "vips", []string{"0.0.0.0"},
			"local", msg(t, "auth", "psk", "id", "carol"), "remote", msg(t, "auth", "psk", "id", "sys.vcspike.test"),
			"children", msg(t, "s", msg(t, "remote_ts", []string{"10.99.0.0/24"})))))
		if _, err := sys.try("initiate", msg(t, "child", "s", "ike", "s", "timeout", "8000")); err != nil {
			t.Errorf("the system's tunnel: %v", err)
		}
		host, err := fetch(nsHost, "http://10.99.0.10/")
		prof, perr := fetch(nsProf1, "http://10.99.0.10/")
		t.Logf("both up: host %q %v, profile %q %v", host, err, prof, perr)
		if err != nil || perr != nil || host == prof {
			t.Error("the two tunnels do not work side by side")
		}
		sys.stop()
		time.Sleep(time.Second)
		if !works() || ikeSPI(t, cli, conn) != spi || nsRun(t, nsHost, "ip", "rule") != before {
			t.Error("the system charon's stop changed the profile's tunnel or left a rule")
		}
		// Other IPsec tools flush the kernel's tables (strongSwan's starter
		// does when it starts). charon does not notice: IKE goes on, the
		// CHILD_SA counts as installed, and no traffic passes.
		nsRun(t, nsHost, "ip", "xfrm", "state", "flush")
		time.Sleep(8 * time.Second)
		if works() || ikeSPI(t, cli, conn) == "" {
			t.Errorf("after a flush: traffic %v, IKE_SA %q", works(), ikeSPI(t, cli, conn))
		}
	})
	// Last: a login that is under way can outlive the cleanup, and would then
	// carry the next test's traffic (same if_id).
	t.Run("reauth-default-over-time", func(t *testing.T) {
		// charon's default over_time (10% of 4 h) is longer than the
		// lifetime: it logs in again and again without a pause.
		conn := up(t, "reauth", "over_time", "24m")
		n := func() int {
			b, _ := os.ReadFile(cli.logPath())
			return strings.Count(string(b), "reauthenticating IKE_SA "+conn)
		}
		// The log reaches the file with a delay.
		waitFor(t, 15*time.Second, "5 logins in a row (if there is no loop, over_time is not needed any more)", func() bool { return n() >= 5 })
	})
}
