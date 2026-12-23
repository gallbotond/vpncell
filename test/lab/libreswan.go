package lab

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The second IKEv2 implementation (IK5, #96): libreswan's pluto from the
// unpacked .deb of test/scripts/lab-setup.sh, as a responder in a lab
// namespace, with the same network, services and client files as
// AddStrongSwan.

// LibreswanDir is where lab-setup.sh unpacks libreswan.
const LibreswanDir = "/opt/vpncell-lab/libreswan-5.2"

// Pluto is a running pluto, with all its files in Dir.
type Pluto struct {
	NS, Dir string
	conns   []string
	proc    *proc
}

// LogPath is pluto's log file.
func (p *Pluto) LogPath() string { return filepath.Join(p.Dir, "pluto.log") }

// PID is pluto's process ID.
func (p *Pluto) PID() int { return p.proc.cmd.Process.Pid }

// Whack runs libreswan's control tool against this pluto.
func (p *Pluto) Whack(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, LibreswanDir+"/usr/libexec/ipsec/whack", append([]string{"--rundir", filepath.Join(p.Dir, "run")}, args...)...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("whack %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out), nil
}

// Start starts pluto and waits until it has loaded its connections and
// listens; one that it refuses is an error. pluto runs its helpers by their installed paths, which do not
// exist on this host: "ip netns exec" gives the process a mount namespace
// of its own, where the unpacked ones are laid over /usr/libexec.
func (p *Pluto) Start() error {
	// Never outside a lab namespace: pluto would change the host's XFRM
	// tables and listen on every address.
	if !strings.HasPrefix(p.NS, NetnsPrefix) {
		return fmt.Errorf("pluto: %q is not a lab namespace", p.NS)
	}
	if err := CheckNetns(p.NS); err != nil {
		return fmt.Errorf("pluto: %w", err)
	}
	os.Remove(p.LogPath())
	run := filepath.Join(p.Dir, "run")
	os.RemoveAll(run)
	if err := os.Mkdir(run, 0o700); err != nil {
		return err
	}
	out, err := os.Create(filepath.Join(p.Dir, "stdout"))
	if err != nil {
		return err
	}
	defer out.Close()
	cmd := exec.Command("ip", "netns", "exec", p.NS, "sh", "-c",
		`mount -t overlay overlay -o "lowerdir=$1/usr/libexec:/usr/libexec" /usr/libexec && exec /usr/libexec/ipsec/pluto --config "$2/ipsec.conf" --rundir "$2/run" --nofork`,
		"sh", LibreswanDir, p.Dir)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Stdout, cmd.Stderr = out, out
	if p.proc, err = startProc(cmd); err != nil {
		return err
	}
	var log []byte
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		log, _ = os.ReadFile(p.LogPath())
		ready := strings.Contains(string(log), "loading secrets from")
		for _, c := range p.conns {
			ready = ready && strings.Contains(string(log), `"`+c+`": added `)
		}
		if ready {
			return nil
		}
		if strings.Contains(string(log), "failed to add connection") {
			break
		}
		select {
		case <-p.proc.done:
			deadline = time.Time{}
		default:
		}
	}
	p.Stop()
	so, _ := os.ReadFile(out.Name())
	return fmt.Errorf("pluto in %s: not ready with the connections %v\n%s%s", p.NS, p.conns, log[max(0, len(log)-6000):], so)
}

// Stop stops pluto. A SIGTERM lets it say goodbye to its clients.
func (p *Pluto) Stop() {
	if p.proc != nil {
		p.proc.stop()
		p.proc = nil
	}
}

// Crash kills pluto and clears its namespace's SAs and policies, as a
// gateway that lost its power; Start starts it again.
func (p *Pluto) Crash() error {
	if p.proc != nil {
		p.proc.cmd.Process.Kill()
		<-p.proc.done
		p.proc = nil
	}
	for _, what := range []string{"state", "policy"} {
		if out, err := exec.Command("ip", "-n", p.NS, "xfrm", what, "flush").CombinedOutput(); err != nil {
			return fmt.Errorf("xfrm %s flush in %s: %v: %s", what, p.NS, err, out)
		}
	}
	return nil
}

// AddLibreswan creates a libreswan responder in the lab namespace
// vclab-<name>, one connection per variant (chosen by the identities), with
// the pools 10.203.<index>.0/24 and fd97:<index>::/112 and the lab's DNS
// servers. The rest is as for AddStrongSwan and AddIKELogins; RelayIKE and
// RelayIKE6 make it reachable from the host namespace.
//
// pluto 5.2 sends an IPv6 DNS server (DNS6) with one byte too many, and
// charon refuses such an answer (DESIGN.md §4.6.11).
//
// Not offered: MOBIKE, because the host's kernel is built without
// CONFIG_XFRM_MIGRATE, which pluto needs for it; EAP: libreswan has only
// EAP-TLS, and 5.2 gives up on every first EAP message, because it wants
// an AUTH payload there (process_v2_IKE_AUTH_request_standard_payloads).
func (l *Lab) AddLibreswan(name string, index int, variants ...IKEVariant) (*Server, map[string]*IKELogin, error) {
	if _, err := os.Stat(LibreswanDir + "/usr/libexec/ipsec/pluto"); err != nil {
		return nil, nil, fmt.Errorf("%w (run test/scripts/lab-setup.sh)", err)
	}
	s, err := l.addIKEServer("libreswan", name, index)
	if err != nil {
		return nil, nil, err
	}
	if err := s.addIKE6(); err != nil {
		return nil, nil, err
	}
	dir := filepath.Join(l.Dir, "servers", name)
	p := &Pluto{NS: NetnsPrefix + name, Dir: dir}
	nss := "sql:" + filepath.Join(dir, "nss")
	// Nothing of an earlier server of this name: certutil asks for the
	// password of an existing database, for ever if nobody answers.
	if err := os.RemoveAll(dir); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "nss"), 0o700); err != nil {
		return nil, nil, err
	}
	run := func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput(); err != nil {
			out = out[:min(len(out), 2000)]
			return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, out)
		}
		return nil
	}
	if err := run("certutil", "-N", "-d", nss, "--empty-password"); err != nil {
		return nil, nil, fmt.Errorf("%w (libnss3-tools: run test/scripts/lab-setup.sh)", err)
	}

	pool4 := s.Pool4.Addr().As4()
	range4 := fmt.Sprintf("%d.%d.%d.10-%[1]d.%[2]d.%[3]d.200", pool4[0], pool4[1], pool4[2])
	conf := fmt.Sprintf(`# vpncell test lab responder (IK5)
config setup
    nssdir=%[1]s/nss
    secretsfile=%[1]s/secrets
    dumpdir=%[1]s
    logfile=%[1]s/pluto.log
    audit-log=no
    dnssec-enable=no

`, dir)
	secrets := ""
	logins := map[string]*IKELogin{}
	for _, v := range variants {
		in, pki, err := s.newIKELogin(v)
		if err != nil {
			return nil, nil, err
		}
		left, pools, dns, ts := IKEServerAddr, range4+","+s.Pool6.String(), "10.99.0.53", v.LocalTS
		if v.Over6 {
			left = IKEServerAddr6
		}
		if v.DNS6 {
			dns += ",fd99::53"
		}
		if len(ts) == 0 {
			if ts = []string{"0.0.0.0/0", "::/0"}; v.NoIPv6 {
				ts = ts[:1]
			}
		}
		// pluto refuses an IPv6 pool without an IPv6 network behind it.
		if !strings.Contains(strings.Join(ts, ","), ":") {
			pools = range4
		}
		// No updown script: the lab has the routes, and libreswan's own one
		// would add more.
		conf += fmt.Sprintf(`conn %s
    auto=add
    keyexchange=ikev2
    left=%s
    leftid=@%s
    leftsubnet=%s
    leftmodecfgserver=yes
    leftupdown=%%disabled
    right=%%any
    rightmodecfgclient=yes
    rightaddresspool=%s
    modecfgdns=%s
    narrowing=yes
`, v.Name, left, in.ServerID, strings.Join(ts, ","), pools, dns)
		if len(v.ESPProposals) > 0 {
			conf += "    esp=" + strings.Join(v.ESPProposals, ",") + "\n"
		}
		sig := "ecdsa"
		if v.RSA {
			sig = "rsa"
		}
		switch v.Auth {
		case "psk":
			conf += "    authby=secret\n    rightid=@" + in.User + "\n"
			secrets += fmt.Sprintf("@%s @%s : PSK \"%s\"\n", in.ServerID, in.User, in.Secret)
		case "pubkey":
			conf += fmt.Sprintf("    authby=%s\n    leftcert=%s\n    leftsendcert=always\n    rightid=@%s\n    rightca=%%same\n", sig, v.Name, in.ClientID)
		default:
			return nil, nil, fmt.Errorf("variant %s: libreswan has no auth %q", v.Name, v.Auth)
		}
		conf += "\n"
		if v.Auth != "psk" {
			f := filepath.Join(dir, v.Name)
			for ext, b := range map[string][]byte{".ca": pki.CACert, ".pem": pki.ServerCert, ".key": pki.ServerKey} {
				if err := os.WriteFile(f+ext, b, 0o600); err != nil {
					return nil, nil, err
				}
			}
			for _, c := range [][]string{
				{"certutil", "-A", "-d", nss, "-n", "ca-" + v.Name, "-t", "CT,,", "-i", f + ".ca"},
				{"openssl", "pkcs12", "-export", "-in", f + ".pem", "-inkey", f + ".key", "-name", v.Name, "-passout", "pass:", "-out", f + ".p12"},
				{"pk12util", "-i", f + ".p12", "-d", nss, "-W", ""},
			} {
				if err := run(c...); err != nil {
					return nil, nil, err
				}
			}
		}
		logins[v.Name] = in
		p.conns = append(p.conns, v.Name)
	}
	for f, b := range map[string]string{"ipsec.conf": conf, "secrets": secrets} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(b), 0o600); err != nil {
			return nil, nil, err
		}
	}
	s.Pluto = p
	s.stop = append(s.stop, p.Stop)
	return s, logins, p.Start()
}
