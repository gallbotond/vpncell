package ikev2

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// DESIGN.md §4.6.3: vpncell's strongswan.conf loads exactly these plugins,
// and the lab's charons (test/lab) load the same list.
const wantPlugins = "random nonce openssl pem pkcs1 pkcs8 x509 revocation constraints pubkey socket-default kernel-netlink vici updown eap-identity eap-mschapv2 eap-tls eap-gtc"

// Never loaded: each can change host state (DNS, firewall marks, routes,
// virtual IPs) or fetch from the network.
var neverLoad = []string{"resolve", "bypass-lan", "connmark", "forecast", "farp", "dhcp", "ha", "kernel-libipsec", "unity", "attr", "curl"}

func readRepo(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile("../../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStrongswanConf(t *testing.T) {
	conf := readRepo(t, "packaging/strongswan.conf")
	m := regexp.MustCompile(`(?m)^\s*load = (.*?)\s*(#.*)?$`).FindStringSubmatch(conf)
	if m == nil || m[1] != wantPlugins {
		t.Fatalf("plugin list %q, want %q", m, wantPlugins)
	}
	for _, p := range neverLoad {
		for _, l := range strings.Fields(m[1]) {
			if l == p {
				t.Errorf("plugin %s must never load", p)
			}
		}
	}
	for _, want := range []string{"load_modular = no", "port = 0 ", "port_nat_t = 0", "install_routes = no", "install_virtual_ip = no",
		"routing_table = 0", "socket = unix:///run/vpncell/charon.vici", "dns_handler = yes",
		// time to load a password after the gateway proved itself (secrets.go)
		"receive_delay = 50 ", "receive_delay_type = 35 ", "receive_delay_request = no",
		// a dead gateway is given up after 47 s (path.go)
		"retransmit_tries = 3\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("strongswan.conf lacks %q", want)
		}
	}
	// It must not pull in the system's strongSwan settings.
	if regexp.MustCompile(`(?m)^\s*include\b`).MatchString(conf) {
		t.Error("strongswan.conf includes other files")
	}
	if !strings.Contains(readRepo(t, "test/lab/strongswan.go"), `const CharonPlugins = "`+wantPlugins+`"`) {
		t.Error("the lab's CharonPlugins differ from vpncell's strongswan.conf")
	}
}

func TestCharonUnit(t *testing.T) {
	unit := readRepo(t, "packaging/systemd/vpncell-charon.service")
	for _, want := range []string{"Type=notify", "ExecStart=/usr/sbin/charon-systemd", "ProtectSystem=strict",
		"ReadWritePaths=/run/vpncell", "ProtectKernelTunables=yes", "UMask=0077",
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_IPC_LOCK CAP_SYS_ADMIN",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"} {
		if !strings.Contains(unit, want) {
			t.Errorf("vpncell-charon.service lacks %q", want)
		}
	}
	// NoNewPrivileges=yes would stop the hook from getting CAP_SYS_ADMIN
	// back after charon dropped its capabilities (DESIGN.md 4.6.4).
	if regexp.MustCompile(`(?m)^NoNewPrivileges\s*=\s*(yes|true|1)`).MatchString(unit) {
		t.Error("vpncell-charon.service sets NoNewPrivileges: the ik-hook could not use setns")
	}
	// charon runs only on demand: never enabled by the package.
	if strings.Contains(unit, "[Install]") {
		t.Error("vpncell-charon.service has an [Install] section")
	}
}

func TestPackagingFiles(t *testing.T) {
	if s := readRepo(t, "packaging/apparmor/charon-systemd"); !strings.Contains(s, "/usr/lib/vpncell/strongswan.conf r,") || !strings.Contains(s, "/run/vpncell/charon.vici rw,") {
		t.Errorf("AppArmor snippet:\n%s", s)
	}
	deb := readRepo(t, "packaging/build-deb.sh")
	for _, want := range []string{"Suggests: charon-systemd, libcharon-extauth-plugins, libcharon-extra-plugins", "interest-noawait /etc/apparmor.d/usr.sbin.charon-systemd"} {
		if !strings.Contains(deb, want) {
			t.Errorf("build-deb.sh lacks %q", want)
		}
	}
	if strings.Contains(deb, "Recommends: firefox, openconnect, charon") || strings.Contains(deb, "Depends: systemd (>= 255), dbus, openvpn (>= 2.6), charon") {
		t.Error("charon-systemd must only be suggested")
	}
	if !strings.Contains(readRepo(t, "packaging/networkmanager/vpncell.conf"), "interface-name:vpnik*") {
		t.Error("the NetworkManager drop-in does not list vpnik*")
	}
	// The package never ships the admin's local AppArmor file.
	if strings.Contains(deb, "/etc/apparmor.d/local") {
		t.Error("build-deb.sh ships a file under /etc/apparmor.d/local")
	}
}
