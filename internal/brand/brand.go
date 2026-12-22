// Package brand holds every name and path that carries the product name, so
// that a rename touches only this file (and one TypeScript constant).
package brand

import "os"

const (
	Name        = "vpncell"
	Daemon      = "vpncelld"
	Group       = "vpncell"
	NativeHost  = "vpncell"
	ExtensionID = "vpncell@gallbotond.github.io"
	EnvProfile  = "VPNCELL_PROFILE"
	EnvSession  = "VPNCELL_SESSION"
	NetnsPrefix = "vpncell-"
	WGIfPrefix  = "vpnwg"
	TunIfPrefix = "vpntun"
	OcIfPrefix  = "vpnoc"
	// IkIfPrefix is the XFRM interface of the IKEv2 backend (DESIGN.md
	// §4.6.2). Its if_id is IkIfIDBase + the profile's index.
	IkIfPrefix   = "vpnik"
	IkIfIDBase   = 0x76630000 // "vc" in the upper half; never 0
	SessionSlice = "vpncell-sessions.slice"
	ScopePrefix  = "vpncell-s-"
	OpenVPNUnit  = "vpncell-openvpn@"
	// OpenConnectUnit is the templated unit of the OpenConnect backend
	// (DESIGN.md §4.5.3).
	OpenConnectUnit = "vpncell-openconnect@"
	DaemonUnit      = "vpncelld.service"
	// CharonUnit is vpncell's one strongSwan charon (DESIGN.md §4.6.4),
	// started and stopped by the daemon.
	CharonUnit = "vpncell-charon.service"
	// CharonBinary is Ubuntu's charon-systemd (package charon-systemd,
	// only suggested by vpncell).
	CharonBinary = "/usr/sbin/charon-systemd"
	// CharonAppArmorInclude is vpncell's AppArmor snippet for charon-systemd
	// and CharonAppArmorLocal the admin's local override file that must
	// include it (DESIGN.md §4.6.4).
	CharonAppArmorInclude = "/usr/share/vpncell/apparmor/charon-systemd"
	CharonAppArmorLocal   = "/etc/apparmor.d/local/usr.sbin.charon-systemd"
	NftTable              = "vpncell"
	DaemonBinary          = "/usr/sbin/vpncelld"
	NativeBinary          = "/usr/lib/vpncell/vpncell-native"
	SystemNMHDir          = "/usr/lib/mozilla/native-messaging-hosts"
	ProtocolMajor         = 1

	// WindowsRelay is the Windows half of the native messaging host for
	// WSL2 (DESIGN.md §17.4 item 8); `vpncell windows-setup` copies it to
	// the Windows user's profile.
	WindowsRelay = "/usr/lib/vpncell/windows/vpncell-native-wsl.exe"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Paths. The environment overrides exist for development and tests only; the
// packaged systemd unit does not set them.
var (
	EtcDir      = env("VPNCELL_ETC", "/etc/vpncell")
	RunDir      = env("VPNCELL_RUN", "/run/vpncell")
	StateDir    = env("VPNCELL_STATE", "/var/lib/vpncell")
	ControlSock = env("VPNCELL_SOCKET", RunDir+"/control.sock")
	NetnsDir    = "/run/netns"
	// CharonConf is the strongswan.conf of vpncell's charon (DESIGN.md
	// §4.6.3); the dev install points it at its own copy.
	CharonConf = env("VPNCELL_CHARON_CONF", "/usr/lib/vpncell/strongswan.conf")
)

// CharonVici is charon's vici socket (0600 root).
func CharonVici() string { return RunDir + "/charon.vici" }

func ProfilesDir() string           { return EtcDir + "/profiles.d" }
func SecretsDir() string            { return EtcDir + "/secrets" }
func GlobalConfig() string          { return EtcDir + "/" + Name + ".toml" }
func ProfileRunDir(p string) string { return RunDir + "/profiles/" + p }
func NetnsName(p string) string     { return NetnsPrefix + p }
func NetnsPath(p string) string     { return NetnsDir + "/" + NetnsName(p) }
