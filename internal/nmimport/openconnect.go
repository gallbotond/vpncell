package nmimport

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// NetworkManager-openconnect (OC7, DESIGN.md §10.2). The plugin's keys are
// in its shared/nm-service-defines.h; its auth dialog logs in and keeps the
// result (cookie, resolved gateway, peer certificate hash) in the
// connection's secrets, which this import never reads. Nothing here copies
// a secret: passwords live in the user's keyring, the cookie is a live
// session, a software token seed is an OTP key.

const openconnectSvc = "org.freedesktop.NetworkManager.openconnect"

// OpenConnect is what a NetworkManager-openconnect connection maps to: the
// fields of `vpncell import NAME --openconnect URL …` (control.OpenConnectImport),
// with the client certificate as paths for the CLI to read.
type OpenConnect struct {
	URL        string // https://host[:port][/path]
	Protocol   string // "" = AnyConnect
	Usergroup  string // the group the user picked in the login form
	User       string // the user name the login form last used
	Login      string // "certificate" (a client certificate is set) or "interactive"
	NoDTLS     bool
	Cert, Key  string // paths NetworkManager keeps them at (certificate login)
	NotCarried []string
}

// secretKey says whether a key of the connection's secrets may be used: the
// answers the login form remembered. The cookie, the resolved gateway, the
// peer certificate hash and the software token seed are secrets or session
// data and are never picked up.
func secretKey(k string) bool {
	return strings.HasPrefix(k, "form:") && (strings.HasSuffix(k, ":username") || strings.HasSuffix(k, ":group_list"))
}

// PickFormAnswers keeps the form answers of a `vpn.secrets` map that the
// import uses (secretKey) and drops everything else, so no other value
// travels further.
func PickFormAnswers(secrets map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range secrets {
		if secretKey(k) {
			out[k] = v
		}
	}
	return out
}

// Keys that map to a setting, are read with another key, or are carried
// over as a note. Everything else is unknown and makes the import fail.
var ocHandled = map[string]bool{
	"gateway": true, "protocol": true, "authtype": true, "usercert": true, "userkey": true,
	"disable_udp": true, "csd_wrapper": true, "enable_csd_trojan": true, "proxy": true,
	"stoken_source": true, "stoken_string": true, "mcacert": true, "mcakey": true, "mca_key_pass": true,
}

// Keys with no vpncell equivalent that are dropped with a note.
var ocDropped = map[string]string{
	"cacert":               "CA file (vpncell trusts only the gateway's pin, which you confirm or give with --servercert)",
	"mtu":                  "MTU (the tunnel's MTU comes from the gateway)",
	"prevent_invalid_cert": "refuse invalid certificates (vpncell always checks the pin)",
	"useragent":            "user agent string",
	"reported_os":          "reported operating system",
	"key_pass":             "key passphrase (never copied; an encrypted private key is refused)",
	"pem_passphrase_fsid":  "passphrase from the file system ID (an encrypted private key is refused)",
	// Older plugin versions also kept these, which only cache login state.
	"xmlconfig":   "cached AnyConnect XML profile (vpncell does not use XML profiles)",
	"lasthost":    "last gateway host of a profile list",
	"autoconnect": "autoconnect flag of the login dialog",
	"certsigs":    "cached certificate signatures",
}

// OpenConnectFromNM maps a NetworkManager-openconnect `vpn.data`. form holds
// the remembered form answers (PickFormAnswers of the connection's secrets;
// may be nil). It refuses what vpncell must not run or store, and notes what
// it does not carry over.
func OpenConnectFromNM(data, form map[string]string) (*OpenConnect, error) {
	var rej []string
	var unknown []string
	for k := range data {
		switch {
		case ocHandled[k], ocDropped[k] != "":
		case strings.HasPrefix(k, "form:"), strings.HasSuffix(k, "-flags"):
			// Form answers (read below from data or secrets) and secret flags.
		default:
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		rej = append(rej, "vpn.data has settings vpncell does not know how to import: "+strings.Join(unknown, ", "))
	}
	on := func(k string) bool { return yes(data[k]) }
	if on("enable_csd_trojan") || data["csd_wrapper"] != "" {
		rej = append(rej, "Cisco Secure Desktop / HostScan (enable_csd_trojan, csd_wrapper) would run code downloaded from the gateway; gateways that require it are not supported")
	}
	if data["proxy"] != "" {
		rej = append(rej, "a proxy is not supported (the tunnel must not depend on a host proxy)")
	}
	if m := data["stoken_source"]; m != "" && m != "disabled" {
		rej = append(rej, fmt.Sprintf("a software token (stoken_source %q) is not imported: an OTP seed stored on disk would turn the second factor into a password; vpncell asks for the one-time code at login (--login interactive)", m))
	}
	if data["stoken_string"] != "" {
		rej = append(rej, "stoken_string (a token seed) is never imported")
	}
	if data["mcacert"] != "" || data["mcakey"] != "" || data["mca_key_pass"] != "" {
		rej = append(rej, "a machine certificate (mcacert, mcakey) has no vpncell equivalent")
	}

	o := &OpenConnect{Protocol: data["protocol"], NoDTLS: on("disable_udp")}
	gw, err := gatewayURL(data["gateway"])
	if err != nil {
		rej = append(rej, err.Error())
	}
	o.URL = gw

	if c := data["usercert"]; c != "" {
		if strings.HasPrefix(c, "pkcs11:") {
			rej = append(rej, "the client certificate is on a PKCS#11 token, which is not supported")
		}
		o.Cert = strings.TrimPrefix(c, "file://")
		o.Key = strings.TrimPrefix(data["userkey"], "file://")
		if strings.HasPrefix(o.Key, "pkcs11:") {
			rej = append(rej, "the private key is on a PKCS#11 token, which is not supported")
		}
		o.Login = "certificate"
	} else {
		if data["authtype"] == "cert" {
			rej = append(rej, "authtype cert but no usercert")
		}
		// No password is stored (the user's keyring has it, and vpncell
		// never copies one): the user types it, with any one-time code,
		// at `vpncell login`.
		o.Login = "interactive"
	}

	o.User = formAnswer(data, form, ":username")
	o.Usergroup = formAnswer(data, form, ":group_list")

	if len(rej) > 0 {
		return nil, errors.New(strings.Join(rej, "; "))
	}
	var dropped []string
	for k, why := range ocDropped {
		if v := data[k]; v != "" && v != "no" {
			dropped = append(dropped, fmt.Sprintf("%s: %s", k, why))
		}
	}
	sort.Strings(dropped)
	o.NotCarried = dropped
	return o, nil
}

// gatewayURL turns the connection's gateway (a host, host:port, host/path
// or a full URL) into the https URL a profile takes. Other schemes and
// query strings are refused by the profile's own check; here only the
// scheme is added or checked, so the message names the NetworkManager value.
func gatewayURL(gw string) (string, error) {
	gw = strings.TrimSpace(gw)
	if gw == "" {
		return "", errors.New("vpn.data has no gateway")
	}
	if i := strings.Index(gw, "://"); i >= 0 {
		if !strings.EqualFold(gw[:i], "https") {
			return "", fmt.Errorf("gateway %q: only https is supported", gw)
		}
		gw = gw[i+3:]
	}
	// A bare IPv6 address (2001:db8::1) needs brackets in a URL.
	if strings.Count(gw, ":") > 1 && !strings.HasPrefix(gw, "[") && !strings.Contains(gw, "/") {
		gw = "[" + gw + "]"
	}
	return "https://" + gw, nil
}

// formAnswer returns the remembered answer of the login form's field with
// this suffix (":username", ":group_list"): "form:main:…" first, else the
// only other form that has one; ambiguous answers give "".
func formAnswer(data, form map[string]string, suffix string) string {
	var keys []string
	for _, m := range []map[string]string{form, data} {
		for k, v := range m {
			if strings.HasPrefix(k, "form:") && strings.HasSuffix(k, suffix) && v != "" {
				keys = append(keys, k)
			}
		}
	}
	get := func(k string) string {
		if v := form[k]; v != "" {
			return v
		}
		return data[k]
	}
	if v := get("form:main" + suffix); v != "" {
		return v
	}
	sort.Strings(keys)
	var only string
	for _, k := range keys {
		v := get(k)
		if only != "" && v != only {
			return ""
		}
		only = v
	}
	return only
}
