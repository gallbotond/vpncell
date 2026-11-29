package importer

import (
	"fmt"
	"strings"

	"github.com/gallbotond/vpncell/internal/profile"
)

// OCInput is what `vpncell import NAME --openconnect URL …` sends
// (DESIGN.md §10.2). There is no vendor file: every field comes from a flag
// with a fixed meaning, and nothing is passed to openconnect as a free-form
// option.
type OCInput struct {
	URL              string
	Protocol         string
	ServerCert       []string
	AllowHosts       []string
	Usergroup        string
	User             string
	Login            string
	Password         string // content of --password-file
	HasPasswordFile  bool
	NoDTLS           bool
	ReconnectTimeout int
}

// OCConfig is a checked OpenConnect import. Password is the password
// file's first line (stored root-only); the rest becomes the profile's
// [openconnect] table.
type OCConfig struct {
	Gateway          string
	Protocol         string
	ServerCert       []string
	AllowedHosts     []string
	Usergroup        string
	User             string
	Login            string
	Password         string
	DTLS             bool
	ReconnectTimeout int
}

// ParseOpenConnect checks an OpenConnect import. It never puts the
// password into the report or an error.
func ParseOpenConnect(in OCInput) (*OCConfig, *Report, error) {
	rep := &Report{}
	var rej []string
	c := &OCConfig{Gateway: in.URL, Protocol: in.Protocol, Usergroup: in.Usergroup, User: in.User,
		Login: in.Login, DTLS: !in.NoDTLS, ReconnectTimeout: in.ReconnectTimeout}
	if err := profile.CheckGatewayURL(in.URL); err != nil {
		rej = append(rej, "gateway URL: "+err.Error())
	}
	if c.Protocol == "" {
		c.Protocol = profile.ProtocolAnyConnect
	}
	if c.Protocol != profile.ProtocolAnyConnect {
		rej = append(rej, fmt.Sprintf("--protocol %q is not supported (supported: %s)", printable(c.Protocol), profile.ProtocolAnyConnect))
	}
	if len(in.ServerCert) == 0 {
		rej = append(rej, "no server certificate pin (--servercert pin-sha256:…)")
	}
	if len(in.ServerCert) > profile.MaxPins {
		rej = append(rej, fmt.Sprintf("at most %d --servercert pins", profile.MaxPins))
	}
	seen := map[string]bool{}
	for _, p := range in.ServerCert {
		if err := profile.CheckPin(p); err != nil {
			rej = append(rej, "--servercert: "+err.Error())
			continue
		}
		if !seen[p] {
			seen[p] = true
			c.ServerCert = append(c.ServerCert, p)
		}
	}
	if len(in.AllowHosts) > profile.MaxPins {
		rej = append(rej, fmt.Sprintf("at most %d --allow-host entries", profile.MaxPins))
	}
	gw := ""
	if profile.CheckGatewayURL(in.URL) == nil {
		gw = (&profile.OpenConnect{Gateway: in.URL}).GatewayHost()
	}
	for _, h := range in.AllowHosts {
		if err := profile.CheckHost(h); err != nil {
			rej = append(rej, "--allow-host: "+err.Error())
			continue
		}
		if strings.EqualFold(h, gw) {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("--allow-host %s is the gateway itself; not needed", h))
			continue
		}
		c.AllowedHosts = append(c.AllowedHosts, h)
	}
	if c.Usergroup != "" {
		if err := profile.CheckLoginName(c.Usergroup); err != nil {
			rej = append(rej, "--usergroup: "+err.Error())
		}
	}
	if c.User != "" {
		if err := profile.CheckLoginName(c.User); err != nil {
			rej = append(rej, "gateway user: "+err.Error())
		}
	}
	if c.Login == "" && in.HasPasswordFile {
		c.Login = profile.LoginPasswordFile
	}
	switch c.Login {
	case profile.LoginPasswordFile:
		if !in.HasPasswordFile {
			rej = append(rej, "login password-file needs --password-file")
		}
		if c.User == "" {
			rej = append(rej, "login password-file needs the gateway user name")
		}
		pw, err := firstLine(in.Password)
		if err != nil {
			rej = append(rej, "--password-file: "+err.Error())
		}
		c.Password = pw
	case "":
		rej = append(rej, "no login method: give --password-file")
	default:
		rej = append(rej, fmt.Sprintf("login %q is not supported by this version (supported: %s)", printable(c.Login), profile.LoginPasswordFile))
	}
	if c.ReconnectTimeout != 0 && (c.ReconnectTimeout < 10 || c.ReconnectTimeout > 86400) {
		rej = append(rej, fmt.Sprintf("--reconnect-timeout %d out of range (10–86400 s)", c.ReconnectTimeout))
	}
	if len(rej) > 0 {
		return nil, rep, &ImportError{Reasons: rej}
	}
	rep.Kept = append(rep.Kept, "gateway "+c.Gateway, "protocol "+c.Protocol)
	for _, p := range c.ServerCert {
		rep.Kept = append(rep.Kept, "server certificate "+p)
	}
	for _, h := range c.AllowedHosts {
		rep.Kept = append(rep.Kept, "allowed host "+h)
	}
	rep.Kept = append(rep.Kept, "login "+c.Login)
	if c.User != "" {
		rep.Kept = append(rep.Kept, "gateway user "+c.User)
	}
	if c.Usergroup != "" {
		rep.Kept = append(rep.Kept, "user group "+c.Usergroup)
	}
	if c.Login == profile.LoginPasswordFile {
		rep.Kept = append(rep.Kept, "password (stored root-only, never shown)")
	}
	if !c.DTLS {
		rep.Kept = append(rep.Kept, "DTLS off (TLS only)")
	}
	return c, rep, nil
}

// firstLine returns the first line of a password file: no other control
// characters, not empty, at most 1024 bytes.
func firstLine(s string) (string, error) {
	line, _, _ := strings.Cut(s, "\n")
	line = strings.TrimSuffix(line, "\r")
	if line == "" {
		return "", fmt.Errorf("the first line is empty")
	}
	if len(line) > 1024 {
		return "", fmt.Errorf("the first line is longer than 1024 bytes")
	}
	for _, r := range line {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("the first line has control characters")
		}
	}
	return line, nil
}

// printable shortens and quotes user input for messages.
func printable(s string) string {
	if len(s) > 64 {
		s = s[:64] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
