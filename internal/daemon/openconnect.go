package daemon

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/gallbotond/vpncell/internal/backend/openconnect"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/dnsfiles"
	"github.com/gallbotond/vpncell/internal/importer"
	"github.com/gallbotond/vpncell/internal/profile"
)

func (d *Daemon) registerOpenConnect() {
	d.backends[profile.BackendOpenConnect] = openconnect.New(d.log)
}

// importOpenConnect checks an OpenConnect import (DESIGN.md §10.2) and
// writes the password file into stage; the profile refers to it under dir.
func (d *Daemon) importOpenConnect(req *control.ImportRequest, stage, dir string) (imported, *importer.Report, error) {
	in := req.OpenConnect
	if in == nil {
		return imported{}, nil, control.Errorf(control.ErrBadRequest, "missing openconnect settings")
	}
	if !openconnect.Installed() {
		return imported{}, nil, control.Errorf(control.ErrImport, "%v", openconnect.ErrNotInstalled)
	}
	cfg, rep, err := importer.ParseOpenConnect(importer.OCInput{
		URL: in.URL, Protocol: in.Protocol, ServerCert: in.ServerCert, AllowHosts: in.AllowHosts,
		Usergroup: in.Usergroup, User: in.User, Login: in.Login, Password: in.Password,
		HasPasswordFile: in.HasPassword, NoDTLS: in.NoDTLS, ReconnectTimeout: in.ReconnectTimeout,
		Cert: in.Cert, Key: in.Key,
	})
	if err != nil {
		return imported{}, rep, err
	}
	if err := writeSecretDir(stage); err != nil {
		return imported{}, nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[openconnect]\ngateway     = %s\nprotocol    = %s\nserver_cert = %s\n", tomlString(cfg.Gateway), tomlString(cfg.Protocol), tomlList(cfg.ServerCert))
	if len(cfg.AllowedHosts) > 0 {
		fmt.Fprintf(&b, "allowed_hosts = %s\n", tomlList(cfg.AllowedHosts))
	}
	fmt.Fprintf(&b, "login       = %s\n", tomlString(cfg.Login))
	if cfg.User != "" {
		fmt.Fprintf(&b, "user        = %s\n", tomlString(cfg.User))
	}
	if cfg.Usergroup != "" {
		fmt.Fprintf(&b, "usergroup   = %s\n", tomlString(cfg.Usergroup))
	}
	if cfg.Login == profile.LoginPasswordFile {
		if err := dnsfiles.WriteAtomic(filepath.Join(stage, "password"), cfg.Password+"\n", 0o600); err != nil {
			return imported{}, nil, err
		}
		fmt.Fprintf(&b, "password_file = %s\n", tomlString(filepath.Join(dir, "password")))
	}
	if cc := cfg.ClientCert; cc != nil {
		if err := dnsfiles.WriteAtomic(filepath.Join(stage, "cert.pem"), string(cc.CertPEM), 0o600); err != nil {
			return imported{}, nil, err
		}
		if err := dnsfiles.WriteAtomic(filepath.Join(stage, "key.pem"), string(cc.KeyPEM), 0o600); err != nil {
			return imported{}, nil, err
		}
		fmt.Fprintf(&b, "cert        = %s\nkey         = %s\n", tomlString(filepath.Join(dir, "cert.pem")), tomlString(filepath.Join(dir, "key.pem")))
	}
	if !cfg.DTLS {
		b.WriteString("dtls        = false\n")
	}
	if cfg.ReconnectTimeout != 0 {
		fmt.Fprintf(&b, "reconnect_timeout = %d\n", cfg.ReconnectTimeout)
	}
	usePushed := true
	rep.Warnings = append(rep.Warnings, "DNS servers come from the gateway (dns.use_pushed = true); add [dns] servers if it pushes none")
	return imported{
		backend: profile.BackendOpenConnect,
		section: b.String(),
		dns:     dnsSettings{Servers: []string{}, Search: []string{}, UsePushed: &usePushed},
	}, rep, nil
}

// ProfileIfname returns the tunnel interface name of an OpenConnect
// profile from the daemon's state file, for `vpncelld oc-exec` (a separate
// process in the profile's unit). It never allocates an index: the daemon
// does that before it starts the unit.
func ProfileIfname(name string) (string, error) {
	st, err := loadState()
	if err != nil {
		return "", err
	}
	st.mu.Lock()
	n, ok := st.s.Indexes[name]
	st.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("no interface index for profile %s in %s", name, filepath.Join(brand.StateDir, "state.json"))
	}
	return fmt.Sprintf("%s%d", brand.OcIfPrefix, n), nil
}
