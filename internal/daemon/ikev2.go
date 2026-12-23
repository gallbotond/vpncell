package daemon

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/dnsfiles"
	"github.com/gallbotond/vpncell/internal/importer"
	"github.com/gallbotond/vpncell/internal/profile"
)

// importIKEv2 checks an IKEv2 import (DESIGN.md §10.2) and writes the files
// its login uses (CA, certificate and key, PSK, password) into stage; the
// profile refers to them under dir.
func (d *Daemon) importIKEv2(req *control.ImportRequest, stage, dir string) (imported, *importer.Report, error) {
	cfg, rep, err := importer.ParseIKEv2(req.Config, req.Files)
	if err != nil {
		return imported{}, rep, err
	}
	if err := writeSecretDir(stage); err != nil {
		return imported{}, nil, err
	}
	files := []struct{ key, name, data string }{
		{"ca", "ca.pem", string(cfg.CA)}, {"cert", "cert.pem", string(cfg.Cert)}, {"key", "key.pem", string(cfg.Key)},
		{"psk_file", "psk", cfg.PSK}, {"password_file", "password", cfg.Password},
	}
	for _, f := range files {
		if f.data == "" {
			continue // not used by this auth
		}
		if err := dnsfiles.WriteAtomic(filepath.Join(stage, f.name), f.data, 0o600); err != nil {
			return imported{}, nil, err
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[ikev2]\nserver    = %s\nauth      = %s\n", tomlString(cfg.Server), tomlString(cfg.Auth))
	if cfg.RemoteID != "" {
		fmt.Fprintf(&b, "remote_id = %s\n", tomlString(cfg.RemoteID))
	}
	if cfg.LocalID != "" {
		fmt.Fprintf(&b, "local_id  = %s\n", tomlString(cfg.LocalID))
	}
	if cfg.EAPIdentity != "" {
		fmt.Fprintf(&b, "eap_identity = %s\n", tomlString(cfg.EAPIdentity))
	}
	if cfg.Login == profile.LoginInteractive {
		fmt.Fprintf(&b, "login     = %s\n", tomlString(cfg.Login))
	}
	if cfg.ReusePassword {
		b.WriteString("reuse_password = true\n")
	}
	for _, f := range files {
		if f.data != "" {
			fmt.Fprintf(&b, "%s = %s\n", f.key, tomlString(filepath.Join(dir, f.name)))
		}
	}
	fmt.Fprintf(&b, "ipv6      = %t\nremote_ts = %s\n", cfg.IPv6, tomlList(cfg.RemoteTS))
	if len(cfg.IKEProposals) > 0 {
		fmt.Fprintf(&b, "ike_proposals = %s\n", tomlList(cfg.IKEProposals))
	}
	if len(cfg.ESPProposals) > 0 {
		fmt.Fprintf(&b, "esp_proposals = %s\n", tomlList(cfg.ESPProposals))
	}
	if !cfg.MOBIKE {
		b.WriteString("mobike    = false\n")
	}
	if !ikev2.Installed() {
		rep.Warnings = append(rep.Warnings, ikev2.ErrNotInstalled.Error())
	} else if pkgs := ikev2.MissingPlugins(cfg.Auth); len(pkgs) > 0 {
		rep.Warnings = append(rep.Warnings, ikev2.ErrMissingPlugins(cfg.Auth, pkgs).Error())
	}
	usePushed := true
	rep.Warnings = append(rep.Warnings, "DNS servers come from the gateway (dns.use_pushed = true); add [dns] servers if it sends none")
	if len(cfg.DNSSearch) == 0 {
		rep.Warnings = append(rep.Warnings, "search domains the gateway sends do not reach vpncell (strongSwan drops them); set dns_search in the import file, or [dns] search, for short names")
	}
	return imported{
		backend: profile.BackendIKEv2,
		section: b.String(),
		dns:     dnsSettings{Servers: []string{}, Search: nonNil(cfg.DNSSearch), UsePushed: &usePushed},
	}, rep, nil
}

// ProfileIkIfname returns the XFRM interface name of an IKEv2 profile from
// the daemon's state file, for `vpncelld ik-hook` (a separate process,
// charon's child). It never allocates an index: the daemon does that
// before it brings the profile up.
func ProfileIkIfname(name string) (string, error) {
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
	return fmt.Sprintf("%s%d", brand.IkIfPrefix, n), nil
}

// cleanupIKEv2 removes what the IKEv2 backend leaves behind: vpnik* links
// in the host namespace, XFRM entries in vpncell's if_id range, and the
// charon unit (first start since boot, and package removal). Not part of
// vpncelld.service, charon survives daemon restarts; this runs only when
// nothing is adopted.
func cleanupIKEv2(d *Daemon) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if ikev2.CharonActive(ctx) {
		d.log.Info("stopping leftover " + brand.CharonUnit)
		ikev2.StopCharon(ctx)
	}
	ikev2.CleanupAll(d.log)
}
