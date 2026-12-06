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

func (d *Daemon) registerIKEv2() {
	d.backends[profile.BackendIKEv2] = ikev2.New(d.log, hookBinary())
}

// importIKEv2 checks an IKEv2 import (DESIGN.md §10.2) and writes the CA,
// the client certificate and the key into stage; the profile refers to
// them under dir.
func (d *Daemon) importIKEv2(req *control.ImportRequest, stage, dir string) (imported, *importer.Report, error) {
	cfg, rep, err := importer.ParseIKEv2(req.Config, req.Files)
	if err != nil {
		return imported{}, rep, err
	}
	if err := writeSecretDir(stage); err != nil {
		return imported{}, nil, err
	}
	for name, data := range map[string][]byte{"ca.pem": cfg.CA, "cert.pem": cfg.Cert, "key.pem": cfg.Key} {
		if err := dnsfiles.WriteAtomic(filepath.Join(stage, name), string(data), 0o600); err != nil {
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
	fmt.Fprintf(&b, "ca        = %s\ncert      = %s\nkey       = %s\nremote_ts = %s\n",
		tomlString(filepath.Join(dir, "ca.pem")), tomlString(filepath.Join(dir, "cert.pem")),
		tomlString(filepath.Join(dir, "key.pem")), tomlList(cfg.RemoteTS))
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
	}
	usePushed := true
	rep.Warnings = append(rep.Warnings, "DNS servers come from the gateway (dns.use_pushed = true); add [dns] servers if it sends none")
	return imported{
		backend: profile.BackendIKEv2,
		section: b.String(),
		dns:     dnsSettings{Servers: []string{}, Search: []string{}, UsePushed: &usePushed},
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
