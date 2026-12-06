package main

import (
	"errors"
	"fmt"

	"github.com/gallbotond/vpncell/internal/backend/openconnect"
	"github.com/gallbotond/vpncell/internal/client"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/daemon"
	"github.com/gallbotond/vpncell/internal/ocauth"
)

// runOCExec is `vpncelld oc-exec <profile>`, the main process of
// vpncell-openconnect@<profile>.service (DESIGN.md §4.5.3).
func runOCExec(args []string) int {
	return openconnect.RunExec(args, openconnect.ExecDeps{Ifname: daemon.ProfileIfname, Hook: daemon.HookBinary(), TunnelSecret: tunnelSecret})
}

// tunnelSecret asks vpncelld for a held login over the control socket
// (DESIGN.md §11 tunnel_secret; the daemon checks that the caller is this
// unit).
func tunnelSecret(name string) (ocauth.Checked, bool, error) {
	r, err := client.Call(control.Request{Type: "tunnel_secret", Profile: name})
	if err != nil {
		var ce *control.Error
		if errors.As(err, &ce) && ce.Code == control.ErrNotFound {
			return ocauth.Checked{}, false, nil
		}
		if errors.As(err, &ce) && ce.Code == control.ErrDenied {
			return ocauth.Checked{}, false, fmt.Errorf("%w: %s", openconnect.ErrSecretDenied, ce.Message)
		}
		return ocauth.Checked{}, false, err
	}
	if r.Secret == nil {
		return ocauth.Checked{}, false, nil
	}
	return ocauth.Checked{Cookie: r.Secret.Cookie, ConnectURL: r.Secret.ConnectURL, Resolve: r.Secret.Resolve}, true, nil
}

// runOCHook is `vpncelld oc-hook <profile>`, openconnect's --script
// (DESIGN.md §4.5.4).
func runOCHook(args []string) int {
	return openconnect.RunHook(args, openconnect.HookDeps{Ifname: daemon.ProfileIfname, WriteDNS: daemon.WriteProfileDNS})
}
