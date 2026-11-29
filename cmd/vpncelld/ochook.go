package main

import (
	"github.com/gallbotond/vpncell/internal/backend/openconnect"
	"github.com/gallbotond/vpncell/internal/daemon"
)

// runOCExec is `vpncelld oc-exec <profile>`, the main process of
// vpncell-openconnect@<profile>.service (DESIGN.md §4.5.3).
func runOCExec(args []string) int {
	return openconnect.RunExec(args, openconnect.ExecDeps{Ifname: daemon.ProfileIfname, Hook: daemon.HookBinary()})
}

// runOCHook is `vpncelld oc-hook <profile>`, openconnect's --script
// (DESIGN.md §4.5.4).
func runOCHook(args []string) int {
	return openconnect.RunHook(args, openconnect.HookDeps{Ifname: daemon.ProfileIfname, WriteDNS: daemon.WriteProfileDNS})
}
