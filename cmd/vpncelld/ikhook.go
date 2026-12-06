package main

import (
	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/internal/daemon"
)

// runIKHook is `vpncelld ik-hook <profile>`, charon's updown script
// (DESIGN.md §4.6.2).
func runIKHook(args []string) int {
	return ikev2.RunHook(args, ikev2.HookDeps{Ifname: daemon.ProfileIkIfname, WriteDNS: daemon.WriteProfileDNS})
}
