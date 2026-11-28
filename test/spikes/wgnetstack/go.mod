// Spike for issue #69 (DESIGN.md "Other platforms"): one userspace
// WireGuard + gVisor network stack per profile behind the existing SOCKS
// server, with no adapters, routes or host DNS. Its own module, so that
// gVisor does not enter the main module's dependencies.
module github.com/gallbotond/vpncell/test/spikes/wgnetstack

go 1.26.8

require (
	github.com/gallbotond/vpncell v0.0.0
	github.com/miekg/dns v1.1.73
	golang.org/x/net v0.63.0
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee
)

require (
	github.com/google/btree v1.1.2 // indirect
	github.com/vishvananda/netlink v1.3.1 // indirect
	github.com/vishvananda/netns v0.0.5 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/time v0.7.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c // indirect
)

replace github.com/gallbotond/vpncell => ../../..
