//go:build !windows

package wslrelay

// SingleInstance reports whether this is the only process holding the named
// lock. Only Windows has one.
func SingleInstance(name string) (release func(), ok bool) { return func() {}, true }
