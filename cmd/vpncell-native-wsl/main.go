// vpncell-native-wsl is Firefox's native messaging host on Windows for
// vpncell in WSL2 (DESIGN.md §17.4 item 8). It runs the Linux
// vpncell-native in the configured WSL distribution and copies bytes both
// ways. Firefox passes the manifest path and the extension id as
// arguments; they are not needed.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/gallbotond/vpncell/internal/wslrelay"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("vpncell-native-wsl", version)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpncell-native-wsl:", err)
		os.Exit(1)
	}
	s, err := wslrelay.LoadSettings(filepath.Join(filepath.Dir(exe), wslrelay.SettingsFile))
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpncell-native-wsl:", err)
		os.Exit(1)
	}
	if len(os.Args) == 2 && os.Args[1] == wslrelay.KeepAliveFlag {
		os.Exit(keepAlive(filepath.Dir(exe), s))
	}
	code, err := wslrelay.Run(context.Background(), wslrelay.Options{Distro: s.Distro}, os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpncell-native-wsl:", err)
	}
	os.Exit(code)
}

// keepAlive is the logon entry `vpncell windows-setup --keep-alive` registers
// (DESIGN.md §17.4 item 7): it holds the distro so that WSL does not stop
// it. It has no console (it runs under conhost --headless), so it logs to a
// file next to the relay, which is cut when it gets long.
func keepAlive(dir string, s wslrelay.Settings) int {
	release, ok := wslrelay.SingleInstance("vpncell-keep-alive")
	if !ok {
		return 0 // already running for this user
	}
	defer release()
	path := filepath.Join(dir, wslrelay.KeepAliveLog)
	if st, err := os.Stat(path); err == nil && st.Size() > 256<<10 {
		os.Remove(path)
	}
	log, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log = nil
	}
	var w io.Writer = io.Discard
	if log != nil {
		defer log.Close()
		w = log
	}
	if err := wslrelay.KeepAlive(context.Background(), wslrelay.Options{Distro: s.Distro}, w); err != nil {
		fmt.Fprintln(w, "keep-alive:", err)
		return 1
	}
	return 0
}
