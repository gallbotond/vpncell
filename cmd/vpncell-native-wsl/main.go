// vpncell-native-wsl is Firefox's native messaging host on Windows for
// vpncell in WSL2 (DESIGN.md §17.4 item 8). It runs the Linux
// vpncell-native in the configured WSL distribution and copies bytes both
// ways. Firefox passes the manifest path and the extension id as
// arguments; they are not needed.
package main

import (
	"context"
	"fmt"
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
	code, err := wslrelay.Run(context.Background(), wslrelay.Options{Distro: s.Distro}, os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpncell-native-wsl:", err)
	}
	os.Exit(code)
}
