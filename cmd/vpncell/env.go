package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/gallbotond/vpncell/internal/client"
	"github.com/gallbotond/vpncell/internal/control"
)

// `vpncell env` (DESIGN.md §17.7, option T1): print the proxy environment
// variables of a profile. It is best effort and NOT confined: only programs
// that honour the variables use the profile.

// socksURL is the profile's SOCKS5 proxy URL; the proxy resolves names
// (socks5h).
func socksURL(s *control.SocksInfo) string {
	return fmt.Sprintf("socks5h://%s:%s@%s:%d", s.Username, s.Password, s.Host, s.Port)
}

// envVars are the variables that programs read for a proxy.
var envVars = []string{"ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"}

// posixQuote quotes s for sh, bash and zsh.
func posixQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// psQuote quotes s for PowerShell (single-quoted: nothing is expanded).
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// envScript returns the lines that set the variables. POSIX programs differ
// in the case they read (curl ignores an upper-case HTTP_PROXY, for
// example), so both cases are set; Windows variable names ignore case.
func envScript(url string, powershell bool) string {
	var b strings.Builder
	for _, v := range envVars {
		if powershell {
			fmt.Fprintf(&b, "$env:%s = %s\n", v, psQuote(url))
			continue
		}
		fmt.Fprintf(&b, "export %s=%s %s=%s\n", v, posixQuote(url), strings.ToLower(v), posixQuote(url))
	}
	return b.String()
}

const envWarningCommon = "vpncell: warning: this is best effort, not confined. Programs that honour these variables send their traffic, " +
	"host names included, through the profile. Programs that ignore them connect directly over the normal connection and " +
	"resolve names there; nothing fails closed. The proxy password is visible to your other processes."

// envWarning is printed to standard error, so that the standard output
// stays clean for eval or Invoke-Expression.
func envWarning(powershell bool) string {
	if !powershell {
		return envWarningCommon + " For a confined shell use `vpncell shell <profile>`."
	}
	return envWarningCommon + "\nvpncell: warning: in Windows, curl.exe, git and PowerShell 7 (.NET 6 or later) honour them; " +
		"Windows PowerShell 5.1 and WinHTTP tools (including many installers) have no SOCKS support, and Node.js and ssh ignore them." +
		" Windows programs are not confined; `vpncell shell <profile>` inside the WSL distro is."
}

func cmdEnv(args []string) error {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ps := fs.Bool("powershell", false, "PowerShell syntax ($env:NAME = 'value')")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 1 {
		return fmt.Errorf("usage: vpncell env [--powershell] <profile>\n  prints the proxy environment variables of the profile (best effort, not confined)\n  POSIX shells: eval \"$(vpncell env <profile>)\"\n  PowerShell (from Windows): wsl vpncell env --powershell <profile> | Invoke-Expression")
	}
	r, err := client.Call(control.Request{Type: "socks", Profile: pos[0]})
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stdout, envScript(socksURL(r.Socks), *ps))
	fmt.Fprintln(os.Stderr, envWarning(*ps))
	return nil
}
