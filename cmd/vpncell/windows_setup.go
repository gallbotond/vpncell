package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/client"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/platform"
	"github.com/gallbotond/vpncell/internal/wslrelay"
)

// `vpncell windows-setup` (DESIGN.md §17.4 item 8): set up Windows Firefox
// for the current Windows user from inside the WSL2 distro. No admin is
// needed. It
//   - copies the relay vpncell-native-wsl.exe from the .deb to
//     %LOCALAPPDATA%\vpncell\,
//   - writes the relay's settings (this distro) and Firefox's manifest next
//     to it,
//   - registers the manifest under HKCU\SOFTWARE\Mozilla\NativeMessagingHosts
//     through Windows interop (reg.exe),
// and prints the elevated command that adds Firefox's policy (HKLM needs
// admin) and the one that removes it. --remove undoes the per-user part.

const (
	winRelayName    = "vpncell-native-wsl.exe"
	winManifestName = "vpncell-native.json"
	winRegKey       = `HKCU\SOFTWARE\Mozilla\NativeMessagingHosts\` + brand.NativeHost
	winPolicyBase   = `HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Preferences`
)

// winSetup holds what the command needs from its surroundings, so that
// tests can replace it.
type winSetup struct {
	out       io.Writer
	wsl       bool
	distro    string
	relaySrc  string
	osRelease string
	// inSession reports whether the caller runs inside a profile session.
	inSession func() (bool, error)
	// run runs a Windows program through interop and returns its standard
	// output.
	run func(name string, args ...string) (string, error)
	// wslpath converts a path: flag "-u" Windows to Linux, "-w" Linux to
	// Windows.
	wslpath func(flag, path string) (string, error)
}

func newWinSetup() *winSetup {
	s := &winSetup{
		out:       os.Stdout,
		wsl:       platform.WSL(),
		relaySrc:  brand.WindowsRelay,
		osRelease: "/etc/os-release",
		inSession: callerInSession,
		run:       runWindows,
		wslpath: func(flag, p string) (string, error) {
			out, err := exec.Command("wslpath", flag, p).Output()
			return strings.TrimRight(string(out), "\r\n"), err
		},
	}
	s.distro = os.Getenv("WSL_DISTRO_NAME")
	if s.distro == "" && s.wsl { // sudo and cron drop it
		if root, err := s.wslpath("-w", "/"); err == nil {
			s.distro = distroFromRoot(root)
		}
	}
	return s
}

// distroFromRoot extracts the distribution name from the Windows path of
// the distro's root, `\\wsl.localhost\Ubuntu-26.04\` (older: `\\wsl$\...`).
func distroFromRoot(root string) string {
	root = strings.TrimRight(root, `\`)
	for _, p := range []string{`\\wsl.localhost\`, `\\wsl$\`} {
		if rest, ok := strings.CutPrefix(root, p); ok && !strings.Contains(rest, `\`) {
			return rest
		}
	}
	return ""
}

// callerInSession asks the daemon (it finds the caller's session from its
// cgroup; the environment is not trusted). If the daemon cannot be asked,
// the environment decides.
func callerInSession() (bool, error) {
	r, err := client.Call(control.Request{Type: "current"})
	if err == nil && r.Current != nil {
		return r.Current.Session != nil, nil
	}
	return os.Getenv(brand.EnvSession) != "" || os.Getenv(brand.EnvProfile) != "", nil
}

// windowsExe finds a Windows program: in PATH, else in the Windows system
// directory of any mounted drive. sudo and some shells drop WSL's additions
// to PATH.
func windowsExe(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	if m, _ := filepath.Glob("/mnt/*/Windows/System32/" + name); len(m) > 0 {
		sort.Strings(m)
		return m[0], nil
	}
	return "", fmt.Errorf("%s: not found in PATH or in /mnt/*/Windows/System32 (is the Windows drive mounted?)", name)
}

// runWindows runs a Windows program from a Windows working directory (a
// Windows program cannot start from a Linux directory).
func runWindows(name string, args ...string) (string, error) {
	path, err := windowsExe(name)
	if err != nil {
		return "", err
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = "/mnt/c"
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	out, err := cmd.Output()
	text := strings.ReplaceAll(strings.TrimSpace(string(out)), "\r", "")
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		msg := strings.TrimSpace(strings.ReplaceAll(string(bytes.ReplaceAll(ee.Stderr, []byte{0}, nil)), "\r", ""))
		return text, fmt.Errorf("%s: %w: %s", name, err, msg)
	}
	return text, err
}

// osReleaseOK accepts Ubuntu 26.04 only (DECISIONS.md "Supported platform").
func osReleaseOK(content string) (string, bool) {
	kv := map[string]string{}
	for _, l := range strings.Split(content, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			kv[k] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	name := kv["PRETTY_NAME"]
	if name == "" {
		name = kv["ID"] + " " + kv["VERSION_ID"]
	}
	return name, kv["ID"] == "ubuntu" && kv["VERSION_ID"] == "26.04"
}

// precheck refuses where the setup cannot work or must not run.
func (s *winSetup) precheck() error {
	if !s.wsl {
		return errors.New("this is not a WSL2 distribution; windows-setup sets up Windows Firefox for vpncell running inside WSL2 (DESIGN.md §17.4)")
	}
	in, err := s.inSession()
	if err != nil {
		return err
	}
	if in {
		return errors.New("run windows-setup outside a profile session: it needs Windows interop, which sessions do not have (leave this shell first)")
	}
	b, err := os.ReadFile(s.osRelease)
	if err != nil {
		return err
	}
	if name, ok := osReleaseOK(string(b)); !ok {
		return fmt.Errorf("this distribution is %q; vpncell on WSL2 is supported on Ubuntu 26.04 only", name)
	}
	if s.distro == "" {
		return errors.New("cannot find out the name of this WSL distribution (WSL_DISTRO_NAME is not set and `wslpath -w /` did not tell)")
	}
	if err := wslrelay.ValidDistro(s.distro); err != nil {
		return fmt.Errorf("the WSL distribution name: %w", err)
	}
	return nil
}

// localDir returns the Linux and Windows paths of %LOCALAPPDATA%\vpncell.
func (s *winSetup) localDir() (linux, windows string, err error) {
	// chcp 65001 makes cmd.exe write UTF-8, so user names with accents work.
	out, err := s.run("cmd.exe", "/c", "chcp 65001 >nul & echo %LOCALAPPDATA%")
	if err != nil {
		return "", "", fmt.Errorf("cannot run Windows programs from this distribution (interop is off, or you are in a profile shell): %w", err)
	}
	la := strings.TrimSpace(out)
	if len(la) < 4 || la[1] != ':' || la[2] != '\\' {
		return "", "", fmt.Errorf("unexpected %%LOCALAPPDATA%%: %q", la)
	}
	lin, err := s.wslpath("-u", la)
	if err != nil {
		return "", "", fmt.Errorf("wslpath %s: %w", la, err)
	}
	return filepath.Join(lin, brand.Name), la + `\` + brand.Name, nil
}

// Setup does the per-user setup and prints what it did.
func (s *winSetup) Setup(strict bool) error {
	if err := s.precheck(); err != nil {
		return err
	}
	dir, winDir, err := s.localDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	exe := filepath.Join(dir, winRelayName)
	if err := copyIfDifferent(s.relaySrc, exe); err != nil {
		return err
	}
	settings, _ := json.Marshal(wslrelay.Settings{Distro: s.distro})
	if err := os.WriteFile(filepath.Join(dir, wslrelay.SettingsFile), append(settings, '\n'), 0o644); err != nil {
		return err
	}
	winExe := winDir + `\` + winRelayName
	manifest := filepath.Join(dir, winManifestName)
	if err := os.WriteFile(manifest, []byte(windowsManifest(winExe)), 0o644); err != nil {
		return err
	}
	winManifest := winDir + `\` + winManifestName
	if _, err := s.run("reg.exe", "add", winRegKey, "/ve", "/t", "REG_SZ", "/d", winManifest, "/f"); err != nil {
		return fmt.Errorf("registering the native messaging host: %w", err)
	}
	fmt.Fprintf(s.out, "Windows Firefox set up for your Windows user:\n  distribution: %s\n  relay:        %s\n  manifest:     %s\n  registry:     %s\n",
		s.distro, winExe, winManifest, winRegKey)
	fmt.Fprintf(s.out, "\nFirefox policy (optional; needs an elevated PowerShell). It stops Firefox looking up HTTPS records\noutside the proxy (README \"Firefox\"). Add:\n\n  %s\n\nRemove:\n\n  %s\n\nRestart Firefox to apply it. `vpncell windows-setup --remove` undoes the per-user setup above.\n",
		policyAddCommand(strict), policyRemoveCommand())
	return nil
}

// Remove undoes Setup's per-user part and leaves nothing of it.
func (s *winSetup) Remove() error {
	if err := s.precheck(); err != nil {
		return err
	}
	dir, _, err := s.localDir()
	if err != nil {
		return err
	}
	var problems []string
	if _, err := s.run("reg.exe", "query", winRegKey); err == nil { // exists
		if _, err := s.run("reg.exe", "delete", winRegKey, "/f"); err != nil {
			problems = append(problems, fmt.Sprintf("removing %s: %v", winRegKey, err))
		} else {
			fmt.Fprintln(s.out, "removed", winRegKey)
		}
	} else {
		fmt.Fprintln(s.out, winRegKey, "was not registered")
	}
	for _, f := range []string{winRelayName, winManifestName, wslrelay.SettingsFile} {
		p := filepath.Join(dir, f)
		if err := os.Remove(p); err == nil {
			fmt.Fprintln(s.out, "removed", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, fmt.Sprintf("removing %s: %v (is Firefox still running the relay? close it and run this again)", p, err))
		}
	}
	if err := os.Remove(dir); err == nil {
		fmt.Fprintln(s.out, "removed", dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		if rest, _ := os.ReadDir(dir); len(rest) > 0 {
			problems = append(problems, fmt.Sprintf("%s is not empty (%d other file(s)); left in place", dir, len(rest)))
		}
	}
	fmt.Fprintf(s.out, "\nThe Firefox policy needs an elevated PowerShell to remove, if you added it:\n\n  %s\n", policyRemoveCommand())
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	return nil
}

// windowsManifest is Firefox's native messaging manifest for the relay.
func windowsManifest(winExe string) string {
	b, _ := json.MarshalIndent(map[string]any{
		"name":               brand.NativeHost,
		"description":        "vpncell native messaging host (WSL2)",
		"path":               winExe,
		"type":               "stdio",
		"allowed_extensions": []string{brand.ExtensionID},
	}, "", "  ")
	return string(b) + "\n"
}

// copyIfDifferent copies src to dst unless dst already has the same
// content (a running relay cannot be replaced on Windows, and a rerun
// should not need to).
func copyIfDifferent(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("the relay from the package: %w (is the vpncell package complete?)", err)
	}
	if old, err := os.ReadFile(dst); err == nil && sha256.Sum256(old) == sha256.Sum256(data) {
		return nil
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("replacing %s: %w (is Firefox running the relay? close it and run this again)", dst, err)
	}
	return nil
}

// policyPrefs are the Firefox preferences vpncell locks, sorted: the
// default ones, and with strict the HTTPS-First ones too (policy.go).
func policyPrefs(strict bool) (names []string, values map[string]bool) {
	values = map[string]bool{}
	add := func(m map[string]any) {
		for k, v := range m {
			b, _ := v.(bool)
			values[k] = b
		}
	}
	add(firefoxPolicyPrefs)
	if strict {
		add(firefoxPolicyStrictPrefs)
	}
	for k := range values {
		names = append(names, k)
	}
	sort.Strings(names)
	return names, values
}

// policyAddCommand is one PowerShell command (elevated) that locks the
// preferences through Firefox's registry policy: a subkey per preference
// with Value (0/1 are read as booleans for boolean preferences) and Status.
func policyAddCommand(strict bool) string {
	names, values := policyPrefs(strict)
	var pairs []string
	for _, n := range names {
		v := 0
		if values[n] {
			v = 1
		}
		pairs = append(pairs, fmt.Sprintf("'%s'=%d", n, v))
	}
	return fmt.Sprintf(`$b='%s'; $h=@{%s}; foreach($n in $h.Keys){ $k=Join-Path $b $n; New-Item $k -Force|Out-Null; `+
		`New-ItemProperty $k -Name Value -PropertyType DWord -Value $h[$n] -Force|Out-Null; `+
		`New-ItemProperty $k -Name Status -PropertyType String -Value locked -Force|Out-Null }`,
		winPolicyBase, strings.Join(pairs, ";"))
}

// policyRemoveCommand removes every preference vpncell may have locked
// (also the strict ones), then the keys above them (Preferences, Firefox,
// Mozilla) that are left empty, with no subkeys and no values, so that
// nothing of vpncell stays. Keys that hold other policies stay.
func policyRemoveCommand() string {
	names, _ := policyPrefs(true)
	var q []string
	for _, n := range names {
		q = append(q, "'"+n+"'")
	}
	return fmt.Sprintf(`$b='%s'; foreach($n in %s){ Remove-Item (Join-Path $b $n) -Recurse -ErrorAction SilentlyContinue }; `+
		`foreach($k in $b,(Split-Path $b),(Split-Path (Split-Path $b))){ `+
		`if((Test-Path $k) -and -not (Get-ChildItem $k) -and -not (Get-Item $k).ValueCount){ Remove-Item $k } }`,
		winPolicyBase, strings.Join(q, ","))
}

func cmdWindowsSetup(args []string) error {
	fs := flag.NewFlagSet("windows-setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	remove := fs.Bool("remove", false, "undo the per-user setup")
	strict := fs.Bool("strict", false, "also print the policy for HTTPS-First (as `firefox-policy install --strict`)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*remove && *strict) {
		return errors.New("usage: vpncell windows-setup [--strict] | --remove\n  (inside the WSL2 distribution) set up Windows Firefox for your Windows user:\n  copies the relay, writes its settings and Firefox's manifest, registers it under HKCU")
	}
	s := newWinSetup()
	if *remove {
		return s.Remove()
	}
	return s.Setup(*strict)
}
