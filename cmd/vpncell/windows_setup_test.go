package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	fakeLocalAppData = `C:\Users\Test User\AppData\Local` // a space, as in real user names
	fakeOSRelease    = "PRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nID=ubuntu\n"
)

// fakeWindows stands in for Windows: a temp directory is the profile, and
// reg.exe calls are recorded.
type fakeWindows struct {
	t       *testing.T
	root    string // the Linux path of C:\
	reg     map[string]string
	calls   [][]string
	failReg bool
	noRun   bool
	// keep-alive: scripts that started it, instances "running" (stopped by
	// the Stop-Process script), and a failing start.
	started   []string
	running   int
	failStart bool
}

func (f *fakeWindows) toLinux(win string) string {
	rest := strings.TrimPrefix(win, `C:\`)
	return filepath.Join(f.root, strings.ReplaceAll(rest, `\`, "/"))
}

func (f *fakeWindows) toWindows(lin string) string {
	rest := strings.TrimPrefix(lin, f.root)
	return `C:` + strings.ReplaceAll(rest, "/", `\`)
}

func (f *fakeWindows) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.noRun {
		return "", errors.New("exec format error")
	}
	switch name {
	case "cmd.exe":
		return fakeLocalAppData, nil
	case "powershell.exe":
		script := args[len(args)-1]
		switch {
		case strings.Contains(script, "Start-Process"):
			if f.failStart {
				return "", errors.New("start failed")
			}
			f.started = append(f.started, script)
			return "", nil
		case strings.Contains(script, "Stop-Process"):
			n := f.running
			f.running = 0
			return fmt.Sprint(n), nil
		}
	case "reg.exe":
		// A value is "KEY\\NAME" ("" for the default value).
		valueKey := func(a []string) string {
			if len(a) > 2 && a[2] == "/v" {
				return a[1] + `\` + a[3]
			}
			return a[1]
		}
		switch args[0] {
		case "add":
			if f.failReg {
				return "", errors.New("access denied")
			}
			switch {
			case len(args) == 8 && args[2] == "/ve" && args[3] == "/t" && args[4] == "REG_SZ" && args[5] == "/d" && args[7] == "/f":
				f.reg[args[1]] = args[6] // reg add KEY /ve /t REG_SZ /d DATA /f
			case len(args) == 9 && args[2] == "/v" && args[4] == "/t" && args[5] == "REG_SZ" && args[6] == "/d" && args[8] == "/f":
				f.reg[args[1]+`\`+args[3]] = args[7] // reg add KEY /v NAME /t REG_SZ /d DATA /f
				if args[3] == "vpncell-keepalive" {
					f.running++
				}
			default:
				f.t.Fatalf("unexpected reg add arguments %q", args)
			}
			return "", nil
		case "query":
			if _, ok := f.reg[valueKey(args)]; ok {
				return "", nil
			}
			return "", errors.New("exit status 1")
		case "delete":
			delete(f.reg, valueKey(args))
			return "", nil
		}
	}
	f.t.Fatalf("unexpected call %v", append([]string{name}, args...))
	return "", nil
}

func (f *fakeWindows) wslpath(flag, p string) (string, error) {
	if flag == "-u" {
		return f.toLinux(p), nil
	}
	return f.toWindows(p), nil
}

func newTestSetup(t *testing.T) (*winSetup, *fakeWindows, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	f := &fakeWindows{t: t, root: filepath.Join(dir, "c"), reg: map[string]string{}}
	relay := filepath.Join(dir, "relay.exe")
	if err := os.WriteFile(relay, []byte("MZ-relay-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	osr := filepath.Join(dir, "os-release")
	os.WriteFile(osr, []byte(fakeOSRelease), 0o644)
	var out bytes.Buffer
	return &winSetup{
		out: &out, wsl: true, distro: "Ubuntu-26.04", relaySrc: relay, osRelease: osr,
		inSession: func() (bool, error) { return false, nil },
		netMode:   func() string { return "mirrored" },
		run:       f.run, wslpath: f.wslpath,
	}, f, &out
}

func profileDir(f *fakeWindows) string {
	return f.toLinux(fakeLocalAppData + `\vpncell`)
}

func TestWindowsSetup(t *testing.T) {
	s, f, out := newTestSetup(t)
	if err := s.Setup(false, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	dir := profileDir(f)
	if b, _ := os.ReadFile(filepath.Join(dir, "vpncell-native-wsl.exe")); string(b) != "MZ-relay-v1" {
		t.Errorf("relay not copied: %q", b)
	}
	if st, _ := os.Stat(filepath.Join(dir, "vpncell-native-wsl.exe")); st == nil || st.Mode()&0o111 == 0 {
		t.Errorf("relay is not executable")
	}
	var settings struct{ Distro string }
	b, _ := os.ReadFile(filepath.Join(dir, "vpncell-native-wsl.json"))
	if err := json.Unmarshal(b, &settings); err != nil || settings.Distro != "Ubuntu-26.04" {
		t.Errorf("settings: %q %v", b, err)
	}
	var m struct {
		Name, Description, Path, Type string
		AllowedExtensions             []string `json:"allowed_extensions"`
	}
	b, _ = os.ReadFile(filepath.Join(dir, "vpncell-native.json"))
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("manifest: %q %v", b, err)
	}
	wantExe := fakeLocalAppData + `\vpncell\vpncell-native-wsl.exe`
	if m.Name != "vpncell" || m.Type != "stdio" || m.Path != wantExe ||
		len(m.AllowedExtensions) != 1 || m.AllowedExtensions[0] != "vpncell@gallbotond.github.io" {
		t.Errorf("manifest: %+v", m)
	}
	// The registry value is the manifest's Windows path, as one argument.
	got := f.reg[`HKCU\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell`]
	if want := fakeLocalAppData + `\vpncell\vpncell-native.json`; got != want {
		t.Errorf("registry value %q, want %q", got, want)
	}
	text := out.String()
	for _, want := range []string{"Ubuntu-26.04", wantExe, "elevated PowerShell", "Remove:", "network.dns.native_https_query"} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	// The add command has no strict preference without --strict; the remove
	// command always lists them, so that it removes what --strict added.
	addPart, _, _ := strings.Cut(text, "Remove:")
	if strings.Contains(addPart, "dom.security.https_first") {
		t.Errorf("strict preferences in the add command without --strict:\n%s", addPart)
	}
}

func TestWindowsSetupStrictAndRerun(t *testing.T) {
	s, f, out := newTestSetup(t)
	if err := s.Setup(true, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "dom.security.https_first_schemeless") {
		t.Errorf("--strict preferences missing:\n%s", out.String())
	}
	// A rerun with the same relay changes nothing; a new relay replaces it.
	exe := filepath.Join(profileDir(f), "vpncell-native-wsl.exe")
	st1, _ := os.Stat(exe)
	if err := s.Setup(false, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	if st2, _ := os.Stat(exe); !st2.ModTime().Equal(st1.ModTime()) {
		t.Errorf("an identical relay was copied again")
	}
	os.WriteFile(s.relaySrc, []byte("MZ-relay-v2"), 0o755)
	if err := s.Setup(false, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "MZ-relay-v2" {
		t.Errorf("relay not replaced: %q", b)
	}
	if _, err := os.Stat(exe + ".new"); err == nil {
		t.Errorf("temporary file left behind")
	}
}

func TestWindowsSetupRefusals(t *testing.T) {
	for _, c := range []struct {
		name    string
		mod     func(*winSetup, *fakeWindows)
		wantErr string
	}{
		{"not WSL", func(s *winSetup, _ *fakeWindows) { s.wsl = false }, "not a WSL2 distribution"},
		{"Ubuntu 24.04", func(s *winSetup, _ *fakeWindows) {
			os.WriteFile(s.osRelease, []byte("PRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n"), 0o644)
		}, "Ubuntu 26.04 only"},
		{"Debian", func(s *winSetup, _ *fakeWindows) {
			os.WriteFile(s.osRelease, []byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=\"13\"\nID=debian\n"), 0o644)
		}, "Ubuntu 26.04 only"},
		{"inside a profile session", func(s *winSetup, _ *fakeWindows) {
			s.inSession = func() (bool, error) { return true, nil }
		}, "outside a profile session"},
		{"bad distro name", func(s *winSetup, _ *fakeWindows) { s.distro = "--exec" }, "invalid distribution name"},
		{"unknown distro name", func(s *winSetup, _ *fakeWindows) { s.distro = "" }, "cannot find out the name"},
		{"session and unknown distro: the session is said first", func(s *winSetup, _ *fakeWindows) {
			s.distro = ""
			s.inSession = func() (bool, error) { return true, nil }
		}, "outside a profile session"},
		{"no interop", func(_ *winSetup, f *fakeWindows) { f.noRun = true }, "cannot run Windows programs"},
		{"registry write fails", func(_ *winSetup, f *fakeWindows) { f.failReg = true }, "registering the native messaging host"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, f, _ := newTestSetup(t)
			c.mod(s, f)
			err := s.Setup(false, KeepAliveLeave)
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("error %v, want one containing %q", err, c.wantErr)
			}
			if c.name != "registry write fails" {
				if _, statErr := os.Stat(f.root); statErr == nil {
					t.Errorf("files were written before the refusal")
				}
				if len(f.reg) != 0 {
					t.Errorf("registry written: %v", f.reg)
				}
			}
			// --remove refuses in the same cases.
			if c.name != "registry write fails" {
				if err := s.Remove(); err == nil {
					t.Errorf("--remove did not refuse")
				}
			}
		})
	}
}

func TestWindowsRemove(t *testing.T) {
	s, f, out := newTestSetup(t)
	if err := s.Setup(false, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	if len(f.reg) != 0 {
		t.Errorf("registry key left: %v", f.reg)
	}
	if _, err := os.Stat(profileDir(f)); err == nil {
		t.Errorf("%s left behind", profileDir(f))
	}
	if !strings.Contains(out.String(), "elevated PowerShell") {
		t.Errorf("the policy removal command is not printed:\n%s", out.String())
	}
	// Removing again is not an error.
	if err := s.Remove(); err != nil {
		t.Fatalf("second remove: %v", err)
	}
	if !strings.Contains(out.String(), "was not registered") {
		t.Errorf("output: %s", out.String())
	}
}

func TestWindowsRemoveKeepsForeignFiles(t *testing.T) {
	s, f, _ := newTestSetup(t)
	if err := s.Setup(false, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(profileDir(f), "notes.txt")
	os.WriteFile(other, []byte("mine"), 0o644)
	err := s.Remove()
	if err == nil || !strings.Contains(err.Error(), "is not empty") {
		t.Fatalf("error %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file that is not vpncell's was removed")
	}
	for _, n := range []string{"vpncell-native-wsl.exe", "vpncell-native.json", "vpncell-native-wsl.json"} {
		if _, err := os.Stat(filepath.Join(profileDir(f), n)); err == nil {
			t.Errorf("%s not removed", n)
		}
	}
}

func TestOSReleaseOK(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{fakeOSRelease, true},
		{"ID=ubuntu\nVERSION_ID=26.04\n", true},
		{"ID=ubuntu\nVERSION_ID=\"26.10\"\n", false},
		{"ID=ubuntu\nVERSION_ID=\"24.04\"\n", false},
		{"ID=debian\nVERSION_ID=\"26.04\"\n", false},
		{"", false},
	} {
		if _, ok := osReleaseOK(c.in); ok != c.want {
			t.Errorf("%q: %v, want %v", c.in, ok, c.want)
		}
	}
}

func TestPolicyCommands(t *testing.T) {
	add := policyAddCommand(false)
	for _, want := range []string{`HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Preferences`, "'network.dns.native_https_query'=0", "-Name Value", "-Value locked"} {
		if !strings.Contains(add, want) {
			t.Errorf("add command lacks %q:\n%s", want, add)
		}
	}
	if strings.Contains(add, "https_first") {
		t.Errorf("strict preference in the default command:\n%s", add)
	}
	strict := policyAddCommand(true)
	for _, want := range []string{"'dom.security.https_first'=0", "'dom.security.https_first_schemeless'=0", "'network.dns.native_https_query'=0"} {
		if !strings.Contains(strict, want) {
			t.Errorf("strict command lacks %q:\n%s", want, strict)
		}
	}
	rm := policyRemoveCommand()
	for _, want := range []string{"'dom.security.https_first'", "'network.dns.native_https_query'", "Remove-Item", "-ErrorAction SilentlyContinue", "ValueCount", "Split-Path"} {
		if !strings.Contains(rm, want) {
			t.Errorf("remove command lacks %q:\n%s", want, rm)
		}
	}
	for _, c := range []string{add, strict, rm} {
		if strings.Contains(c, "\n") {
			t.Errorf("a command spans lines:\n%s", c)
		}
	}
}

func TestDistroFromRoot(t *testing.T) {
	for in, want := range map[string]string{
		`\\wsl.localhost\Ubuntu-26.04\`: "Ubuntu-26.04",
		`\\wsl.localhost\Ubuntu-26.04`:  "Ubuntu-26.04",
		`\\wsl$\Ubuntu`:                 "Ubuntu",
		`\\wsl.localhost\Ubuntu\usr`:    "",
		`C:\Users`:                      "",
		``:                              "",
	} {
		if got := distroFromRoot(in); got != want {
			t.Errorf("distroFromRoot(%q) = %q, want %q", in, got, want)
		}
	}
}

const runKeepAlive = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\vpncell-keepalive`

func TestWindowsKeepAlive(t *testing.T) {
	s, f, out := newTestSetup(t)
	if err := s.Setup(false, KeepAliveAdd); err != nil {
		t.Fatal(err)
	}
	// The logon entry runs the relay without a window, with the quoted path
	// of a user name that has a space.
	want := `conhost.exe --headless "` + fakeLocalAppData + `\vpncell\vpncell-native-wsl.exe" --keep-alive`
	if got := f.reg[runKeepAlive]; got != want {
		t.Errorf("Run value %q, want %q", got, want)
	}
	// It is started now, detached, with the path as one quoted argument.
	if len(f.started) != 1 || !strings.Contains(f.started[0], `'"`+fakeLocalAppData+`\vpncell\vpncell-native-wsl.exe"'`) ||
		!strings.Contains(f.started[0], "'--headless'") || !strings.Contains(f.started[0], "'--keep-alive'") || !strings.Contains(f.started[0], "-WindowStyle Hidden") {
		t.Errorf("start commands: %v", f.started)
	}
	for _, w := range []string{"keep-alive:   on", "every Windows logon", "keep-alive.log"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q:\n%s", w, out.String())
		}
	}
	if strings.Contains(out.String(), "instanceIdleTimeout") {
		t.Errorf("the lifetime note is printed although the keep-alive is on:\n%s", out.String())
	}
	// A rerun registers it again without a second logon entry.
	if err := s.Setup(false, KeepAliveAdd); err != nil {
		t.Fatal(err)
	}
	n := 0
	for k := range f.reg {
		if strings.HasSuffix(k, `\vpncell-keepalive`) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d keep-alive entries", n)
	}
}

// Plain setup says what the lifetime is and how to change it, and leaves an
// existing keep-alive alone.
func TestWindowsSetupLeavesKeepAlive(t *testing.T) {
	s, f, out := newTestSetup(t)
	if err := s.Setup(false, KeepAliveAdd); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := s.Setup(false, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.reg[runKeepAlive]; !ok {
		t.Errorf("a plain setup removed the keep-alive entry")
	}
	for _, w := range []string{"about 20 s", "--keep-alive", "instanceIdleTimeout=-1 under [general]", "all distributions"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("the lifetime note lacks %q:\n%s", w, out.String())
		}
	}
}

func TestWindowsNoKeepAlive(t *testing.T) {
	s, f, out := newTestSetup(t)
	if err := s.Setup(false, KeepAliveAdd); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := s.Setup(false, KeepAliveRemove); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.reg[runKeepAlive]; ok {
		t.Errorf("the logon entry is still there")
	}
	if !strings.Contains(out.String(), "removed the keep-alive logon entry and stopped 1 running instance") {
		t.Errorf("output:\n%s", out.String())
	}
	// The relay Firefox uses stays registered.
	if _, ok := f.reg[`HKCU\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell`]; !ok {
		t.Errorf("the native messaging host was removed too")
	}
	// Nothing to remove the second time, and no error.
	out.Reset()
	if err := s.Setup(false, KeepAliveRemove); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "removed the keep-alive") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestWindowsRemoveAlsoRemovesKeepAlive(t *testing.T) {
	s, f, _ := newTestSetup(t)
	if err := s.Setup(false, KeepAliveAdd); err != nil {
		t.Fatal(err)
	}
	// The running keep-alive writes its log next to the relay (found on
	// lab-win11 in W10: the directory was left and Remove failed).
	if err := os.WriteFile(filepath.Join(profileDir(f), "keep-alive.log"), []byte("keep-alive: holding\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	if len(f.reg) != 0 || f.running != 0 {
		t.Errorf("left behind: %v, %d running", f.reg, f.running)
	}
	if _, err := os.Stat(profileDir(f)); err == nil {
		t.Errorf("%s left behind", profileDir(f))
	}
}

// If the keep-alive cannot start now, setup says so but the entry stays: it
// starts at the next logon.
func TestWindowsKeepAliveStartFails(t *testing.T) {
	s, f, _ := newTestSetup(t)
	f.failStart = true
	err := s.Setup(false, KeepAliveAdd)
	if err == nil || !strings.Contains(err.Error(), "next Windows logon") {
		t.Fatalf("error %v", err)
	}
	if _, ok := f.reg[runKeepAlive]; !ok {
		t.Errorf("the logon entry was not registered")
	}
}

// W9 (#119): in NAT mode windows-setup says what NAT mode cannot do; in
// mirrored mode it does not.
func TestWindowsSetupNATNote(t *testing.T) {
	s, _, out := newTestSetup(t)
	if err := s.Setup(false, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "NAT mode") {
		t.Errorf("mirrored mode: unexpected NAT note:\n%s", out)
	}
	s, _, out = newTestSetup(t)
	s.netMode = func() string { return "nat" }
	if err := s.Setup(false, KeepAliveLeave); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NAT mode", "no IPv6", "networkingMode=mirrored", "takes that port while WSL"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("NAT note lacks %q:\n%s", want, out)
		}
	}
}
