package main

import (
	"bytes"
	"encoding/json"
	"errors"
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
	case "reg.exe":
		switch args[0] {
		case "add":
			if f.failReg {
				return "", errors.New("access denied")
			}
			// reg add KEY /ve /t REG_SZ /d DATA /f
			if len(args) != 8 || args[2] != "/ve" || args[3] != "/t" || args[4] != "REG_SZ" || args[5] != "/d" || args[7] != "/f" {
				f.t.Fatalf("unexpected reg add arguments %q", args)
			}
			f.reg[args[1]] = args[6]
			return "", nil
		case "query":
			if _, ok := f.reg[args[1]]; ok {
				return "", nil
			}
			return "", errors.New("exit status 1")
		case "delete":
			delete(f.reg, args[1])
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
		run:       f.run, wslpath: f.wslpath,
	}, f, &out
}

func profileDir(f *fakeWindows) string {
	return f.toLinux(fakeLocalAppData + `\vpncell`)
}

func TestWindowsSetup(t *testing.T) {
	s, f, out := newTestSetup(t)
	if err := s.Setup(false); err != nil {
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
	if err := s.Setup(true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "dom.security.https_first_schemeless") {
		t.Errorf("--strict preferences missing:\n%s", out.String())
	}
	// A rerun with the same relay changes nothing; a new relay replaces it.
	exe := filepath.Join(profileDir(f), "vpncell-native-wsl.exe")
	st1, _ := os.Stat(exe)
	if err := s.Setup(false); err != nil {
		t.Fatal(err)
	}
	if st2, _ := os.Stat(exe); !st2.ModTime().Equal(st1.ModTime()) {
		t.Errorf("an identical relay was copied again")
	}
	os.WriteFile(s.relaySrc, []byte("MZ-relay-v2"), 0o755)
	if err := s.Setup(false); err != nil {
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
			err := s.Setup(false)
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
	if err := s.Setup(false); err != nil {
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
	if err := s.Setup(false); err != nil {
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
