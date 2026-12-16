package wslrelay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// With VPNCELL_WSLRELAY_FAKE=1 the test binary acts as wsl.exe: it is run
// as `-d NAME --exec HOST ARGS...` and implements a few built-in hosts, so
// the relay's copy loop is tested on every platform without WSL. With
// VPNCELL_TEST_WSL_DISTRO=<distro> the same cases also run through the
// real wsl.exe (test/lab/README.md, lab-win11).
func TestMain(m *testing.M) {
	if o := os.Getenv("VPNCELL_WSLRELAY_CHILD"); o != "" {
		os.Exit(runChild(o))
	}
	if os.Getenv("VPNCELL_WSLRELAY_FAKE") == "1" {
		os.Exit(fakeWSL(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// runChild is the relay as its own process (what Firefox starts), so that a
// test can kill it hard. opts is the JSON of an Options value.
func runChild(opts string) int {
	var o Options
	if err := json.Unmarshal([]byte(opts), &o); err != nil {
		fmt.Fprintln(os.Stderr, "child:", err)
		return 2
	}
	os.Unsetenv("VPNCELL_WSLRELAY_CHILD") // the fake wsl.exe inherits the environment
	code, err := Run(context.Background(), o, os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "child:", err)
	}
	return code
}

// killMarker makes the host's command line unique, so a test can look for it
// in the distro.
const killMarker = "7777.123"

// testExe is this test binary, which acts as wsl.exe in the fake mode.
func testExe(t *testing.T) string {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// pattern is the byte at offset i of the generated output.
func pattern(i int) byte { return byte(i % 251) }

func fakeWSL(args []string) int {
	if len(args) < 4 || args[0] != "-d" || args[2] != "--exec" {
		fmt.Fprintln(os.Stderr, "fake wsl: bad arguments", args)
		return 2
	}
	host, rest := args[3], args[4:]
	switch host {
	case "builtin:cat":
		io.Copy(os.Stdout, os.Stdin)
	case "builtin:gen":
		n, _ := strconv.Atoi(rest[0])
		buf := make([]byte, 0, 8192)
		for i := 0; i < n; i++ {
			buf = append(buf, pattern(i))
			if len(buf) == cap(buf) {
				os.Stdout.Write(buf)
				buf = buf[:0]
			}
		}
		os.Stdout.Write(buf)
	case "builtin:exit":
		n, _ := strconv.Atoi(rest[0])
		return n
	case "builtin:hang":
		time.Sleep(time.Hour)
	case "builtin:ready-hang":
		fmt.Println("ready")
		time.Sleep(time.Hour)
	case "builtin:warn-then-cat":
		fmt.Fprintln(os.Stderr, "wsl: Nested virtualization is not supported on this machine.")
		io.Copy(os.Stdout, os.Stdin)
	default:
		fmt.Fprintln(os.Stderr, "fake wsl: unknown host", host)
		return 2
	}
	return 0
}

// A mode is a way to run the relay: the fake wsl.exe, or the real one.
type mode struct {
	name string
	opts func(t *testing.T, host string, args ...string) Options
}

func modes(t *testing.T) []mode {
	ms := []mode{{"fake", func(t *testing.T, host string, args ...string) Options {
		t.Setenv("VPNCELL_WSLRELAY_FAKE", "1")
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		return Options{WSL: exe, Distro: "Fake", Host: "builtin:" + host, Args: args, Grace: 10 * time.Second}
	}}}
	if d := os.Getenv("VPNCELL_TEST_WSL_DISTRO"); d != "" {
		ms = append(ms, mode{"wsl", func(t *testing.T, host string, args ...string) Options {
			o := Options{Distro: d, Grace: 20 * time.Second}
			switch host {
			case "cat":
				o.Host = "/bin/cat"
			case "gen":
				o.Host = "/usr/bin/python3"
				o.Args = []string{"-c", "import sys;n=int(sys.argv[1]);sys.stdout.buffer.write(bytes(i%251 for i in range(n)))", args[0]}
			case "exit":
				o.Host, o.Args = "/bin/sh", []string{"-c", "exit " + args[0]}
			case "hang":
				o.Host, o.Args = "/bin/sleep", []string{"1000"}
			case "ready-hang":
				o.Host, o.Args = "/bin/sh", []string{"-c", "echo ready; exec sleep " + killMarker}
			case "warn-then-cat":
				o.Host = "/bin/cat" // wsl.exe prints its own warnings on a cold start
			}
			return o
		}})
	}
	return ms
}

func eachMode(t *testing.T, fn func(t *testing.T, m mode)) {
	for _, m := range modes(t) {
		t.Run(m.name, func(t *testing.T) { fn(t, m) })
	}
}

type result struct {
	code int
	err  error
}

// start runs the relay with the given stdin reader and returns stdout and
// stderr buffers and a channel for the result.
func start(t *testing.T, o Options, stdin io.Reader) (*syncBuf, *syncBuf, <-chan result) {
	t.Helper()
	var out, errb syncBuf
	ch := make(chan result, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	go func() {
		c, err := Run(ctx, o, stdin, &out, &errb)
		ch <- result{c, err}
	}()
	return &out, &errb, ch
}

func wait(t *testing.T, ch <-chan result, d time.Duration) result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(d):
		t.Fatalf("relay did not end within %v", d)
		return result{}
	}
}

// frame builds a native messaging frame: a 32-bit little-endian length and
// the body.
func frame(body []byte) []byte {
	b := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint32(b, uint32(len(body)))
	copy(b[4:], body)
	return b
}

// randomBody has every byte value, including 0x00, 0x0a, 0x0d and 0x1a
// (Ctrl-Z), which text-mode pipes treat specially.
func randomBody(t *testing.T, n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	for i := 0; i < n && i < 256; i++ {
		b[i] = byte(i)
	}
	return b
}

// Frames from 1 byte to 1 MiB go through unchanged, in order, and the
// relay ends cleanly when stdin ends (DESIGN.md §17.12, "Relay framing").
func TestEchoFrames(t *testing.T) {
	eachMode(t, func(t *testing.T, m mode) {
		sizes := []int{1, 2, 3, 4, 255, 256, 257, 4095, 4096, 4097, 65535, 65536, 65537, 1 << 20}
		var want bytes.Buffer
		for _, n := range sizes {
			want.Write(frame(randomBody(t, n)))
		}
		out, _, ch := start(t, m.opts(t, "cat"), bytes.NewReader(want.Bytes()))
		r := wait(t, ch, 60*time.Second)
		if r.err != nil || r.code != 0 {
			t.Fatalf("relay: %+v", r)
		}
		if got := out.Bytes(); !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("output differs: got %d bytes, want %d; first difference at %d", len(got), want.Len(), firstDiff(got, want.Bytes()))
		}
	})
}

func firstDiff(a, b []byte) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

// Both directions at once: the extension sends request frames and waits
// for each answer before it sends the next, like the real protocol.
func TestRequestResponse(t *testing.T) {
	eachMode(t, func(t *testing.T, m mode) {
		pr, pw := io.Pipe()
		out, _, ch := start(t, m.opts(t, "cat"), pr)
		for i, n := range []int{1, 100, 70000, 1 << 20, 5} {
			body := randomBody(t, n)
			f := frame(body)
			if _, err := pw.Write(f); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(30 * time.Second)
			for out.Len() < len(f) {
				if time.Now().After(deadline) {
					t.Fatalf("frame %d (%d bytes): only %d of %d bytes came back", i, n, out.Len(), len(f))
				}
				time.Sleep(5 * time.Millisecond)
			}
			if got := out.Take(len(f)); !bytes.Equal(got, f) {
				t.Fatalf("frame %d (%d bytes) came back different", i, n)
			}
		}
		pw.Close() // Firefox closes the pipe: EOF
		if r := wait(t, ch, 30*time.Second); r.err != nil || r.code != 0 {
			t.Fatalf("relay after EOF: %+v", r)
		}
	})
}

// The host talks without being asked (events): a large output arrives
// complete while stdin stays open and silent.
func TestHostOutputOnly(t *testing.T) {
	eachMode(t, func(t *testing.T, m mode) {
		const n = 3<<20 + 17
		pr, pw := io.Pipe()
		defer pw.Close()
		out, _, ch := start(t, m.opts(t, "gen", strconv.Itoa(n)), pr)
		r := wait(t, ch, 60*time.Second)
		if r.err != nil || r.code != 0 {
			t.Fatalf("relay: %+v", r)
		}
		got := out.Bytes()
		if len(got) != n {
			t.Fatalf("got %d bytes, want %d", len(got), n)
		}
		for i := range got {
			if got[i] != pattern(i) {
				t.Fatalf("byte %d is %#x, want %#x", i, got[i], pattern(i))
			}
		}
	})
}

// wsl.exe's warnings are on its stderr; stdout stays clean. The relay passes
// stderr on to its own stderr and never mixes it into stdout.
func TestStderrNotInStdout(t *testing.T) {
	eachMode(t, func(t *testing.T, m mode) {
		want := frame([]byte(`{"id":1,"type":"status"}`))
		out, errb, ch := start(t, m.opts(t, "warn-then-cat"), bytes.NewReader(want))
		if r := wait(t, ch, 60*time.Second); r.err != nil || r.code != 0 {
			t.Fatalf("relay: %+v", r)
		}
		if !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("stdout: %q", out.Bytes())
		}
		if m.name == "fake" && !strings.Contains(errb.String(), "Nested virtualization") {
			t.Fatalf("stderr was not passed on: %q", errb.String())
		}
	})
}

func TestExitCode(t *testing.T) {
	eachMode(t, func(t *testing.T, m mode) {
		_, _, ch := start(t, m.opts(t, "exit", "7"), strings.NewReader(""))
		if r := wait(t, ch, 60*time.Second); r.err != nil || r.code != 7 {
			t.Fatalf("relay: %+v, want exit code 7", r)
		}
	})
}

// A host that ignores the closed stdin is killed after the grace period.
func TestHostIgnoresEOF(t *testing.T) {
	eachMode(t, func(t *testing.T, m mode) {
		o := m.opts(t, "hang")
		o.Grace = 500 * time.Millisecond
		began := time.Now()
		_, _, ch := start(t, o, strings.NewReader(""))
		r := wait(t, ch, 30*time.Second)
		if r.err != nil {
			t.Fatalf("relay: %+v", r)
		}
		if r.code == 0 {
			t.Fatalf("a killed host reported success: %+v", r)
		}
		if time.Since(began) < 400*time.Millisecond {
			t.Fatalf("the host was killed before the grace period (%v)", time.Since(began))
		}
	})
}

type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

// Firefox is gone (stdout cannot be written): the relay ends and the host
// is killed instead of running on. A closed pipe is the normal way for that
// to happen, so it is a non-zero exit without an error; any other write
// failure is reported.
func TestStdoutGone(t *testing.T) {
	for _, c := range []struct {
		name    string
		err     error
		wantErr bool
	}{
		{"closed pipe", errors.New("write |1: The pipe is being closed."), false},
		{"other error", errors.New("disk on fire"), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			eachMode(t, func(t *testing.T, m mode) {
				pr, pw := io.Pipe()
				defer pw.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				ch := make(chan result, 1)
				go func() {
					code, err := Run(ctx, m.opts(t, "cat"), pr, failWriter{c.err}, io.Discard)
					ch <- result{code, err}
				}()
				go pw.Write(frame([]byte("x"))) // makes the host answer
				r := wait(t, ch, 30*time.Second)
				if r.code == 0 {
					t.Fatalf("relay reported success: %+v", r)
				}
				if (r.err != nil) != c.wantErr {
					t.Fatalf("relay error %v, want error: %v", r.err, c.wantErr)
				}
			})
		})
	}
}

func TestContextCancelKillsHost(t *testing.T) {
	eachMode(t, func(t *testing.T, m mode) {
		pr, pw := io.Pipe()
		defer pw.Close()
		ctx, cancel := context.WithCancel(context.Background())
		ch := make(chan result, 1)
		go func() {
			c, err := Run(ctx, m.opts(t, "hang"), pr, io.Discard, io.Discard)
			ch <- result{c, err}
		}()
		time.Sleep(time.Second)
		cancel()
		if r := wait(t, ch, 30*time.Second); r.code == 0 {
			t.Fatalf("relay: %+v", r)
		}
	})
}

func TestStartFailure(t *testing.T) {
	_, err := Run(context.Background(), Options{WSL: filepath.Join(t.TempDir(), "no-such-wsl"), Distro: "Ubuntu"},
		strings.NewReader(""), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("no error for a missing wsl.exe")
	}
	if c, err := Run(context.Background(), Options{Distro: "--help"}, strings.NewReader(""), io.Discard, io.Discard); err == nil || c == 0 {
		t.Fatalf("a distro name that looks like an option was accepted: %d %v", c, err)
	}
}

func TestValidDistro(t *testing.T) {
	for _, ok := range []string{"Ubuntu", "Ubuntu-26.04", "my_distro.2", "a"} {
		if err := ValidDistro(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-d", "--exec", ".hidden", "a b", "a\"b", "a/b", `a\b`, "a;b", "ü", strings.Repeat("a", 65)} {
		if err := ValidDistro(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoadSettings(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, SettingsFile)
	if s, err := LoadSettings(p); err != nil || s.Distro != DefaultDistro {
		t.Fatalf("missing file: %+v %v", s, err)
	}
	os.WriteFile(p, []byte(`{"distro":"Ubuntu-26.04"}`), 0o644)
	if s, err := LoadSettings(p); err != nil || s.Distro != "Ubuntu-26.04" {
		t.Fatalf("file: %+v %v", s, err)
	}
	os.WriteFile(p, []byte(`{}`), 0o644)
	if s, err := LoadSettings(p); err != nil || s.Distro != DefaultDistro {
		t.Fatalf("empty settings: %+v %v", s, err)
	}
	for _, bad := range []string{`{"distro":"--exec"}`, `{"distro":`, `[]`} {
		os.WriteFile(p, []byte(bad), 0o644)
		if _, err := LoadSettings(p); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
