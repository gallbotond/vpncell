// Package wslrelay is the Windows half of Firefox's native messaging for
// vpncell on WSL2 (DESIGN.md §17.4 item 8). Firefox starts the relay
// program, vpncell-native-wsl.exe; the relay starts
// `wsl.exe -d <distro> --exec /usr/lib/vpncell/vpncell-native` and copies
// bytes both ways, so the extension talks to the Linux native host and,
// through it, to the control socket, exactly as on Linux.
//
// The relay does not parse the frames: native messaging is a 32-bit length
// and a JSON body, and the Linux host owns that format. It only has to
// move bytes without changing them and to end when either side ends.
// wsl.exe's own messages (for example "wsl: Nested virtualization is not
// supported") go to its standard error, never to its standard output, so
// the stream Firefox reads is only the Linux program's output.
package wslrelay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HostPath is the native host inside the distro (the .deb installs it).
const HostPath = "/usr/lib/vpncell/vpncell-native"

// DefaultDistro is used when the settings file names none.
const DefaultDistro = "Ubuntu"

// SettingsFile is read from the directory of the relay's executable.
const SettingsFile = "vpncell-native-wsl.json"

// stdinGrace is how long a host may stay silent after its standard input
// was closed, before the relay kills it. It counts from the later of the
// close and the host's last output, so a host that still starts up (a cold
// WSL boot takes seconds) or is still answering is not cut off.
const stdinGrace = 30 * time.Second

// Options say what to run. Zero values mean the real thing.
type Options struct {
	// WSL is the wsl.exe to run (default "wsl.exe"); tests replace it.
	WSL string
	// Distro is the distribution name (`wsl.exe -d`).
	Distro string
	// Host and Args are the program to run in the distro and its arguments
	// (default HostPath, none); tests run other programs.
	Host string
	Args []string
	// Grace overrides stdinGrace (tests).
	Grace time.Duration
}

// Settings is the relay's settings file.
type Settings struct {
	Distro string `json:"distro"`
}

// ValidDistro accepts the names WSL gives distributions. The name goes
// into wsl.exe's command line, so it must not look like an option.
func ValidDistro(name string) error {
	if name == "" || len(name) > 64 || name[0] == '-' || name[0] == '.' {
		return fmt.Errorf("invalid distribution name %q", name)
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return fmt.Errorf("invalid distribution name %q", name)
		}
	}
	return nil
}

// LoadSettings reads path. A missing file gives the defaults.
func LoadSettings(path string) (Settings, error) {
	s := Settings{Distro: DefaultDistro}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	var in Settings
	if err := json.Unmarshal(b, &in); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	if in.Distro != "" {
		s.Distro = in.Distro
	}
	if err := ValidDistro(s.Distro); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Run starts the host and relays until it ends. It returns the host's
// exit code (wsl.exe passes it on), or 1 with an error when the relay
// could not start it or a copy failed. stdin is Firefox's pipe to the
// relay, stdout its pipe from it.
//
// It ends when the host's output ends (the host exited), when stdin ends
// (Firefox closed it: the host's stdin is closed too, and a host that stays
// silent for the grace period and does not exit is killed), when writing to stdout
// fails (Firefox is gone: the host is killed), or when ctx is done.
func Run(ctx context.Context, o Options, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	wsl := o.WSL
	if wsl == "" {
		wsl = "wsl.exe"
	}
	host := o.Host
	if host == "" {
		host = HostPath
	}
	grace := o.Grace
	if grace == 0 {
		grace = stdinGrace
	}
	if err := ValidDistro(o.Distro); err != nil {
		return 1, err
	}
	args := []string{"-d", o.Distro, "--exec", host}
	args = append(args, o.Args...)
	cmd := exec.Command(wsl, args...)
	configure(cmd)
	in, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 1, err
	}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("start %s: %w", wsl, err)
	}
	adopt(cmd, stderr)

	// done is closed when the relay is finishing (the host was killed or
	// has ended), so the helper goroutines stop waiting.
	done := make(chan struct{})
	finish := sync.OnceFunc(func() { close(done) })
	kill := func() {
		finish()
		cmd.Process.Kill()
	}
	var last atomic.Int64 // unix nanoseconds of the host's last output
	last.Store(time.Now().UnixNano())
	go func() {
		io.Copy(in, stdin) // ends at EOF, or when the host's stdin is gone
		in.Close()
		last.Store(max(last.Load(), time.Now().UnixNano()))
		t := time.NewTimer(grace)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				idle := time.Since(time.Unix(0, last.Load()))
				if idle >= grace {
					kill() // the host ignored the closed stdin
					return
				}
				t.Reset(grace - idle)
			}
		}
	}()
	go func() {
		select {
		case <-ctx.Done():
			kill()
		case <-done:
		}
	}()

	_, copyErr := io.Copy(&activityWriter{w: stdout, last: &last}, out)
	if copyErr != nil {
		kill() // nobody reads the output any more
	}
	waitErr := cmd.Wait()
	finish()
	code := 0
	var ee *exec.ExitError
	switch {
	case errors.As(waitErr, &ee):
		code = ee.ExitCode()
		if code < 0 { // killed
			code = 1
		}
	case waitErr != nil:
		return 1, waitErr
	}
	if copyErr != nil && !isClosed(copyErr) {
		return 1, fmt.Errorf("copy host output: %w", copyErr)
	}
	return code, nil
}

// activityWriter notes when the host last wrote.
type activityWriter struct {
	w    io.Writer
	last *atomic.Int64
}

func (a *activityWriter) Write(p []byte) (int, error) {
	a.last.Store(time.Now().UnixNano())
	return a.w.Write(p)
}

func isClosed(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, os.ErrClosed) ||
		strings.Contains(err.Error(), "broken pipe") || strings.Contains(err.Error(), "pipe is being closed") ||
		strings.Contains(err.Error(), "file already closed")
}
