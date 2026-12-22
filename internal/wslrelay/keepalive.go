package wslrelay

import (
	"context"
	"fmt"
	"io"
	"time"
)

// Keep-alive (DESIGN.md §17.4 item 7). WSL stops a distribution about 18 s
// after the last Windows process that holds it ends (a wsl.exe, a terminal,
// the native messaging relay while Firefox runs), and with it the daemon,
// the profiles and their SOCKS ports. For profiles that must stay up without
// any of those, `vpncell windows-setup --keep-alive` registers a logon entry
// that runs the relay in this mode: one wsl.exe holds the distro by running
// `sleep infinity` in it.

// KeepAliveHost is the program that holds the distro.
const (
	KeepAliveHost = "/bin/sleep"
	KeepAliveArg  = "infinity"
	// KeepAliveFlag selects the mode on the relay's command line. Firefox's
	// own arguments (the manifest path and the extension id) never look
	// like it.
	KeepAliveFlag = "--keep-alive"
	// KeepAliveLog is written next to the relay by the keep-alive mode.
	KeepAliveLog = "keep-alive.log"
)

// Restart delays: the holder ends when WSL shuts down (`wsl --shutdown`, an
// update) or cannot start; it is started again with a growing delay.
// Variables so that tests can shorten them.
var (
	keepAliveMinDelay = 2 * time.Second
	keepAliveMaxDelay = 60 * time.Second
	// A holder that ran this long counts as healthy: the delay starts over.
	keepAliveHealthy = 30 * time.Second
)

// foreverReader never delivers a byte and never ends, until its context is
// done: the standard input of a host that must not see EOF.
type foreverReader struct{ ctx context.Context }

func (r foreverReader) Read([]byte) (int, error) {
	<-r.ctx.Done()
	return 0, io.EOF
}

// KeepAlive holds the distro until ctx is done: it runs the holder through
// wsl.exe and starts it again when it ends. It returns nil when ctx ends and
// an error only for options that can never work. Everything it does is
// logged to log.
func KeepAlive(ctx context.Context, o Options, log io.Writer) error {
	if err := ValidDistro(o.Distro); err != nil {
		return err
	}
	if o.Host == "" { // tests run another program
		o.Host, o.Args = KeepAliveHost, []string{KeepAliveArg}
	}
	delay := keepAliveMinDelay
	for ctx.Err() == nil {
		began := time.Now()
		fmt.Fprintf(log, "%s keep-alive: holding %s\n", stamp(), o.Distro)
		code, err := Run(ctx, o, foreverReader{ctx}, io.Discard, log)
		ran := time.Since(began)
		if ctx.Err() != nil {
			break
		}
		if ran >= keepAliveHealthy { // it held for a while: not a failure loop
			delay = keepAliveMinDelay
		}
		fmt.Fprintf(log, "%s keep-alive: the holder ended after %v (exit code %d, error %v); starting it again in %v\n", stamp(), ran.Round(time.Second), code, err, delay)
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		if delay *= 2; delay > keepAliveMaxDelay {
			delay = keepAliveMaxDelay
		}
	}
	fmt.Fprintf(log, "%s keep-alive: stopped\n", stamp())
	return nil
}

func stamp() string { return time.Now().Format("2006-01-02 15:04:05") }
