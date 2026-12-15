package wslrelay

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// fakeOpts runs the keep-alive against the test binary acting as wsl.exe.
func fakeOpts(t *testing.T, host string, args ...string) Options {
	t.Helper()
	t.Setenv("VPNCELL_WSLRELAY_FAKE", "1")
	return Options{WSL: testExe(t), Distro: "Fake", Host: "builtin:" + host, Args: args}
}

func shortDelays(t *testing.T, min, max, healthy time.Duration) {
	a, b, c := keepAliveMinDelay, keepAliveMaxDelay, keepAliveHealthy
	keepAliveMinDelay, keepAliveMaxDelay, keepAliveHealthy = min, max, healthy
	t.Cleanup(func() { keepAliveMinDelay, keepAliveMaxDelay, keepAliveHealthy = a, b, c })
}

// The holder runs until the context ends; the distro is not restarted while
// it holds, and the end is clean.
func TestKeepAliveHolds(t *testing.T) {
	var log syncBuf
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- KeepAlive(ctx, fakeOpts(t, "hang"), &log) }()
	waitLog(t, &log, "holding Fake", 20*time.Second)
	time.Sleep(500 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("KeepAlive: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("KeepAlive did not end with its context")
	}
	if n := strings.Count(log.String(), "holding Fake"); n != 1 {
		t.Errorf("the holder was started %d times:\n%s", n, log.String())
	}
	if strings.Contains(log.String(), "ended after") || !strings.Contains(log.String(), "stopped") {
		t.Errorf("log:\n%s", log.String())
	}
}

// When WSL goes away (`wsl --shutdown`), the holder ends and is started
// again, with growing delays up to a limit.
func TestKeepAliveRestarts(t *testing.T) {
	shortDelays(t, 40*time.Millisecond, 160*time.Millisecond, time.Hour)
	var log syncBuf
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if err := KeepAlive(ctx, fakeOpts(t, "exit", "3"), &log); err != nil {
		t.Fatal(err)
	}
	text := log.String()
	if n := strings.Count(text, "holding Fake"); n < 4 {
		t.Errorf("the holder was started %d times, want at least 4:\n%s", n, text)
	}
	for _, want := range []string{"exit code 3", "again in 40ms", "again in 80ms", "again in 160ms"} {
		if !strings.Contains(text, want) {
			t.Errorf("log lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "again in 320ms") {
		t.Errorf("the delay grew past its limit:\n%s", text)
	}
}

// A holder that ran for a while before it ended starts the delay over.
func TestKeepAliveDelayResets(t *testing.T) {
	shortDelays(t, 40*time.Millisecond, time.Second, 1*time.Millisecond)
	var log syncBuf
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	KeepAlive(ctx, fakeOpts(t, "exit", "0"), &log)
	if strings.Contains(log.String(), "again in 80ms") {
		t.Errorf("the delay grew although every holder was healthy:\n%s", log.String())
	}
}

func TestKeepAliveInvalidDistro(t *testing.T) {
	if err := KeepAlive(context.Background(), Options{Distro: "--exec"}, io.Discard); err == nil {
		t.Fatal("an invalid distribution name was accepted")
	}
}

func TestForeverReader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := foreverReader{ctx}
	ch := make(chan error, 1)
	go func() { _, err := r.Read(make([]byte, 1)); ch <- err }()
	select {
	case <-ch:
		t.Fatal("Read returned before the context ended")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	if err := <-ch; err != io.EOF {
		t.Fatalf("got %v, want EOF", err)
	}
}

func waitLog(t *testing.T, log *syncBuf, want string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if strings.Contains(log.String(), want) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("log never said %q:\n%s", want, log.String())
}
