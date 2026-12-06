package main

import (
	"strings"
	"testing"
	"time"
)

func TestUntil(t *testing.T) {
	if s := until(time.Now().Add(7*time.Hour + 12*time.Minute + 20*time.Second).Unix()); !strings.HasPrefix(s, "in 7 h 12 min (") {
		t.Errorf("%q", s)
	}
	if s := until(time.Now().Add(40*time.Minute + 20*time.Second).Unix()); !strings.HasPrefix(s, "in 40 min (") {
		t.Errorf("%q", s)
	}
	if s := until(time.Now().Add(-time.Hour).Unix()); !strings.HasPrefix(s, "expired at ") {
		t.Errorf("%q", s)
	}
}
