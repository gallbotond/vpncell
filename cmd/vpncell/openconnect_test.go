package main

import (
	"flag"
	"slices"
	"testing"
)

func TestParseInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	var users multi
	fs.Var(&users, "user", "")
	oc := addOCFlags(fs)
	pos, err := parseInterspersed(fs, []string{"--user", "vctest1", "t-oc1", "--openconnect", "https://127.0.99.21/",
		"--servercert", "pin-sha256:x", "--login-user", "u1", "--password-file", "/p", "--user", "vctest2"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pos, []string{"t-oc1"}) || oc.url != "https://127.0.99.21/" || oc.loginUser != "u1" ||
		!slices.Equal(users, multi{"vctest1", "vctest2"}) || !slices.Equal(oc.servercert, multi{"pin-sha256:x"}) {
		t.Errorf("pos %v oc %+v users %v", pos, oc, users)
	}
	fs2 := flag.NewFlagSet("import", flag.ContinueOnError)
	addOCFlags(fs2)
	pos, err = parseInterspersed(fs2, []string{"a", "--", "--b"})
	if err != nil || !slices.Equal(pos, []string{"a", "--b"}) {
		t.Errorf("%v %v", pos, err)
	}
}
