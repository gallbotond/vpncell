package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// importDirs makes a config folder with a CA and an auth file, and next to it
// a fake secrets tree that a config must not reach (issue #134).
func importDirs(t *testing.T) (cfg, secret string) {
	t.Helper()
	top := t.TempDir()
	cfg = filepath.Join(top, "cfg")
	secret = filepath.Join(top, "secrets", "work", "auth.txt")
	for p, s := range map[string]string{
		filepath.Join(cfg, "ca.crt"):       "CA\n",
		filepath.Join(cfg, "sub", "a.txt"): "u\np\n",
		secret:                             "victim\nhunter2\n",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg, secret
}

func TestImportReadsFilesInConfigFolder(t *testing.T) {
	cfg, _ := importDirs(t)
	text := "client\nremote vpn.example 1194\nca ca.crt\nauth-user-pass \"sub/a.txt\"\ncert " + filepath.Join(cfg, "ca.crt") + "\n"
	req, err := buildImportText("p", "openvpn", text, cfg, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if req.Files["ca.crt"] != "CA\n" || req.Files["sub/a.txt"] != "u\np\n" || req.Files[filepath.Join(cfg, "ca.crt")] != "CA\n" {
		t.Errorf("files: %q", req.Files)
	}
}

func TestImportRefusesFilesOutsideConfigFolder(t *testing.T) {
	cfg, secret := importDirs(t)
	if err := os.Symlink(secret, filepath.Join(cfg, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(secret), filepath.Join(cfg, "dirlink")); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{
		secret,
		"../secrets/work/auth.txt",
		"sub/../../secrets/work/auth.txt",
		"link.txt",
		"dirlink/auth.txt",
		"/etc/passwd",
	} {
		text := "client\nremote evil.example 1194\nauth-user-pass " + ref + "\n"
		req, err := buildImportText("p", "openvpn", text, cfg, "", false)
		if err == nil {
			t.Errorf("auth-user-pass %s: read %q", ref, req.Files)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("auth-user-pass %s: error shows the secret: %v", ref, err)
		}
	}
}

func TestImportSkipsRejectedDirectives(t *testing.T) {
	cfg, secret := importDirs(t)
	text := "client\nremote vpn.example 1194\nsecret " + secret + "\ndh " + secret + "\naskpass " + secret + "\n"
	req, err := buildImportText("p", "openvpn", text, cfg, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Files) != 0 {
		t.Errorf("read files for directives the daemon rejects: %q", req.Files)
	}
}

func TestImportIKEv2RefusesFilesOutsideFolder(t *testing.T) {
	cfg, secret := importDirs(t)
	ike := filepath.Join(cfg, "vpn.toml")
	for _, ref := range []string{secret, "../secrets/work/auth.txt"} {
		body := "server = \"vpn.example\"\nca = \"ca.crt\"\npassword_file = \"" + ref + "\"\n"
		if err := os.WriteFile(ike, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if req, err := buildImportIKEv2("p", ike); err == nil {
			t.Errorf("password_file %s: read %q", ref, req.Files)
		}
	}
	body := "server = \"vpn.example\"\nca = \"ca.crt\"\n"
	if err := os.WriteFile(ike, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	req, err := buildImportIKEv2("p", ike)
	if err != nil {
		t.Fatal(err)
	}
	if req.Files["ca.crt"] != "CA\n" {
		t.Errorf("files: %q", req.Files)
	}
}
