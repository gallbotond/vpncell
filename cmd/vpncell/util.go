package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/importer"
	"github.com/gallbotond/vpncell/internal/platform"
)

func runGetent(uid string) (string, error) {
	out, err := exec.Command("getent", "passwd", uid).Output()
	return string(out), err
}

// ovpnFileDirectives take a file path as their first argument. askpass,
// secret and dh also do, but the daemon rejects them, so their files are not
// read.
var ovpnFileDirectives = map[string]bool{
	"ca": true, "cert": true, "key": true, "tls-auth": true, "tls-crypt": true, "tls-crypt-v2": true,
	"pkcs12": true, "crl-verify": true, "auth-user-pass": true, "extra-certs": true,
}

const maxImportFile = 1 << 20

func readLimited(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readOpened(f, path)
}

func readOpened(f *os.File, path string) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > maxImportFile {
		return "", fmt.Errorf("%s is too large", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxImportFile+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxImportFile {
		return "", fmt.Errorf("%s is too large", path)
	}
	return string(b), nil
}

// readRef reads a file that a config refers to. Only files inside the
// config's own folder are read, also through symbolic links (issue #134):
// import runs as root, and a config from someone else could otherwise name
// another profile's secrets or any root-only file as its auth-user-pass, and
// the VPN client would send its first two lines to the config's server. An
// absolute name is accepted when it points into that folder.
func readRef(base, ref string) (string, error) {
	rel, err := refInside(base, ref)
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := root.Open(rel)
	if err != nil {
		return "", fmt.Errorf("%s: %w (only files in the config's folder %s are read; copy the file there or put it inline)", ref, err, base)
	}
	defer f.Close()
	return readOpened(f, ref)
}

// refInside returns ref relative to base, or an error if ref names a path
// outside base. Symbolic links are checked when the file is opened.
func refInside(base, ref string) (string, error) {
	rel := filepath.Clean(ref)
	if filepath.IsAbs(rel) {
		rel = ""
		for _, b := range baseNames(base) {
			if r, err := filepath.Rel(b, ref); err == nil && filepath.IsLocal(r) {
				rel = r
				break
			}
		}
	}
	if !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%s is outside the config's folder %s; copy the file there or put it inline", ref, base)
	}
	return rel, nil
}

// baseNames are the names of folder base that an absolute reference may
// start with: as given, absolute, and with symbolic links resolved.
func baseNames(base string) []string {
	out := []string{base}
	if a, err := filepath.Abs(base); err == nil {
		out = append(out, a)
	}
	if r, err := filepath.EvalSymlinks(base); err == nil {
		out = append(out, r)
	}
	return out
}

// buildImport reads a config and, for OpenVPN, the files it references. The
// daemon decides what to keep; nothing here interprets the content.
func buildImport(name, path, authFile string, tlsAuth bool) (*control.ImportRequest, error) {
	text, err := readLimited(path)
	if err != nil {
		return nil, err
	}
	return buildImportText(name, detectKind(path, text), text, filepath.Dir(path), authFile, tlsAuth)
}

// buildImportText builds an import from config text of the given kind; the
// files it refers to must be in folder base (readRef).
func buildImportText(name, kind, text, base, authFile string, tlsAuth bool) (*control.ImportRequest, error) {
	var err error
	if tlsAuth {
		if kind != "openvpn" {
			return nil, fmt.Errorf("--tls-auth is for OpenVPN configs")
		}
		if text, err = importer.TLSCryptToTLSAuth(text); err != nil {
			return nil, err
		}
	}
	req := &control.ImportRequest{Name: name, Kind: kind, Config: text, Files: map[string]string{}}
	if authFile != "" {
		a, err := readLimited(authFile)
		if err != nil {
			return nil, err
		}
		req.AuthFile = a
	}
	if req.Kind != "openvpn" {
		return req, nil
	}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], ";") {
			continue
		}
		dir := strings.ToLower(strings.TrimPrefix(f[0], "--"))
		if !ovpnFileDirectives[dir] {
			continue
		}
		ref := strings.Trim(f[1], `"'`)
		if ref == "[inline]" || (dir == "auth-user-pass" && ref == "") || ref == "stdin" {
			continue
		}
		content, err := readRef(base, ref)
		if err != nil {
			return nil, fmt.Errorf("%s references %s: %w", dir, ref, err)
		}
		req.Files[ref] = content
	}
	return req, nil
}

// buildImportIKEv2 reads an IKEv2 import file (DESIGN.md §10.2) and the files
// it refers to, which must be in the import file's folder (readRef).
func buildImportIKEv2(name, path string) (*control.ImportRequest, error) {
	text, err := readLimited(path)
	if err != nil {
		return nil, err
	}
	req := &control.ImportRequest{Name: name, Kind: "ikev2", Config: text, Files: map[string]string{}}
	for _, ref := range importer.IKEv2FileRefs(text) {
		content, err := readRef(filepath.Dir(path), ref)
		if err != nil {
			return nil, fmt.Errorf("%s refers to %s: %w", path, ref, err)
		}
		req.Files[ref] = content
	}
	return req, nil
}

// nativeManifest is the Firefox native messaging manifest for vpncell-native.
func nativeManifest(path string) string {
	return fmt.Sprintf(`{
  "name": %q,
  "description": "vpncell native messaging host",
  "path": %q,
  "type": "stdio",
  "allowed_extensions": [%q]
}
`, brand.NativeHost, path, brand.ExtensionID)
}

// nativeBinary finds vpncell-native: next to this binary, else the packaged path.
func nativeBinary() string {
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "vpncell-native")
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return brand.NativeBinary
}

func cmdFirefoxSetup(args []string) error {
	if len(args) != 1 || (args[0] != "--user" && args[0] != "--remove-user") {
		return fmt.Errorf("usage: vpncell firefox-setup --user | --remove-user")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".mozilla", "native-messaging-hosts")
	path := filepath.Join(dir, brand.NativeHost+".json")
	if args[0] == "--remove-user" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		fmt.Println("removed", path)
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(nativeManifest(nativeBinary())), 0o644); err != nil {
		return err
	}
	fmt.Println("wrote", path)
	if platform.WSL() {
		// DESIGN.md §17.4 item 4: no desktop portal in a WSL2 distro.
		fmt.Println("note: this is a WSL2 distro. The snap Firefox here cannot start vpncell-native: there is no desktop portal. Windows Firefox support is planned (DESIGN.md §17.4).")
	} else {
		fmt.Println("note: the snap Firefox does not read ~/.mozilla; it uses the system-wide manifest in " + brand.SystemNMHDir + " through the desktop portal.")
	}
	return nil
}
