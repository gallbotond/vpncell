package winbrowser

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWinReadmeSetup checks Windows Firefox after a person set vpncell up by
// following the README's "Windows 11 (WSL2)" steps (W10, #120): the package,
// a profile, `vpncell windows-setup` and the elevated policy command. It sets
// nothing up itself and changes nothing that outlives it, apart from loading
// pages. The vpncell extension is installed as a temporary add-on, because
// release Firefox installs only a signed one and the test cannot sign.
//
//	VPNCELL_W10_PROFILE  the profile the person imported (required; the test
//	                     is skipped without it)
//	VPNCELL_W10_URL      a page that only the profile reaches
//	VPNCELL_W10_WANT     text that the page shows through the profile
func TestWinReadmeSetup(t *testing.T) {
	prof := os.Getenv("VPNCELL_W10_PROFILE")
	if prof == "" {
		t.Skip("VPNCELL_W10_PROFILE is not set: this test checks a setup made by following the README")
	}
	url, want := os.Getenv("VPNCELL_W10_URL"), os.Getenv("VPNCELL_W10_WANT")
	if url == "" || want == "" {
		t.Fatal("set VPNCELL_W10_URL and VPNCELL_W10_WANT too")
	}

	// windows-setup's registration (README step 5).
	reg := exec.Command("reg.exe", "query", `HKCU\SOFTWARE\Mozilla\NativeMessagingHosts\vpncell`, "/ve")
	out, err := reg.CombinedOutput()
	manifest := filepath.Join(os.Getenv("LOCALAPPDATA"), "vpncell", "vpncell-native.json")
	if err != nil || !strings.Contains(strings.ToLower(string(out)), strings.ToLower(manifest)) {
		t.Fatalf("the native messaging host is not registered at %s: %v\n%s", manifest, err, out)
	}

	// Firefox reaches the daemon through the relay (startFirefox waits for
	// the extension's "daemon up").
	b := startFirefox(t, true, nil)

	// The policy from the elevated command (README step 6) is applied: the
	// preference is locked, which only a policy does.
	var locked []any
	if err := b.chrome(`return [Services.prefs.prefIsLocked("network.dns.native_https_query"), Services.prefs.getBoolPref("network.dns.native_https_query")];`, nil, &locked); err != nil {
		t.Fatalf("read the policy preference: %v", err)
	}
	if len(locked) != 2 || locked[0] != true || locked[1] != false {
		t.Errorf("network.dns.native_https_query: want locked false (the README's policy command), got %v", locked)
	}

	c := b.createContainer("w10-readme")
	defer b.removeContainer(c)
	b.mapContainer(c, prof)
	via := b.load(c, false, url, 40*time.Second)
	if !via.ok || !strings.Contains(via.text, want) {
		t.Errorf("container mapped to %s: want %q from %s, got %+v", prof, want, url, via)
	}
	direct := b.load(0, false, url, 20*time.Second)
	if direct.ok && strings.Contains(direct.text, want) {
		t.Errorf("a default tab reached %s, which only the profile should reach: %+v", url, direct)
	}
	t.Logf("container: ok=%v %q; default tab: ok=%v", via.ok, strings.TrimSpace(via.text), direct.ok)
}
