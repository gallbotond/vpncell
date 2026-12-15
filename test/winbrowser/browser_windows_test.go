package winbrowser

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/test/webdriver"
)

const (
	extUUID = "5f8e2a1c-0b6d-4c3e-9a7f-2d4b6c8e0a11"
	extID   = "vpncell@gallbotond.github.io"
)

type browser struct {
	t    testing.TB
	s    *webdriver.Session
	gd   *exec.Cmd
	main string // handle of the first tab
}

func freePort() int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startFirefox starts geckodriver and Windows Firefox (headless, a fresh
// profile). With ext it installs the extension and waits until it talks to
// the daemon through the relay and the distro.
func startFirefox(t testing.TB, ext bool, prefs map[string]any) *browser {
	t.Helper()
	port := freePort()
	gd := exec.Command(filepath.Join(w7Dir, "geckodriver.exe"), "--port", fmt.Sprint(port), "--allow-system-access")
	logf, _ := os.Create(filepath.Join(w7Dir, "geckodriver.log"))
	gd.Stdout, gd.Stderr = logf, logf
	if err := gd.Start(); err != nil {
		t.Fatalf("geckodriver: %v", err)
	}
	b := &browser{t: t, gd: gd}
	t.Cleanup(func() { b.close(); logf.Close() })
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	waitFor(t, 20*time.Second, "geckodriver", func() bool {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	p := map[string]any{
		"privacy.userContext.enabled":                true,
		"privacy.userContext.ui.enabled":             true,
		"extensions.webextensions.uuids":             fmt.Sprintf(`{"%s":"%s"}`, extID, extUUID),
		"browser.shell.checkDefaultBrowser":          false,
		"app.update.disabledForTesting":              true,
		"datareporting.policy.dataSubmissionEnabled": false,
		"toolkit.telemetry.reportingpolicy.firstRun": false,
		"browser.safebrowsing.malware.enabled":       false,
		"browser.safebrowsing.phishing.enabled":      false,
		"network.captive-portal-service.enabled":     false,
		"network.connectivity-service.enabled":       false,
		"extensions.getAddons.cache.enabled":         false,
		"browser.newtabpage.enabled":                 false,
		"browser.startup.page":                       0,
		"extensions.allowPrivateBrowsingByDefault":   true,
		// What `windows-setup` prints as the policy (DESIGN.md §17.10).
		"network.dns.native_https_query": false,
		// No DNS-over-HTTPS (some regions turn it on by default): names must
		// be visible in a capture of the adapters.
		"network.trr.mode": 5,
		// http:// is not upgraded: URLs and names stay visible.
		"dom.security.https_first":            false,
		"dom.security.https_first_schemeless": false,
	}
	for k, v := range prefs {
		if v == nil {
			delete(p, k)
			continue
		}
		p[k] = v
	}
	s, err := webdriver.New(base, map[string]any{
		"binary": firefoxExe,
		// -no-remote: a Firefox that runs already (Windows starts one at logon
		// when a desktop session exists) must not take the new instance over.
		"args":  []string{"-headless", "-no-remote"},
		"prefs": p,
	})
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	b.s = s
	b.main, _ = s.Handle()
	if ext {
		if _, err := s.InstallAddon(filepath.Join(w7Dir, "vpncell.xpi")); err != nil {
			t.Fatalf("install add-on: %v", err)
		}
		waitFor(t, 60*time.Second, "extension connected to the daemon (relay, wsl.exe, vpncell-native)", func() bool {
			st := b.popupState()
			return st != nil && st["daemonUp"] == true
		})
	}
	return b
}

func (b *browser) close() {
	if b.s != nil {
		b.s.Close()
		b.s = nil
	}
	if b.gd != nil && b.gd.Process != nil {
		b.gd.Process.Kill()
		b.gd.Wait()
		b.gd = nil
	}
}

func (b *browser) chrome(script string, args []any, out any) error {
	if err := b.s.SetContext("chrome"); err != nil {
		return err
	}
	defer b.s.SetContext("content")
	return b.s.Exec(script, args, out)
}

func (b *browser) chromeAsync(script string, args []any, out any) error {
	if err := b.s.SetContext("chrome"); err != nil {
		return err
	}
	defer b.s.SetContext("content")
	return b.s.ExecAsync(script, args, out)
}

const cisImport = `const ContextualIdentityService = (() => { for (const u of ["moz-src:///toolkit/components/contextualidentity/ContextualIdentityService.sys.mjs", "resource://gre/modules/ContextualIdentityService.sys.mjs"]) { try { return ChromeUtils.importESModule(u).ContextualIdentityService; } catch (e) {} } throw new Error("ContextualIdentityService not found"); })();`

func (b *browser) createContainer(name string) int {
	var id int
	if err := b.chrome(cisImport+`
return ContextualIdentityService.create(arguments[0], "fingerprint", "blue").userContextId;`, []any{name}, &id); err != nil {
		b.t.Fatalf("create container: %v", err)
	}
	return id
}

func (b *browser) removeContainer(id int) {
	if b.s == nil { // the test closed the browser
		return
	}
	b.chrome(cisImport+`
ContextualIdentityService.remove(arguments[0]);`, []any{id}, nil)
}

func cookieStore(id int) string { return fmt.Sprintf("firefox-container-%d", id) }

func popupURL() string { return "moz-extension://" + extUUID + "/popup.html" }

// popupState asks the extension's background page for its state.
func (b *browser) popupState() map[string]any {
	h, err := b.s.NewTab()
	if err != nil {
		return nil
	}
	defer func() { b.s.CloseWindow(); b.home() }()
	b.s.SwitchTo(h)
	if err := b.s.Navigate(popupURL()); err != nil {
		return nil
	}
	var out map[string]any
	if err := b.s.ExecAsync(`const cb = arguments[arguments.length-1];
browser.runtime.sendMessage({cmd: "getState"}).then(cb, e => cb({error: String(e)}));`, nil, &out); err != nil {
		return nil
	}
	return out
}

// mapContainer selects a profile for a container in the real popup page.
func (b *browser) mapContainer(id int, profile string) {
	b.t.Helper()
	h, err := b.s.NewTab()
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { b.s.CloseWindow(); b.home() }()
	b.s.SwitchTo(h)
	if err := b.s.Navigate(popupURL()); err != nil {
		b.t.Fatal(err)
	}
	sel := fmt.Sprintf(`select[data-container="%s"] option[value="%s"]`, cookieStore(id), profile)
	var opt string
	waitFor(b.t, 20*time.Second, "popup row for the container", func() bool {
		opt, err = b.s.Find(sel)
		return err == nil
	})
	if err := b.s.Click(opt); err != nil {
		b.s.Exec(`const s = document.querySelector(arguments[0]); s.value = arguments[1]; s.dispatchEvent(new Event("change"));`,
			[]any{fmt.Sprintf(`select[data-container="%s"]`, cookieStore(id)), profile}, nil)
	}
	waitFor(b.t, 15*time.Second, "mapping stored", func() bool {
		st := b.popupState()
		m, _ := st["mapping"].(map[string]any)
		return m[cookieStore(id)] == profile
	})
}

type pageResult struct {
	ok   bool   // a document from the server, not an error page
	text string // body text, or the error page URI
}

func (b *browser) openTab(userContextID int, private bool, url string) string {
	b.t.Helper()
	before, _ := b.s.Handles()
	err := b.chromeAsync(`const [uc, url, priv, cb] = arguments;
const triggeringPrincipal = Services.scriptSecurityManager.getSystemPrincipal();
(async () => {
  if (priv) {
    const w = OpenBrowserWindow({private: true});
    await new Promise(r => w.addEventListener("load", r, {once: true}));
    await new Promise(r => setTimeout(r, 500));
    w.gBrowser.selectedTab = w.gBrowser.addTab(url, {triggeringPrincipal});
  } else {
    gBrowser.addTab(url, {userContextId: uc, triggeringPrincipal});
  }
})().then(() => cb(true), e => cb(String(e)));`, []any{userContextID, url, private}, nil)
	if err != nil {
		b.t.Fatalf("open tab: %v", err)
	}
	var handle string
	waitFor(b.t, 10*time.Second, "new tab handle", func() bool {
		after, _ := b.s.Handles()
		for _, h := range after {
			found := false
			for _, o := range before {
				if o == h {
					found = true
				}
			}
			if !found {
				handle = h
				return true
			}
		}
		return false
	})
	return handle
}

func (b *browser) readTab(handle string, timeout time.Duration) pageResult {
	b.s.SwitchTo(handle)
	defer b.home()
	deadline := time.Now().Add(timeout)
	var last pageResult
	for time.Now().Before(deadline) {
		var r map[string]any
		err := b.s.Exec(`return {uri: document.documentURI, state: document.readyState, text: document.body ? document.body.innerText : ""};`, nil, &r)
		if err == nil {
			uri, _ := r["uri"].(string)
			text, _ := r["text"].(string)
			if strings.HasPrefix(uri, "about:neterror") || strings.HasPrefix(uri, "about:certerror") {
				return pageResult{false, uri}
			}
			if r["state"] == "complete" && uri != "about:blank" && !strings.HasPrefix(uri, "about:") {
				return pageResult{true, text}
			}
			last = pageResult{false, uri + " (" + fmt.Sprint(r["state"]) + ")"}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if last.text == "" {
		last.text = "timeout"
	} else {
		last.text = "timeout: " + last.text
	}
	return last
}

func (b *browser) closeTab(handle string, private bool) {
	b.s.SwitchTo(handle)
	b.s.CloseWindow()
	if private {
		b.chrome(`for (const w of Services.wm.getEnumerator("navigator:browser")) { if (PrivateBrowsingUtils.isWindowPrivate(w)) w.close(); }`, nil, nil)
	}
	b.home()
}

// load opens url in a new tab of a container (0 = default) or a private
// window, waits for it, returns the result and closes the tab.
func (b *browser) load(userContextID int, private bool, url string, timeout time.Duration) pageResult {
	b.t.Helper()
	h := b.openTab(userContextID, private, url)
	r := b.readTab(h, timeout)
	b.closeTab(h, private)
	return r
}

func (b *browser) loadParallel(containers []int, url string, timeout time.Duration) []pageResult {
	hs := make([]string, len(containers))
	for i, c := range containers {
		hs[i] = b.openTab(c, false, url)
	}
	out := make([]pageResult, len(containers))
	for i, h := range hs {
		out[i] = b.readTab(h, timeout)
	}
	for _, h := range hs {
		b.closeTab(h, false)
	}
	return out
}

func (b *browser) home() {
	hs, _ := b.s.Handles()
	for _, h := range hs {
		if h == b.main {
			b.s.SwitchTo(h)
			return
		}
	}
	if len(hs) > 0 {
		b.main = hs[0]
		b.s.SwitchTo(hs[0])
	}
}

// ---- host servers and markers ----

// marker is a unique lower-case label that appears in DNS names, URLs and
// SNI, so that a capture can show whether a request left the machine.
func marker() string {
	var r [5]byte
	rand.Read(r[:])
	return "w7m" + hex.EncodeToString(r[:])
}

// lanIP is the machine's private IPv4 address.
func lanIP(t testing.TB) string {
	addrs, _ := net.InterfaceAddrs()
	var first string
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
			if ipn.IP.IsPrivate() {
				return ipn.IP.String()
			}
			if first == "" {
				first = ipn.IP.String()
			}
		}
	}
	if first == "" {
		t.Fatal("no IPv4 address")
	}
	return first
}

// serve starts an HTTP server with a fixed body; it returns the address and
// a function that returns the number of requests.
func serve(t testing.TB, addr, body string) (string, func() int) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n counter
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.add(); io.WriteString(w, body) }))
	return ln.Addr().String(), n.get
}

// ---- pktmon ----

type capture struct {
	t       testing.TB
	etl     string
	pcap    string
	stopped bool
}

// startCapture captures on the network adapters (not loopback).
func startCapture(t testing.TB) *capture {
	t.Helper()
	c := &capture{t: t, etl: filepath.Join(w7Dir, "cap.etl"), pcap: filepath.Join(w7Dir, "cap.pcapng")}
	exec.Command("pktmon", "stop").Run()
	exec.Command("pktmon", "filter", "remove").Run()
	os.Remove(c.etl)
	os.Remove(c.pcap)
	if out, err := exec.Command("pktmon", "start", "--capture", "--comp", "nics", "--pkt-size", "0", "-f", c.etl).CombinedOutput(); err != nil {
		t.Fatalf("pktmon start: %v %s", err, out)
	}
	t.Cleanup(func() {
		if !c.stopped {
			exec.Command("pktmon", "stop").Run()
		}
	})
	time.Sleep(500 * time.Millisecond)
	return c
}

// stop ends the capture and returns it as a pcapng.
func (c *capture) stop() []byte {
	c.t.Helper()
	time.Sleep(500 * time.Millisecond)
	if out, err := exec.Command("pktmon", "stop").CombinedOutput(); err != nil {
		c.t.Fatalf("pktmon stop: %v %s", err, out)
	}
	c.stopped = true
	if out, err := exec.Command("pktmon", "etl2pcap", c.etl, "-o", c.pcap).CombinedOutput(); err != nil {
		c.t.Fatalf("pktmon etl2pcap: %v %s", err, out)
	}
	b, err := os.ReadFile(c.pcap)
	if err != nil {
		c.t.Fatal(err)
	}
	return b
}

func has(pcap []byte, s string) bool { return bytes.Contains(pcap, []byte(s)) }
