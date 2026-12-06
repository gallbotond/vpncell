package ikev2

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	sdbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/strongswan/govici/vici"
)

// ErrNotInstalled: charon-systemd is only suggested by the package
// (DESIGN.md §4.6.4), and so is not necessarily there.
var ErrNotInstalled = errors.New("IKEv2 needs strongSwan's charon-systemd: run `sudo systemctl mask strongswan.service` first, then `sudo apt install charon-systemd` (the package would start a system strongSwan that conflicts with vpncell's; README \"IKEv2 profiles\")")

// Paths the checks read; variables so that tests can point them at files.
var (
	charonBinary  = brand.CharonBinary
	charonConf    = brand.CharonConf
	apparmorLocal = brand.CharonAppArmorLocal
	apparmorProf  = "/etc/apparmor.d/usr.sbin.charon-systemd"
	apparmorOn    = "/sys/module/apparmor/parameters/enabled"
)

// systemStrongSwanUnits are the units of a system strongSwan. While one is
// active, vpncell refuses IKEv2: it would share the host's XFRM tables and
// add routes and rules of its own (DESIGN.md §4.6.4, §4.6.5).
var systemStrongSwanUnits = []string{"strongswan.service", "strongswan-starter.service", "strongswan-swanctl.service", "ipsec.service"}

// Installed reports whether charon-systemd and vpncell's strongswan.conf
// are there.
func Installed() bool {
	for _, p := range []string{charonBinary, charonConf} {
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			return false
		}
	}
	return true
}

func systemd() (*sdbus.Conn, error) {
	return sdbus.NewSystemConnectionContext(context.Background())
}

// unitActive reports whether a unit is active, activating, deactivating
// or reloading.
func unitActive(ctx context.Context, c *sdbus.Conn, unit string) bool {
	props, err := c.GetUnitPropertiesContext(ctx, unit)
	if err != nil {
		return false
	}
	st, _ := props["ActiveState"].(string)
	switch st {
	case "active", "activating", "deactivating", "reloading":
		return true
	}
	return false
}

// CheckPreconditions refuses an IKEv2 up while a system strongSwan unit is
// active, and when the AppArmor include is missing (DESIGN.md §4.6.4).
func CheckPreconditions(ctx context.Context) error {
	if !Installed() {
		return ErrNotInstalled
	}
	c, err := systemd()
	if err != nil {
		return fmt.Errorf("systemd: %w", err)
	}
	defer c.Close()
	for _, u := range systemStrongSwanUnits {
		if unitActive(ctx, c, u) {
			return fmt.Errorf("the system strongSwan unit %s is active: it shares the host's XFRM tables and would add routes and rules of its own. Stop and mask it (sudo systemctl disable --now %s && sudo systemctl mask %s); vpncell runs its own charon (README \"IKEv2 profiles\")", u, u, u)
		}
	}
	return CheckAppArmor()
}

// CheckAppArmor refuses when AppArmor confines charon-systemd and its
// local override lacks vpncell's include line.
func CheckAppArmor() error {
	if b, err := os.ReadFile(apparmorOn); err != nil || strings.TrimSpace(string(b)) != "Y" {
		return nil // AppArmor is off: nothing confines charon
	}
	if _, err := os.Stat(apparmorProf); err != nil {
		return nil // no profile for charon-systemd on this system
	}
	if hasInclude(apparmorLocal) {
		return nil
	}
	return fmt.Errorf("charon-systemd's AppArmor profile does not include vpncell's rules (%s has no line for %s): run `sudo dpkg-reconfigure vpncell`", apparmorLocal, brand.CharonAppArmorInclude)
}

func hasInclude(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	want := `#include "` + brand.CharonAppArmorInclude + `"`
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == want {
			return true
		}
	}
	return false
}

// EnsureCharon starts vpncell-charon.service if it is not active and
// waits for its vici socket. It reports whether it started the unit.
func EnsureCharon(ctx context.Context) (started bool, err error) {
	c, err := systemd()
	if err != nil {
		return false, fmt.Errorf("systemd: %w", err)
	}
	defer c.Close()
	if !unitActive(ctx, c, brand.CharonUnit) {
		started = true
		c.ResetFailedUnitContext(ctx, brand.CharonUnit)
		ch := make(chan string, 1)
		if _, err := c.StartUnitContext(ctx, brand.CharonUnit, "replace", ch); err != nil {
			return false, fmt.Errorf("start %s: %w", brand.CharonUnit, err)
		}
		select {
		case r := <-ch:
			if r != "done" {
				return false, fmt.Errorf("start %s: %s (see journalctl -u %s)", brand.CharonUnit, r, brand.CharonUnit)
			}
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	// Type=notify: the job is done once charon is ready, but be patient
	// with the socket (a unit that was already starting).
	deadline := time.Now().Add(15 * time.Second)
	for {
		s, err := vici.NewSession(vici.WithSocketPath(brand.CharonVici()))
		if err == nil {
			s.Close()
			return started, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return started, fmt.Errorf("charon's vici socket %s is not there: %v (see journalctl -u %s)", brand.CharonVici(), err, brand.CharonUnit)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// CharonActive reports whether the unit is active.
func CharonActive(ctx context.Context) bool {
	c, err := systemd()
	if err != nil {
		return false
	}
	defer c.Close()
	return unitActive(ctx, c, brand.CharonUnit)
}

// StopCharon stops the unit and waits for the job.
func StopCharon(ctx context.Context) {
	c, err := systemd()
	if err != nil {
		return
	}
	defer c.Close()
	ch := make(chan string, 1)
	if _, err := c.StopUnitContext(ctx, brand.CharonUnit, "replace", ch); err == nil {
		select {
		case <-ch:
		case <-ctx.Done():
		}
	}
	c.ResetFailedUnitContext(ctx, brand.CharonUnit)
}

// viciSession opens a session to charon's vici socket.
func viciSession() (*vici.Session, error) {
	return vici.NewSession(vici.WithSocketPath(brand.CharonVici()))
}
