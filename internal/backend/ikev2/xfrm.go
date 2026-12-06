package ikev2

import (
	"fmt"
	"log/slog"

	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/netns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ifIDRange is vpncell's range of XFRM interface ids (DESIGN.md §4.6.2):
// brand.IkIfIDBase + the profile index, index below 0x10000.
func inIfIDRange(id uint32) bool {
	return id >= brand.IkIfIDBase && id < brand.IkIfIDBase+0x10000
}

// CreateInterface makes the profile's XFRM interface in the host namespace
// and moves it into the profile namespace, before any SA exists (the same
// model as WireGuard, DESIGN.md §4.6.2). A leftover interface of that name
// in either namespace is deleted first. NetworkManager never manages it
// (the package's drop-in lists vpnik*).
func CreateInterface(profileName, ifname string, ifid uint32) error {
	if l, err := netlink.LinkByName(ifname); err == nil {
		netlink.LinkDel(l)
	}
	netns.Do(profileName, func() error {
		if l, err := netlink.LinkByName(ifname); err == nil {
			return netlink.LinkDel(l)
		}
		return nil
	})
	l := &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: ifname}, Ifid: ifid}
	if err := netlink.LinkAdd(l); err != nil {
		return fmt.Errorf("create %s (if_id %#x): %w", ifname, ifid, err)
	}
	moved := false
	defer func() {
		if !moved {
			netlink.LinkDel(l)
		}
	}()
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		return err
	}
	fd, err := unix.Open(brand.NetnsPath(profileName), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("profile namespace: %w", err)
	}
	defer unix.Close(fd)
	if err := netlink.LinkSetNsFd(link, fd); err != nil {
		return fmt.Errorf("move %s into %s: %w", ifname, brand.NetnsName(profileName), err)
	}
	moved = true
	return nil
}

// DeleteInterface removes the interface from the profile namespace and, if
// it is still there, from the host namespace.
func DeleteInterface(profileName, ifname string) {
	if l, err := netlink.LinkByName(ifname); err == nil {
		netlink.LinkDel(l)
	}
	if netns.Exists(profileName) {
		netns.Do(profileName, func() error {
			if l, err := netlink.LinkByName(ifname); err == nil {
				return netlink.LinkDel(l)
			}
			return nil
		})
	}
}

// CleanupXFRM deletes the SAs and policies of the host namespace whose
// if_id is ifid (DESIGN.md §4.6.5): leftovers of a charon that died keep
// carrying traffic until they expire. Never a flush: other IPsec software
// shares the tables, and so do the other profiles. If ifid is 0, every
// entry in vpncell's if_id range goes (charon was just started, or the
// package is removed). Charon's per-socket policies have no if_id and are
// never touched. It returns how many SAs and policies it deleted.
func CleanupXFRM(log *slog.Logger, ifid uint32) (states, policies int, err error) {
	match := func(id int) bool {
		if ifid != 0 {
			return uint32(id) == ifid
		}
		return id > 0 && inIfIDRange(uint32(id))
	}
	sts, err := netlink.XfrmStateList(netlink.FAMILY_ALL)
	if err != nil {
		return 0, 0, fmt.Errorf("list XFRM states: %w", err)
	}
	for i := range sts {
		if !match(sts[i].Ifid) {
			continue
		}
		if err := netlink.XfrmStateDel(&sts[i]); err != nil {
			log.Warn("delete stale XFRM state", "if_id", sts[i].Ifid, "err", err)
			continue
		}
		states++
	}
	pols, err := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	if err != nil {
		return states, 0, fmt.Errorf("list XFRM policies: %w", err)
	}
	for i := range pols {
		if !match(pols[i].Ifid) {
			continue
		}
		if err := netlink.XfrmPolicyDel(&pols[i]); err != nil {
			log.Warn("delete stale XFRM policy", "if_id", pols[i].Ifid, "err", err)
			continue
		}
		policies++
	}
	if states+policies > 0 {
		log.Info("deleted stale XFRM entries", "states", states, "policies", policies, "if_id", ifid)
	}
	return states, policies, nil
}

// CleanupAll is CleanupXFRM for vpncell's whole if_id range, and removes
// vpnik* links left in the host namespace.
func CleanupAll(log *slog.Logger) {
	CleanupXFRM(log, 0)
	links, err := netlink.LinkList()
	if err != nil {
		return
	}
	for _, l := range links {
		if len(l.Attrs().Name) > len(brand.IkIfPrefix) && l.Attrs().Name[:len(brand.IkIfPrefix)] == brand.IkIfPrefix {
			log.Info("removing stale host link", "link", l.Attrs().Name)
			netlink.LinkDel(l)
		}
	}
}
