// Package clientaddr checks the address given to apps in place of a loopback
// peer. Shared by the library and the command.
package clientaddr

import (
	"errors"
	"fmt"
	"net/netip"
)

// refused lists ranges the netip methods in check don't cover.
var refused = []struct {
	prefix netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("255.255.255.255/32"), "must not be the broadcast address"},
	{netip.MustParsePrefix("0.0.0.0/8"), "must not be a \"this network\" address (0.0.0.0/8)"},
	{netip.MustParsePrefix("100.64.0.0/10"), "must not be a shared address (100.64.0.0/10)"},
	{netip.MustParsePrefix("fec0::/10"), "must not be a site-local address"},
}

// Parse returns the canonical form of s (IPv4 when IPv4-mapped). It refuses
// an address with a zone, the categories in check and refused, and IPv6
// addresses that embed an IPv4 address of these categories (see embedded).
// Other reserved or special ranges are not checked: an address of the
// documentation range 192.0.2.0/24 is the recommended choice.
func Parse(s string) (string, error) {
	if s == "" {
		return "", errors.New("must not be empty")
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", errors.New("want an IP address, e.g. 192.0.2.1")
	}
	// Apps may not parse a zone and fall back to the gateway's own address,
	// which is loopback. Checked first: Unmap drops it.
	if a.Zone() != "" {
		return "", errors.New("must not have a zone")
	}
	a = a.Unmap()
	if err := check(a); err != nil {
		return "", err
	}
	if v4, ok := embedded(a); ok {
		if err := check(v4); err != nil {
			return "", fmt.Errorf("embeds %s: %w", v4, err)
		}
	}
	return a.String(), nil
}

func check(a netip.Addr) error {
	switch {
	case a.IsLoopback():
		return errors.New("must not be a loopback address")
	case a.IsUnspecified():
		return errors.New("must not be the unspecified address")
	case a.IsPrivate():
		return errors.New("must not be a private address")
	case a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast():
		return errors.New("must not be a link-local address")
	case a.IsMulticast():
		return errors.New("must not be a multicast address")
	}
	for _, r := range refused {
		if r.prefix.Contains(a) {
			return errors.New(r.reason)
		}
	}
	return nil
}

var (
	compatible = netip.MustParsePrefix("::/96")
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour  = netip.MustParsePrefix("2002::/16")
)

// embedded returns the IPv4 address inside an IPv6 one.
func embedded(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case compatible.Contains(a), nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}
