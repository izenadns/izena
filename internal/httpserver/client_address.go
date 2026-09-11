package httpserver

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
)

var ErrClientAddress = errors.New("invalid client address")

// ClientAddress defaults to the actual socket peer, never caller-supplied
// forwarding headers. Trusted proxies must be configured explicitly.
func ClientAddress(request *http.Request, trusted []netip.Prefix) (netip.Addr, error) {
	peer, err := netip.ParseAddrPort(request.RemoteAddr)
	if err != nil {
		return netip.Addr{}, ErrClientAddress
	}
	address := peer.Addr().Unmap().WithZone("")
	isTrusted := func(address netip.Addr) bool {
		for _, prefix := range trusted {
			if prefix.Contains(address) {
				return true
			}
		}
		return false
	}
	if !isTrusted(address) {
		return address, nil
	}
	values := request.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return address, nil // safely share the proxy bucket without client metadata
	}
	if len(values) != 1 || len(values[0]) > 2048 {
		return netip.Addr{}, ErrClientAddress
	}
	hops := strings.Split(values[0], ",")
	if len(hops) > 16 {
		return netip.Addr{}, ErrClientAddress
	}
	for index := len(hops) - 1; index >= 0 && isTrusted(address); index-- {
		address, err = netip.ParseAddr(strings.TrimSpace(hops[index]))
		if err != nil || address.Zone() != "" {
			return netip.Addr{}, ErrClientAddress
		}
		address = address.Unmap()
	}
	return address, nil
}
