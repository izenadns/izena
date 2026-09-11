package httpserver

import (
	"errors"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestClientAddressIgnoresForwardedHeadersFromUntrustedPeers(t *testing.T) {
	request := httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil)
	request.RemoteAddr = "192.0.2.1:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.9")
	request.Header.Set("Forwarded", "for=203.0.113.8")
	address, err := ClientAddress(request, nil)
	if err != nil || address.String() != "192.0.2.1" {
		t.Fatal("untrusted forwarding headers changed the socket peer identity")
	}
}

func TestClientAddressRejectsMalformedTrustedChainsAndCanonicalizesAddresses(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	for _, value := range []string{"", "unknown", "198.51.100.1:42", "fe80::1%eth0", strings.Repeat("1", 2049), strings.Repeat("10.0.0.1,", 16) + "10.0.0.1"} {
		request := httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil)
		request.RemoteAddr = "10.0.0.2:1234"
		request.Header.Set("X-Forwarded-For", value)
		if _, err := ClientAddress(request, trusted); !errors.Is(err, ErrClientAddress) {
			t.Fatal("malformed or unbounded trusted forwarding chain accepted")
		}
	}
	request := httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil)
	request.RemoteAddr = "[::ffff:192.0.2.1]:42"
	if address, err := ClientAddress(request, nil); err != nil || address.String() != "192.0.2.1" {
		t.Fatal("IPv4-mapped IPv6 address produced a different rate identity")
	}
	request.RemoteAddr = "10.0.0.2:42"
	if address, err := ClientAddress(request, trusted); err != nil || address.String() != "10.0.0.2" {
		t.Fatal("missing forwarded metadata must safely share the proxy identity")
	}
	request.Header.Add("X-Forwarded-For", "198.51.100.1")
	request.Header.Add("X-Forwarded-For", "198.51.100.2")
	if _, err := ClientAddress(request, trusted); !errors.Is(err, ErrClientAddress) {
		t.Fatal("ambiguous multiple forwarding headers accepted")
	}
	request.RemoteAddr = "not-a-socket-peer"
	if _, err := ClientAddress(request, trusted); !errors.Is(err, ErrClientAddress) {
		t.Fatal("malformed peer accepted")
	}
}

func TestClientAddressUsesOnlyTheTrustedSuffixOfAProxyChain(t *testing.T) {
	request := httptest.NewRequestWithContext(t.Context(), "GET", "/auth/login", nil)
	request.RemoteAddr = "10.0.0.2:1234"
	request.Header.Set("X-Forwarded-For", "203.0.113.99, 198.51.100.7, 10.0.0.1")
	address, err := ClientAddress(request, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")})
	if err != nil || address.String() != "198.51.100.7" {
		t.Fatalf("trusted chain resolved to %v, %v; want first untrusted hop from the right", address, err)
	}
}
