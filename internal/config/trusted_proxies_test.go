package config

import (
	"errors"
	"strings"
	"testing"
)

func TestTrustedProxiesRequireExplicitBoundedCIDRs(t *testing.T) {
	for _, value := range []string{"0.0.0.0/0", "::/0", "10.0.0.1", "::ffff:10.0.0.1/120", "10.0.0.1/32,", strings.Repeat("10.0.0.1/32,", 32) + "10.0.0.1/32"} {
		_, err := loadTrustedProxies(func(string) (string, bool) { return value, true })
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), EnvTrustedProxyCIDRs) {
			t.Fatal("unsafe or malformed proxy range accepted")
		}
	}
	for _, value := range []string{"", "10.0.0.1/32, 2001:db8::1/128"} {
		prefixes, err := loadTrustedProxies(func(string) (string, bool) { return value, true })
		if err != nil || value == "" && len(prefixes) != 0 || value != "" && len(prefixes) != 2 {
			t.Fatalf("explicit trusted proxies did not load: %v", err)
		}
	}
}
