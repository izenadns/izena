package config

import (
	"net/netip"
	"strings"
)

func loadTrustedProxies(get lookupEnv) ([]netip.Prefix, error) {
	value, _ := get(EnvTrustedProxyCIDRs)
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	items := strings.Split(value, ",")
	if len(items) > 32 {
		return nil, configError(EnvTrustedProxyCIDRs, ErrInvalid)
	}
	result := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, configError(EnvTrustedProxyCIDRs, ErrInvalid)
		}
		result = append(result, prefix.Masked())
	}
	return result, nil
}
