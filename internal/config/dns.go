package config

import (
	"time"

	"github.com/izenadns/izena/internal/providerlimit"
)

const (
	EnvDNSProviderLimits  = "IZENA_DNS_PROVIDER_LIMITS"
	EnvDNSHealthTimeout   = "IZENA_DNS_HEALTH_TIMEOUT"
	EnvDNSMutationTimeout = "IZENA_DNS_MUTATION_TIMEOUT"
)

type DNSConfig struct {
	ProviderLimits  providerlimit.Limits `json:"provider_limits,omitempty"`
	HealthTimeout   time.Duration        `json:"health_timeout"`
	MutationTimeout time.Duration        `json:"mutation_timeout"`
}

func loadDNS(get lookupEnv) (DNSConfig, error) {
	health, err := duration(get, EnvDNSHealthTimeout, 10*time.Second, time.Second, 10*time.Minute)
	if err != nil {
		return DNSConfig{}, err
	}
	mutation, err := duration(get, EnvDNSMutationTimeout, 60*time.Second, time.Second, 30*time.Minute)
	if err != nil {
		return DNSConfig{}, err
	}
	var limits providerlimit.Limits
	if raw, present := get(EnvDNSProviderLimits); present {
		var ok bool
		if limits, ok = providerlimit.Parse(raw); !ok {
			return DNSConfig{}, configError(EnvDNSProviderLimits, ErrInvalid)
		}
	}
	return DNSConfig{HealthTimeout: health, MutationTimeout: mutation, ProviderLimits: limits}, nil
}
