package config

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestLoadDNSSettings(t *testing.T) {
	values := map[string]string{
		EnvDatabaseURL: "postgres://db.example.test/app", EnvPublicURL: "https://app.example.test", EnvEncryptionKeyFile: "/secrets/key",
		EnvDNSProviderLimits: `{"*":{"rate":7,"burst":12}}`, EnvDNSMutationTimeout: "2m",
		EnvDNSHealthTimeout:    "30s",
		EnvUpstreamHTTPTimeout: "20s", EnvUpstreamHTTPMaxIdleConns: "40", EnvUpstreamHTTPMaxIdleConnsPerHost: "4",
	}
	read := func(string) ([]byte, error) { return []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), nil }
	cfg, err := loadFrom(values, read)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.ProviderLimits["*"].Rate != 7 || cfg.DNS.MutationTimeout != 2*time.Minute || cfg.DNS.HealthTimeout != 30*time.Second {
		t.Fatal("DNS overrides were not loaded")
	}
	if cfg.UpstreamHTTP != (UpstreamHTTPConfig{Timeout: 20 * time.Second, MaxIdleConns: 40, MaxIdleConnsPerHost: 4}) {
		t.Fatal("upstream HTTP overrides were not loaded")
	}
	for key, bad := range map[string]string{EnvUpstreamHTTPTimeout: "-1s", EnvUpstreamHTTPMaxIdleConns: "-1", EnvUpstreamHTTPMaxIdleConnsPerHost: "-1"} {
		values[key] = bad
		_, err := loadFrom(values, read)
		var problem *Error
		if !errors.Is(err, ErrInvalid) || !errors.As(err, &problem) || problem.Key != key {
			t.Errorf("%s returned %v, want invalid setting", key, err)
		}
		delete(values, key)
	}
	cfg, err = loadFrom(values, read)
	if err != nil || cfg.UpstreamHTTP != (UpstreamHTTPConfig{Timeout: 10 * time.Second, MaxIdleConns: 100, MaxIdleConnsPerHost: 10}) {
		t.Fatalf("unexpected upstream HTTP defaults, error = %v", err)
	}
}
