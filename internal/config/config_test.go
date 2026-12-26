package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/secrets"
)

func loadFrom(values map[string]string, read readFile) (*Config, error) {
	return load(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}, read)
}

func TestServiceAccountBootstrapConfigurationAndRedaction(t *testing.T) {
	secret := rand.Text() + rand.Text()
	env := map[string]string{EnvDatabaseURL: "postgres://example.test/izena", EnvPublicURL: "https://izena.example.test", EnvEncryptionKeyFile: "/secrets/key", EnvBootstrapServiceAccountName: "seeder", EnvBootstrapServiceAccountSecretFile: "/secrets/client"}
	read := func(path string) ([]byte, error) {
		if path == "/secrets/key" {
			return []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), nil
		}
		return []byte(secret + "\n"), nil
	}
	cfg, err := loadFrom(env, read)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Bootstrap.ServiceAccountName != "seeder" || len(cfg.BootstrapAdminPassword()) != 0 || string(cfg.BootstrapServiceAccountSecret()) != secret {
		t.Fatal("service-account-only bootstrap was not loaded")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if strings.Contains(fmt.Sprintf(format, cfg), secret) {
			t.Fatal("configuration formatting exposed the client secret")
		}
	}
	delete(env, EnvBootstrapServiceAccountName)
	if _, err := loadFrom(env, read); !errors.Is(err, ErrConflict) {
		t.Fatal("client secret without service-account name was accepted")
	}
	env[EnvBootstrapServiceAccountName] = "seeder"
	secret = "short"
	if _, err := loadFrom(env, read); !errors.Is(err, ErrInvalid) {
		t.Fatal("short client secret was accepted")
	}
	secret = rand.Text() + "\x00" + rand.Text()
	if _, err := loadFrom(env, read); !errors.Is(err, ErrInvalid) {
		t.Fatal("client secret with control characters was accepted")
	}
}

func TestLoadDefaultsAndSecretsAreRedacted(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	env := map[string]string{
		EnvDatabaseURL:                "postgres://example.test/izena",
		EnvPublicURL:                  "https://izena.example.test",
		EnvEncryptionKeyFile:          "/secrets/key",
		EnvBootstrapAdminEmail:        "admin@example.test",
		EnvBootstrapAdminPasswordFile: "/secrets/password",
	}
	files := map[string][]byte{
		"/secrets/key":      []byte(key),
		"/secrets/password": []byte("correct horse battery staple\n"),
	}
	cfg, err := loadFrom(env, func(path string) ([]byte, error) {
		return files[path], nil
	})
	if err != nil {
		t.Fatalf("loadFrom() error = %v", err)
	}
	if cfg.HTTP.Addr != ":8080" || cfg.HTTP.ShutdownTimeout != 30*time.Second {
		t.Fatalf("unexpected HTTP defaults: %+v", cfg.HTTP)
	}
	if cfg.Telemetry != (TelemetryConfig{}) {
		t.Fatal("telemetry must require an explicit opt-in before exposing operational data")
	}
	if cfg.DatabaseURL() != env[EnvDatabaseURL] {
		t.Fatalf("database URL was not loaded")
	}
	encryptionKey, err := cfg.EncryptionMasterKey()
	if err != nil {
		t.Fatalf("EncryptionMasterKey() error = %v", err)
	}
	expectedKey, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil || encryptionKey != expectedKey {
		t.Fatalf("encryption key mismatch")
	}
	if got := string(cfg.BootstrapAdminPassword()); got != "correct horse battery staple" {
		t.Fatalf("bootstrap password mismatch: %q", got)
	}
	redacted := fmt.Sprintf("%v", cfg)
	for _, secret := range []string{env[EnvDatabaseURL], "correct horse battery staple", key} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("configuration string leaked %q: %s", secret, redacted)
		}
	}
	for _, format := range []string{"%+v", "%#v", "%s", "%q"} {
		formatted := fmt.Sprintf(format, cfg)
		for _, secret := range []string{env[EnvDatabaseURL], "correct horse battery staple", key} {
			if strings.Contains(formatted, secret) {
				t.Fatalf("configuration format %q leaked %q: %s", format, secret, formatted)
			}
		}
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.Contains(string(encoded), env[EnvDatabaseURL]) || strings.Contains(string(encoded), "correct horse battery staple") || strings.Contains(string(encoded), key) {
		t.Fatalf("configuration JSON leaked a secret: %s", encoded)
	}
}

func TestLoadRejectsRequiredAndUnsafeValues(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	base := map[string]string{
		EnvDatabaseURL:       "postgres://example.test/izena",
		EnvPublicURL:         "https://izena.example.test",
		EnvEncryptionKeyFile: "/secrets/key",
	}
	files := func(path string) ([]byte, error) {
		if path == "/secrets/key" {
			return []byte(key), nil
		}
		return nil, errors.New("missing")
	}
	tests := []struct {
		name   string
		mutate func(map[string]string)
		want   error
	}{
		{name: "missing database", mutate: func(values map[string]string) { delete(values, EnvDatabaseURL) }, want: ErrMissing},
		{name: "HTTP public URL in production", mutate: func(values map[string]string) { values[EnvPublicURL] = "http://izena.example.test" }, want: ErrInvalid},
		{name: "query in public URL", mutate: func(values map[string]string) { values[EnvPublicURL] = "https://izena.example.test/?x=1" }, want: ErrInvalid},
		{name: "path in public URL", mutate: func(values map[string]string) { values[EnvPublicURL] = "https://izena.example.test/izena" }, want: ErrInvalid},
		{name: "shutdown timeout below bound", mutate: func(values map[string]string) { values[EnvShutdownTimeout] = "1s" }, want: ErrInvalid},
		{name: "bad encryption key", mutate: func(values map[string]string) { values[EnvEncryptionKeyFile] = "/secrets/bad" }, want: ErrInvalid},
		{name: "single connection cannot run locked startup work", mutate: func(values map[string]string) { values[EnvDatabaseMaxConns] = "1"; values[EnvDatabaseMinConns] = "0" }, want: ErrInvalid},
		{name: "minimum connections above maximum", mutate: func(values map[string]string) { values[EnvDatabaseMinConns] = "21" }, want: ErrConflict},
		{name: "password maximum above bcrypt limit", mutate: func(values map[string]string) { values[EnvPasswordMaxLength] = "73" }, want: ErrInvalid},
		{name: "idle session above absolute timeout", mutate: func(values map[string]string) { values[EnvSessionIdleTimeout] = "13h" }, want: ErrConflict},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := make(map[string]string, len(base))
			for key, value := range base {
				values[key] = value
			}
			test.mutate(values)
			_, err := loadFrom(values, func(path string) ([]byte, error) {
				if path == "/secrets/bad" {
					return []byte("not-base64"), nil
				}
				return files(path)
			})
			if !errors.Is(err, test.want) {
				t.Fatalf("loadFrom() error = %v, want errors.Is(..., %v)", err, test.want)
			}
		})
	}
}

func TestLoadParsesDocumentedOverrides(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	env := map[string]string{
		EnvDatabaseURL:                     "postgres://example.test/izena",
		EnvPublicURL:                       "http://localhost:8080",
		EnvEncryptionKeyFile:               "/key",
		EnvDevMode:                         "true",
		EnvHTTPAddr:                        "127.0.0.1:9090",
		EnvShutdownTimeout:                 "45s",
		EnvHTTPReadHeaderTimeout:           "2s",
		EnvHTTPReadTimeout:                 "10s",
		EnvHTTPWriteTimeout:                "90s",
		EnvHTTPIdleTimeout:                 "30s",
		EnvMaxRequestBodyBytes:             "2097152",
		EnvDatabaseMaxConns:                "30",
		EnvDatabaseMinConns:                "5",
		EnvDatabaseConnMaxLifetime:         "1h",
		EnvDatabaseConnMaxIdleTime:         "10m",
		EnvDatabaseStartupTimeout:          "2m",
		EnvDatabaseQueryTimeout:            "15s",
		EnvSessionIdleTimeout:              "2h",
		EnvSessionAbsoluteTimeout:          "24h",
		EnvLoginStateTimeout:               "20m",
		EnvPasswordMinLength:               "16",
		EnvPasswordMaxLength:               "64",
		EnvBootstrapAdminEmail:             "operator@example.test",
		EnvBootstrapAdminPasswordFile:      "/password",
		EnvBootstrapAdminDisplayName:       "Operator",
		EnvBootstrapEnvironmentName:        "Operations",
		EnvUpstreamHTTPTimeout:             "20s",
		EnvDNSMutationTimeout:              "2m",
		EnvDNSHealthTimeout:                "30s",
		EnvUpstreamHTTPMaxIdleConns:        "40",
		EnvUpstreamHTTPMaxIdleConnsPerHost: "4",
		EnvLogLevel:                        "debug",
		EnvLogFormat:                       "text",
		EnvLogSource:                       "true",
		EnvTrustedProxyCIDRs:               "10.0.0.1/32,2001:db8::1/128",
		EnvOTELExporterOTLPProtocol:        "grpc",
		EnvOTELExporterOTLPEndpoint:        "https://otel.example.test:4317",
		EnvOTELTracesExporter:              "otlp",
		EnvOTELMetricsExporter:             "otlp,prometheus",
		EnvOTELExporterPrometheusHost:      "0.0.0.0",
		EnvOTELTracesSampler:               "parentbased_traceidratio",
		EnvOTELTracesSamplerArg:            "0.25",
	}
	cfg, err := loadFrom(env, func(string) ([]byte, error) { return []byte(key), nil })
	if err != nil {
		t.Fatalf("loadFrom() error = %v", err)
	}
	if !cfg.DevMode || cfg.PublicURL != env[EnvPublicURL] || cfg.HTTP.Addr != env[EnvHTTPAddr] {
		t.Fatalf("overrides were not loaded: %+v", cfg)
	}
	if len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[0].String() != "10.0.0.1/32" || cfg.TrustedProxies[1].String() != "2001:db8::1/128" {
		t.Fatal("trusted proxy configuration was not carried into the runtime")
	}
	if cfg.DNS.MutationTimeout != 2*time.Minute || cfg.DNS.HealthTimeout != 30*time.Second {
		t.Fatal("DNS timeouts did not load independently of the upstream request timeout")
	}
	if cfg.Database.MaxConns != 30 || cfg.Database.MinConns != 5 || cfg.Session.PasswordMinLength != 16 || cfg.UpstreamHTTP.MaxIdleConnsPerHost != 4 {
		t.Fatalf("numeric overrides were not loaded: %+v", cfg)
	}
	if !cfg.Logging.Source || cfg.Logging.Level != "debug" || cfg.Logging.Format != "text" {
		t.Fatalf("boolean/enum overrides were not loaded: %+v", cfg)
	}
	grpc := SignalConfig{Enabled: true, Protocol: "grpc"}
	prometheus := PrometheusConfig{Enabled: true, Address: "0.0.0.0:9464"}
	if cfg.Telemetry != (TelemetryConfig{Traces: grpc, Metrics: grpc, Prometheus: prometheus}) {
		t.Fatalf("telemetry overrides were not loaded: %+v", cfg.Telemetry)
	}
}

func TestLoadCanonicalizesPublicURLTrailingSlash(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg, err := loadFrom(map[string]string{
		EnvDatabaseURL:       "postgres://example.test/izena",
		EnvPublicURL:         "https://izena.example.test/",
		EnvEncryptionKeyFile: "/key",
	}, func(string) ([]byte, error) { return []byte(key), nil })
	if err != nil {
		t.Fatalf("loadFrom() error = %v", err)
	}
	if cfg.PublicURL != "https://izena.example.test" {
		t.Fatalf("PublicURL = %q, want canonical origin", cfg.PublicURL)
	}
}

func TestLoadRejectsPartialOrMalformedBootstrapPassword(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	base := map[string]string{
		EnvDatabaseURL:       "postgres://example.test/izena",
		EnvPublicURL:         "https://izena.example.test",
		EnvEncryptionKeyFile: "/key",
	}
	read := func(path string) ([]byte, error) {
		if path == "/key" {
			return []byte(key), nil
		}
		return nil, errors.New("missing")
	}
	tests := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{name: "email without password file", mutate: func(values map[string]string) { values[EnvBootstrapAdminEmail] = "admin@example.test" }},
		{name: "password file without email", mutate: func(values map[string]string) { values[EnvBootstrapAdminPasswordFile] = "/password" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := make(map[string]string, len(base))
			for key, value := range base {
				values[key] = value
			}
			test.mutate(values)
			_, err := loadFrom(values, read)
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("loadFrom() error = %v, want bootstrap conflict", err)
			}
		})
	}

	values := make(map[string]string, len(base))
	for key, value := range base {
		values[key] = value
	}
	values[EnvBootstrapAdminEmail] = "admin@example.test"
	values[EnvBootstrapAdminPasswordFile] = "/password"
	_, err := loadFrom(values, func(path string) ([]byte, error) {
		if path == "/key" {
			return []byte(key), nil
		}
		return []byte{0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4}, nil
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("loadFrom() error = %v, want invalid UTF-8 password", err)
	}
}

func TestLoadBootstrapPasswordRespectsUTF8ByteLimit(t *testing.T) {
	env := map[string]string{
		EnvDatabaseURL:                "postgres://example.test/izena",
		EnvPublicURL:                  "https://izena.example.test",
		EnvEncryptionKeyFile:          "/key",
		EnvBootstrapAdminEmail:        "admin@example.test",
		EnvBootstrapAdminPasswordFile: "/password",
	}
	for _, test := range []struct {
		name       string
		characters int
		wantErr    bool
	}{
		{name: "72 bytes", characters: 36},
		{name: "74 bytes", characters: 37, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := loadFrom(env, func(path string) ([]byte, error) {
				if path == "/key" {
					return []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), nil
				}
				return []byte(strings.Repeat("é", test.characters) + "\n"), nil
			})
			if test.wantErr {
				var configErr *Error
				if !errors.Is(err, ErrInvalid) || !errors.As(err, &configErr) || configErr.Key != EnvBootstrapAdminPasswordFile {
					t.Fatalf("loadFrom() error = %v, want invalid bootstrap password", err)
				}
			} else if err != nil {
				t.Fatalf("loadFrom() error = %v, want accepted password", err)
			}
		})
	}
}

func TestLoadSQLiteDatabaseURL(t *testing.T) {
	location := url.URL{Scheme: "file", Path: t.TempDir()}
	values := map[string]string{
		EnvDatabaseURL:       location.String(),
		EnvPublicURL:         "https://izena.example.test",
		EnvEncryptionKeyFile: "/secrets/key",
		EnvDatabaseMaxConns:  "1",
	}
	read := func(string) ([]byte, error) {
		return []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), nil
	}
	cfg, err := loadFrom(values, read)
	if err != nil || cfg.DatabaseURL() != location.String() {
		t.Fatalf("SQLite configuration failed: %v", err)
	}
	for _, invalid := range []string{"file:relative", "file://remote/path", "file:///tmp/izena?mode=memory", "file:///tmp/izena#comment"} {
		values[EnvDatabaseURL] = invalid
		if _, err := loadFrom(values, read); !errors.Is(err, ErrInvalid) {
			t.Errorf("database URL %q returned %v, want invalid configuration", invalid, err)
		}
	}
}

func TestProviderLimits(t *testing.T) {
	read := func(value string) (DNSConfig, error) {
		return loadDNS(func(key string) (string, bool) { return value, key == EnvDNSProviderLimits })
	}
	cfg, err := read(`{"*":{"rate":7,"burst":12},"https://dns.test":{"rate":2,"burst":8},"http://pdns_primary:8081":{"rate":1,"burst":1},"https://ns--prod.test":{"rate":1,"burst":1},"http://[fe80::1%25Local]:8081":{"rate":1,"burst":1}}`)
	if err != nil || cfg.ProviderLimits.For("https://dns.test", nil).Rate != 2 || cfg.ProviderLimits.For("https://other.test", nil).Rate != 7 {
		t.Fatalf("limits: %v %v", cfg.ProviderLimits, err)
	}
	for _, value := range []string{`null`, `{"http://test/path":{"rate":1,"burst":1}}`, `{"https://test:443":{"rate":1,"burst":1}}`, `{"*":{"rate":1}}`, `{"*":{"rate":0,"burst":1}}`, `{"*":{"rate":1,"burst":1,"unknown":2}}`} {
		if _, err := read(value); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
}
