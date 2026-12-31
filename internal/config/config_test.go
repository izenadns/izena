package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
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

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	write := func(name, value string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := make([]byte, secrets.MasterKeySize)
	rand.Read(key)
	encodedKey := base64.StdEncoding.EncodeToString(key)
	password := rand.Text()
	valid := map[string]string{
		EnvPublicURL:                  "https://Hub.example.test/",
		EnvDatabaseURL:                "postgres://svc:" + password + "@db.example.test/app?sslmode=verify-full",
		EnvEncryptionKeyFile:          write("key", encodedKey),
		EnvBootstrapAdminEmail:        "Dev@example.test",
		EnvBootstrapAdminPasswordFile: filepath.Base(write("password", password)),
	}
	checkRedaction := func(t *testing.T, cfg *Config, sensitive ...string) {
		t.Helper()
		encoded, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		diagnostics := string(encoded) + fmt.Sprintf("%v %+v %#v %s %q", cfg, *cfg, cfg, cfg, cfg)
		for _, secret := range sensitive {
			if strings.Contains(diagnostics, secret) {
				t.Fatal("configuration diagnostics exposed a secret or its location")
			}
		}
	}

	t.Run("defaults and redaction", func(t *testing.T) {
		cfg, err := loadFrom(valid, readSecretFile)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.PublicURL != "https://hub.example.test" || cfg.Bootstrap.AdminEmail != "dev@example.test" || cfg.Bootstrap.AdminDisplayName != "Dev" ||
			string(cfg.BootstrapAdminPassword()) != password || cfg.DatabaseURL() != valid[EnvDatabaseURL] {
			t.Fatal("unexpected configuration")
		}
		encryptionKey, err := cfg.EncryptionMasterKey()
		if err != nil {
			t.Fatalf("EncryptionMasterKey() error = %v", err)
		}
		expectedKey, err := secrets.NewMasterKey(key)
		if err != nil || encryptionKey != expectedKey {
			t.Fatalf("encryption key mismatch")
		}
		if cfg.AuditRetention != 90*24*time.Hour || cfg.HTTP != (HTTPConfig{
			Addr: ":8080", ShutdownTimeout: 30 * time.Second, ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxRequestBodyBytes: 1 << 20,
		}) || cfg.Database != (DatabaseConfig{
			MaxConns: 12, MinConns: 2, ConnMaxLifetime: 30 * time.Minute, ConnMaxIdleTime: 5 * time.Minute,
			StartupTimeout: time.Minute, QueryTimeout: 10 * time.Second,
		}) || cfg.Session != (SessionConfig{
			IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour, LoginStateTimeout: 10 * time.Minute,
			PasswordMinLength: 12, PasswordMaxLength: 72,
		}) || cfg.Logging != (LoggingConfig{Level: "info", Format: "json"}) || cfg.Telemetry != (TelemetryConfig{}) {
			t.Fatalf("unexpected server defaults: %v", cfg)
		}
		checkRedaction(t, cfg, password, encodedKey, valid[EnvDatabaseURL])
	})

	secret := strings.Repeat(rand.Text(), 4)
	t.Run("service account bootstrap", func(t *testing.T) {
		machine := maps.Clone(valid)
		delete(machine, EnvBootstrapAdminEmail)
		delete(machine, EnvBootstrapAdminPasswordFile)
		machine[EnvBootstrapServiceAccountName] = " Automation "
		machine[EnvBootstrapServiceAccountSecretFile] = write("client-secret", secret)
		service, err := loadFrom(machine, readSecretFile)
		if err != nil || service.Bootstrap.ServiceAccountName != "Automation" || len(service.BootstrapAdminPassword()) != 0 || string(service.BootstrapServiceAccountSecret()) != secret {
			t.Fatal("failed to read the bootstrap service account", err)
		}
		checkRedaction(t, service, secret, machine[EnvBootstrapServiceAccountSecretFile])
		machine[EnvBootstrapServiceAccountName] = strings.Repeat("ø", 128)
		if _, err := loadFrom(machine, readSecretFile); err != nil {
			t.Fatal("rejected a valid service-account name", err)
		}
		machine[EnvBootstrapServiceAccountName] += "x"
		if _, err := loadFrom(machine, readSecretFile); !errors.Is(err, ErrInvalid) {
			t.Fatal("overlong service-account name was accepted")
		}
		machine[EnvBootstrapServiceAccountName] = "Automation"
		for _, invalid := range []string{rand.Text(), strings.Repeat("x", 257), secret + "\t", secret + "\x00"} {
			machine[EnvBootstrapServiceAccountSecretFile] = write("invalid-secret", invalid)
			if _, err := loadFrom(machine, readSecretFile); !errors.Is(err, ErrInvalid) {
				t.Errorf("unexpected service account secret validation result: %v", err)
			}
		}
	})

	t.Run("invalid or conflicting values", func(t *testing.T) {
		for _, test := range []struct {
			key, value string
			want       error
		}{
			{EnvDatabaseURL, "", ErrMissing},
			{"PGHOSTADDR", "127.0.0.2", ErrConflict}, {"PGSERVICE", "other", ErrConflict},
			{EnvBootstrapServiceAccountName, "Automation", ErrConflict},
			{EnvBootstrapServiceAccountSecretFile, write("service-secret", secret), ErrConflict},
			{EnvPublicURL, "http://127.0.0.1:8080", ErrInvalid}, {EnvPublicURL, "https://user@host", ErrInvalid},
			{EnvPublicURL, "https://host/callback", ErrInvalid}, {EnvPublicURL, "https://host?bad", ErrInvalid},
			{EnvDatabaseURL, "postgres://user@host/app?options=-csearch_path%3Dother", ErrInvalid},
			{EnvDatabaseURL, "postgres://user@host/app?port=6543", ErrInvalid},
			{EnvDatabaseURL, "postgres://user@host:65536/app", ErrInvalid},
			{EnvDatabaseURL, "postgres://user@host/app?SEARCH_PATH=public", ErrInvalid},
			{EnvDatabaseURL, "postgres://user@host/app?SSLMode=verify-full", ErrInvalid},
			{EnvDatabaseURL, "postgres://user@host/app?ssl=true", ErrInvalid},
			{EnvDatabaseURL, valid[EnvDatabaseURL] + "&sslmode=require", ErrInvalid},
			{EnvDatabaseURL, valid[EnvDatabaseURL] + "&search_path=other", ErrInvalid},
			{EnvDatabaseURL, valid[EnvDatabaseURL] + "&pool_health_check_period=0", ErrInvalid},
			{EnvDatabaseURL, valid[EnvDatabaseURL] + "&pool_max_conns=12", ErrInvalid},
			{EnvDatabaseURL, valid[EnvDatabaseURL] + "&host=other", ErrInvalid},
			{EnvEncryptionKeyFile, write("invalid", rand.Text()), ErrInvalid},
			{EnvBootstrapEnvironmentName, strings.Repeat("ø", 201), ErrInvalid},
			{EnvBootstrapAdminPasswordFile, write("short", "abc"), ErrInvalid},
			{EnvBootstrapAdminPasswordFile, write("long", strings.Repeat("x", 73)), ErrInvalid},
			{EnvBootstrapAdminEmail, "Name <user@example.test>", ErrInvalid},
			{EnvAuditRetentionDays, "19", ErrInvalid}, {EnvAuditRetentionDays, "106752", ErrInvalid},
			{EnvShutdownTimeout, "0s", ErrInvalid}, {EnvOTELExporterPrometheusPort, "99999", ErrInvalid},
			{EnvHTTPAddr, "localhost:0", ErrInvalid}, {EnvHTTPWriteTimeout, "4s", ErrInvalid},
			{EnvDatabaseMaxConns, "1", ErrInvalid}, {EnvDatabaseMinConns, "13", ErrConflict},
			{EnvDatabaseStartupTimeout, "-1s", ErrInvalid}, {EnvDatabaseQueryTimeout, "1", ErrInvalid},
			{EnvSessionIdleTimeout, "13h", ErrConflict}, {EnvSessionAbsoluteTimeout, "744h", ErrInvalid},
			{EnvLoginStateTimeout, "0", ErrInvalid}, {EnvPasswordMinLength, "11", ErrInvalid},
			{EnvPasswordMaxLength, "73", ErrInvalid}, {EnvLogLevel, "verbose", ErrInvalid},
			{EnvLogFormat, "other", ErrInvalid}, {EnvLogSource, "sometimes", ErrInvalid},
			{EnvBootstrapAdminEmail, strings.Repeat("a", 244) + "@example.test", ErrInvalid},
			{EnvBootstrapAdminPasswordFile, write("control", rand.Text()+"\t"), ErrInvalid},
			{EnvBootstrapAdminPasswordFile, write("multibyte", strings.Repeat("ö", 37)), ErrInvalid},
			{EnvBootstrapAdminPasswordFile, write("malformed", password+"\xff"), ErrInvalid},
			{EnvOTELTracesExporter, "unknown", ErrInvalid},
		} {
			env := maps.Clone(valid)
			env[EnvOTELMetricsExporter] = "prometheus"
			if test.value == "" {
				delete(env, test.key)
			} else {
				env[test.key] = test.value
			}
			_, err := loadFrom(env, readSecretFile)
			var problem *Error
			if !errors.Is(err, test.want) || !errors.As(err, &problem) || problem.Key != test.key || strings.Contains(err.Error(), password) {
				t.Errorf("%s returned %v, want a safe %v diagnostic", test.key, err, test.want)
			}
		}
	})

	t.Run("PostgreSQL connection settings", func(t *testing.T) {
		for _, dsn := range []string{
			"postgres://example.test/app",
			"postgresql://app@db/app?sslmode=require&connect_timeout=5",
			"postgres://user@host/app?sslmode=disable",
			"postgres://user@host/app?sslmode=verify-full&sslrootcert=/certs/root+1.pem",
		} {
			env := maps.Clone(valid)
			env[EnvDatabaseURL] = dsn
			if loaded, err := loadFrom(env, readSecretFile); err != nil || loaded.DatabaseURL() != dsn {
				t.Errorf("PostgreSQL connection settings changed: %v", err)
			}
		}
	})

	t.Run("documented overrides", func(t *testing.T) {
		overrides := maps.Clone(valid)
		maps.Copy(overrides, map[string]string{
			EnvBootstrapEnvironmentName: "Operations",
			EnvHTTPReadHeaderTimeout:    "2s", EnvHTTPReadTimeout: "10s", EnvHTTPIdleTimeout: "30s", EnvShutdownTimeout: "45s",
			EnvDatabaseConnMaxLifetime: "1h", EnvDatabaseConnMaxIdleTime: "10m", EnvDatabaseStartupTimeout: "2m",
			EnvPasswordMinLength: "16", EnvPasswordMaxLength: "64",
			EnvOTELExporterOTLPProtocol: "grpc", EnvOTELExporterOTLPEndpoint: "https://otel.example.test:4317",
			EnvOTELTracesExporter: "otlp", EnvOTELMetricsExporter: "otlp,prometheus", EnvOTELExporterPrometheusHost: "0.0.0.0",
			EnvOTELTracesSampler: "parentbased_traceidratio", EnvOTELTracesSamplerArg: "0.25",
			EnvTrustedProxyCIDRs: "10.0.0.1/32, 2001:db8::1/128",
			EnvHTTPAddr:          "127.0.0.1:8082", EnvHTTPWriteTimeout: "15s", EnvMaxRequestBodyBytes: "8192",
			EnvDatabaseMinConns: "0", EnvDatabaseMaxConns: "2", EnvDatabaseQueryTimeout: "2s",
			EnvSessionIdleTimeout: "30m", EnvSessionAbsoluteTimeout: "45m", EnvLoginStateTimeout: "2m",
			EnvLogFormat: "text", EnvLogSource: "true", EnvLogLevel: "warn", EnvBootstrapAdminDisplayName: "Operator",
		})
		other, err := loadFrom(overrides, readSecretFile)
		if err != nil {
			t.Fatal(err)
		}
		if other.HTTP.ReadHeaderTimeout != 2*time.Second || other.HTTP.ReadTimeout != 10*time.Second ||
			other.HTTP.IdleTimeout != 30*time.Second || other.HTTP.ShutdownTimeout != 45*time.Second ||
			other.Database.ConnMaxLifetime != time.Hour || other.Database.ConnMaxIdleTime != 10*time.Minute ||
			other.Database.StartupTimeout != 2*time.Minute || other.Session.PasswordMinLength != 16 || other.Session.PasswordMaxLength != 64 ||
			other.HTTP.Addr != "127.0.0.1:8082" || other.HTTP.WriteTimeout != 15*time.Second ||
			other.HTTP.MaxRequestBodyBytes != 8192 || other.Database.MinConns != 0 || other.Database.MaxConns != 2 ||
			other.Database.QueryTimeout != 2*time.Second || other.Session.IdleTimeout != 30*time.Minute ||
			other.Session.AbsoluteTimeout != 45*time.Minute || other.Session.LoginStateTimeout != 2*time.Minute ||
			other.Bootstrap.EnvironmentName != "Operations" || other.Bootstrap.AdminDisplayName != "Operator" || other.Logging != (LoggingConfig{Level: "warn", Format: "text", Source: true}) {
			t.Fatalf("configured server settings: %v, %v", other, err)
		}
		if len(other.TrustedProxies) != 2 || other.TrustedProxies[0].String() != "10.0.0.1/32" || other.TrustedProxies[1].String() != "2001:db8::1/128" {
			t.Fatal("trusted proxy configuration was not carried into the runtime")
		}
		grpc := SignalConfig{Enabled: true, Protocol: "grpc"}
		prometheus := PrometheusConfig{Enabled: true, Address: "0.0.0.0:9464"}
		if other.Telemetry != (TelemetryConfig{Traces: grpc, Metrics: grpc, Prometheus: prometheus}) {
			t.Fatalf("telemetry overrides were not loaded: %+v", other.Telemetry)
		}
		for _, days := range []int{0, 20, 365} {
			overrides[EnvAuditRetentionDays] = fmt.Sprint(days)
			cfg, err := loadFrom(overrides, readSecretFile)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AuditRetention != time.Duration(days)*24*time.Hour {
				t.Errorf("audit retention = %v, want %d days", cfg.AuditRetention, days)
			}
		}
	})

	t.Run("administrator bootstrap and development origin", func(t *testing.T) {
		valid := maps.Clone(valid)
		valid[EnvBootstrapEnvironmentName] = strings.Repeat("ø", 200)
		valid[EnvBootstrapAdminPasswordFile] = write("boundary", strings.Repeat("ø", 36))
		if _, err := loadFrom(valid, readSecretFile); err != nil {
			t.Fatal("72-byte bootstrap password rejected", err)
		}
		delete(valid, EnvBootstrapAdminPasswordFile)
		if _, err := loadFrom(valid, readSecretFile); !errors.Is(err, ErrConflict) {
			t.Error("email without a password file was accepted")
		}
		valid[EnvBootstrapAdminPasswordFile] = "password"
		delete(valid, EnvBootstrapAdminEmail)
		if _, err := loadFrom(valid, readSecretFile); !errors.Is(err, ErrConflict) {
			t.Error("expected bootstrap conflict")
		}
		delete(valid, EnvBootstrapAdminPasswordFile)
		valid[EnvDevMode] = "true"
		valid[EnvPublicURL] = "http://127.0.0.1:5173"
		valid[EnvDatabaseURL] = "postgres://svc@127.0.0.1:6432/app?sslmode=disable"
		if cfg, err := loadFrom(valid, readSecretFile); err != nil || !cfg.DevMode || cfg.PublicURL != valid[EnvPublicURL] {
			t.Fatal("development origin was rejected", err)
		}
		valid[EnvPublicURL] = "http://public.example.test"
		if _, err := loadFrom(valid, readSecretFile); !errors.Is(err, ErrInvalid) {
			t.Error("expected invalid non-local HTTP origin")
		}
	})
}

func TestPublicOriginMatchesBrowser(t *testing.T) {
	for _, host := range []string{
		"münich.example.test", "[::ffff:7f00:1]", "[fe80::1%25lo]", "[localhost]",
		"127.1", "0127.0.0.1", "0x7f000001", "host:65536", "host:", "host:0",
	} {
		if _, err := publicOrigin("https://"+host, false); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted ambiguous public hostname %q", host)
		}
	}
	for input, want := range map[string]string{
		"https://xn--mnich-kva.example.test/": "https://xn--mnich-kva.example.test",
		"https://App.example.test:0443/":      "https://app.example.test",
		"https://app.example.test:08443":      "https://app.example.test:8443",
		"http://localhost:80":                 "http://localhost",
		"http://[0:0:0:0:0:0:0:1]:5173/":      "http://[::1]:5173",
	} {
		got, err := publicOrigin(input, true)
		if err != nil || got != want {
			t.Errorf("publicOrigin(%q) = %q, %v, want %q", input, got, err, want)
		}
	}
}
