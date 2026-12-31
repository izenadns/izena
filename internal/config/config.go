// Package config validates process inputs once, before any listeners open.
package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/secrets"
)

var (
	ErrMissing    = errors.New("missing configuration")
	ErrInvalid    = errors.New("invalid configuration")
	ErrUnreadable = errors.New("unreadable configuration")
	ErrConflict   = errors.New("conflicting configuration")
)

type Error struct {
	Key  string
	Kind error
}

func (e *Error) Error() string {
	return fmt.Sprintf("configuration %s: %s", e.Key, e.Kind)
}

func (e *Error) Unwrap() error {
	return e.Kind
}

type Secret = secrets.Secret

type Config struct {
	DevMode        bool           `json:"dev_mode"`
	PublicURL      string         `json:"public_url"`
	HTTP           HTTPConfig     `json:"http"`
	TrustedProxies []netip.Prefix `json:"trusted_proxies"`
	Database       DatabaseConfig `json:"database"`
	resourceConfig
	AuditRetention    time.Duration           `json:"audit_retention"`
	Session           SessionConfig           `json:"session"`
	Bootstrap         BootstrapConfig         `json:"bootstrap"`
	Logging           LoggingConfig           `json:"logging"`
	Telemetry         TelemetryConfig         `json:"telemetry"`
	IdentityProviders IdentityProvidersConfig `json:"identity_providers"`

	databaseURL                   string
	encryptionKey                 Secret
	bootstrapPassword             Secret
	bootstrapServiceAccountSecret Secret
}

func (c Config) String() string {
	value, err := json.Marshal(c)
	if err != nil {
		return "{}"
	}
	return string(value)
}

// Format keeps diagnostic formatting safe even for the %#v form, which would
// otherwise expose unexported secret-bearing fields of the struct.
func (c Config) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, c.String())
}

func (c Config) DatabaseURL() string {
	return c.databaseURL
}

func (c Config) EncryptionMasterKey() (secrets.MasterKey, error) {
	key := c.encryptionKey.Bytes()
	defer clear(key)
	return secrets.NewMasterKey(key)
}

func (c Config) BootstrapAdminPassword() []byte {
	return c.bootstrapPassword.Bytes()
}

func (c Config) BootstrapServiceAccountSecret() []byte {
	return c.bootstrapServiceAccountSecret.Bytes()
}

type HTTPConfig struct {
	Addr                string        `json:"addr"`
	ShutdownTimeout     time.Duration `json:"shutdown_timeout"`
	ReadHeaderTimeout   time.Duration `json:"read_header_timeout"`
	ReadTimeout         time.Duration `json:"read_timeout"`
	WriteTimeout        time.Duration `json:"write_timeout"`
	IdleTimeout         time.Duration `json:"idle_timeout"`
	MaxRequestBodyBytes int64         `json:"max_request_body_bytes"`
}

type DatabaseConfig struct {
	MaxConns        int           `json:"max_conns"`
	MinConns        int           `json:"min_conns"`
	ConnMaxLifetime time.Duration `json:"conn_max_lifetime"`
	ConnMaxIdleTime time.Duration `json:"conn_max_idle_time"`
	StartupTimeout  time.Duration `json:"startup_timeout"`
	QueryTimeout    time.Duration `json:"query_timeout"`
}

type SessionConfig struct {
	IdleTimeout       time.Duration `json:"idle_timeout"`
	AbsoluteTimeout   time.Duration `json:"absolute_timeout"`
	LoginStateTimeout time.Duration `json:"login_state_timeout"`
	PasswordMinLength int           `json:"password_min_length"`
	PasswordMaxLength int           `json:"password_max_length"`
}

type BootstrapConfig struct {
	AdminEmail               string `json:"admin_email"`
	AdminDisplayName         string `json:"admin_display_name"`
	EnvironmentName          string `json:"environment_name"`
	ServiceAccountName       string `json:"service_account_name"`
	ServiceAccountSecretFile string `json:"-"`
}

type LoggingConfig struct {
	Level  string `json:"level"`
	Format string `json:"format"`
	Source bool   `json:"source"`
}

type lookupEnv func(string) (string, bool)
type readFile func(string) ([]byte, error)

const (
	maxSecretFileBytes    = 4096
	maxTelemetryFileBytes = 1 << 20
)

var errSecretFileTooLarge = errors.New("secret file is too large")

func Load() (*Config, error) {
	return load(os.LookupEnv, readSecretFile)
}

func load(get lookupEnv, read readFile) (*Config, error) {
	devMode, err := boolean(get, EnvDevMode, false)
	if err != nil {
		return nil, err
	}
	databaseURL, err := required(get, EnvDatabaseURL)
	if err != nil {
		return nil, err
	}
	databaseLocation, err := connection.ParseURL(databaseURL)
	if err != nil {
		return nil, configError(EnvDatabaseURL, ErrInvalid)
	}
	if databaseLocation.Engine == connection.PostgreSQL {
		// The native and application drivers resolve alternate endpoints
		// differently. A single installation must share one database.
		for _, key := range []string{"PGHOSTADDR", "PGSERVICE"} {
			if value, _ := get(key); value != "" {
				return nil, configError(key, ErrConflict)
			}
		}
		if port := databaseLocation.PostgresURL.Port(); port != "" && !validPort(port) {
			return nil, configError(EnvDatabaseURL, ErrInvalid)
		}
	}
	publicURL, err := required(get, EnvPublicURL)
	if err != nil {
		return nil, err
	}
	publicURL, err = publicOrigin(publicURL, devMode)
	if err != nil {
		return nil, err
	}
	encryptionKeyFile, err := required(get, EnvEncryptionKeyFile)
	if err != nil {
		return nil, err
	}
	encryptionKey, err := readEncryptionKey(encryptionKeyFile, read)
	if err != nil {
		return nil, err
	}

	httpConfig, err := loadHTTP(get)
	if err != nil {
		return nil, err
	}
	trustedProxies, err := loadTrustedProxies(get)
	if err != nil {
		return nil, err
	}
	database, err := loadDatabase(get, databaseLocation.Engine)
	if err != nil {
		return nil, err
	}
	var resources resourceConfig
	if loadResources != nil {
		resources, err = loadResources(get)
		if err != nil {
			return nil, err
		}
	}
	// Keep the full 20-day dashboard window. Zero disables expiration.
	auditDays, err := integer(get, EnvAuditRetentionDays, 90, 0, math.MaxInt64/int64(24*time.Hour))
	if err != nil || auditDays != 0 && auditDays < 20 {
		return nil, configError(EnvAuditRetentionDays, ErrInvalid)
	}
	sessionConfig, err := loadSession(get)
	if err != nil {
		return nil, err
	}
	bootstrapConfig, bootstrapPassword, err := loadBootstrap(get, read, sessionConfig.PasswordMinLength, sessionConfig.PasswordMaxLength)
	if err != nil {
		return nil, err
	}
	bootstrapMachineSecret := Secret{}
	if bootstrapConfig.ServiceAccountSecretFile != "" {
		bootstrapMachineSecret, err = readCredential(bootstrapConfig.ServiceAccountSecretFile, EnvBootstrapServiceAccountSecretFile, read, 32, 256)
		if err != nil {
			return nil, err
		}
	}
	loggingConfig, err := loadLogging(get)
	if err != nil {
		return nil, err
	}
	telemetryConfig, err := loadTelemetry(get, read)
	if err != nil {
		return nil, err
	}
	identityProviders, err := loadIdentityProviders(get, read, devMode)
	if err != nil {
		return nil, err
	}

	if database.MinConns > database.MaxConns {
		return nil, configError(EnvDatabaseMinConns, ErrConflict)
	}
	if sessionConfig.IdleTimeout > sessionConfig.AbsoluteTimeout {
		return nil, configError(EnvSessionIdleTimeout, ErrConflict)
	}
	return &Config{
		DevMode:                       devMode,
		PublicURL:                     publicURL,
		HTTP:                          httpConfig,
		TrustedProxies:                trustedProxies,
		Database:                      database,
		resourceConfig:                resources,
		AuditRetention:                time.Duration(auditDays) * 24 * time.Hour,
		Session:                       sessionConfig,
		Bootstrap:                     bootstrapConfig,
		Logging:                       loggingConfig,
		Telemetry:                     telemetryConfig,
		IdentityProviders:             identityProviders,
		databaseURL:                   databaseURL,
		encryptionKey:                 encryptionKey,
		bootstrapPassword:             bootstrapPassword,
		bootstrapServiceAccountSecret: bootstrapMachineSecret,
	}, nil
}

func loadHTTP(get lookupEnv) (HTTPConfig, error) {
	addr, err := optional(get, EnvHTTPAddr, ":8080")
	if err != nil {
		return HTTPConfig{}, err
	}
	if _, port, err := net.SplitHostPort(addr); err != nil || !validPort(port) {
		return HTTPConfig{}, configError(EnvHTTPAddr, ErrInvalid)
	}
	shutdown, err := duration(get, EnvShutdownTimeout, 30*time.Second, 5*time.Second, 5*time.Minute)
	if err != nil {
		return HTTPConfig{}, err
	}
	readHeader, err := duration(get, EnvHTTPReadHeaderTimeout, 5*time.Second, time.Second, 30*time.Second)
	if err != nil {
		return HTTPConfig{}, err
	}
	readTimeout, err := duration(get, EnvHTTPReadTimeout, 30*time.Second, 5*time.Second, 5*time.Minute)
	if err != nil {
		return HTTPConfig{}, err
	}
	writeTimeout, err := duration(get, EnvHTTPWriteTimeout, 60*time.Second, 5*time.Second, 10*time.Minute)
	if err != nil {
		return HTTPConfig{}, err
	}
	idleTimeout, err := duration(get, EnvHTTPIdleTimeout, 120*time.Second, 15*time.Second, 10*time.Minute)
	if err != nil {
		return HTTPConfig{}, err
	}
	maxBody, err := integer(get, EnvMaxRequestBodyBytes, 1<<20, 1, 16<<20)
	if err != nil {
		return HTTPConfig{}, err
	}
	return HTTPConfig{Addr: addr, ShutdownTimeout: shutdown, ReadHeaderTimeout: readHeader, ReadTimeout: readTimeout, WriteTimeout: writeTimeout, IdleTimeout: idleTimeout, MaxRequestBodyBytes: maxBody}, nil
}

func loadDatabase(get lookupEnv, engine connection.Engine) (DatabaseConfig, error) {
	startup, err := duration(get, EnvDatabaseStartupTimeout, 60*time.Second, time.Second, 10*time.Minute)
	if err != nil {
		return DatabaseConfig{}, err
	}
	query, err := duration(get, EnvDatabaseQueryTimeout, 10*time.Second, time.Second, 10*time.Minute)
	if err != nil {
		return DatabaseConfig{}, err
	}
	settings := DatabaseConfig{StartupTimeout: startup, QueryTimeout: query}
	if engine != connection.PostgreSQL {
		return settings, nil
	}
	maxConns, err := integer(get, EnvDatabaseMaxConns, 12, 2, 1000)
	if err != nil {
		return DatabaseConfig{}, err
	}
	minConns, err := integer(get, EnvDatabaseMinConns, 2, 0, 1000)
	if err != nil {
		return DatabaseConfig{}, err
	}
	lifetime, err := duration(get, EnvDatabaseConnMaxLifetime, 30*time.Minute, time.Second, 24*time.Hour)
	if err != nil {
		return DatabaseConfig{}, err
	}
	idleTime, err := duration(get, EnvDatabaseConnMaxIdleTime, 5*time.Minute, time.Second, 24*time.Hour)
	if err != nil {
		return DatabaseConfig{}, err
	}
	settings.MaxConns, settings.MinConns = int(maxConns), int(minConns)
	settings.ConnMaxLifetime, settings.ConnMaxIdleTime = lifetime, idleTime
	return settings, nil
}

func loadSession(get lookupEnv) (SessionConfig, error) {
	idle, err := duration(get, EnvSessionIdleTimeout, time.Hour, time.Second, 7*24*time.Hour)
	if err != nil {
		return SessionConfig{}, err
	}
	absolute, err := duration(get, EnvSessionAbsoluteTimeout, 12*time.Hour, time.Second, 30*24*time.Hour)
	if err != nil {
		return SessionConfig{}, err
	}
	loginState, err := duration(get, EnvLoginStateTimeout, 10*time.Minute, time.Second, 24*time.Hour)
	if err != nil {
		return SessionConfig{}, err
	}
	passwordMin, err := integer(get, EnvPasswordMinLength, 12, 12, 64)
	if err != nil {
		return SessionConfig{}, err
	}
	// Dex's bcrypt storage accepts at most 72 bytes. Password input also applies
	// that byte limit independently of this configurable character bound.
	passwordMax, err := integer(get, EnvPasswordMaxLength, 72, 12, 72)
	if err != nil {
		return SessionConfig{}, err
	}
	if passwordMin > passwordMax {
		return SessionConfig{}, configError(EnvPasswordMinLength, ErrConflict)
	}
	return SessionConfig{IdleTimeout: idle, AbsoluteTimeout: absolute, LoginStateTimeout: loginState, PasswordMinLength: int(passwordMin), PasswordMaxLength: int(passwordMax)}, nil
}

func loadBootstrap(get lookupEnv, read readFile, passwordMin, passwordMax int) (BootstrapConfig, Secret, error) {
	email, err := optional(get, EnvBootstrapAdminEmail, "")
	if err != nil {
		return BootstrapConfig{}, Secret{}, err
	}
	if email != "" {
		parsed, parseErr := mail.ParseAddress(email)
		if parseErr != nil || parsed.Address != email || len(email) > 254 {
			return BootstrapConfig{}, Secret{}, configError(EnvBootstrapAdminEmail, ErrInvalid)
		}
	}
	displayName, err := optional(get, EnvBootstrapAdminDisplayName, "")
	if err != nil {
		return BootstrapConfig{}, Secret{}, err
	}
	if displayName == "" && email != "" {
		displayName, _, _ = strings.Cut(email, "@")
	}
	passwordFile, err := optional(get, EnvBootstrapAdminPasswordFile, "")
	if err != nil {
		return BootstrapConfig{}, Secret{}, err
	}
	if (email == "") != (passwordFile == "") {
		return BootstrapConfig{}, Secret{}, configError(EnvBootstrapAdminEmail, ErrConflict)
	}
	password := Secret{}
	if passwordFile != "" {
		password, err = readCredential(passwordFile, EnvBootstrapAdminPasswordFile, read, passwordMin, passwordMax)
		if err != nil {
			return BootstrapConfig{}, Secret{}, err
		}
	}
	environmentName, err := optional(get, EnvBootstrapEnvironmentName, "Default")
	if err != nil {
		return BootstrapConfig{}, Secret{}, err
	}
	if environmentName == "" || !utf8.ValidString(environmentName) || utf8.RuneCountInString(environmentName) > 200 {
		return BootstrapConfig{}, Secret{}, configError(EnvBootstrapEnvironmentName, ErrInvalid)
	}
	accountName, err := optional(get, EnvBootstrapServiceAccountName, "")
	if err != nil {
		return BootstrapConfig{}, Secret{}, err
	}
	accountName = strings.TrimSpace(accountName)
	if utf8.RuneCountInString(accountName) > 128 || !utf8.ValidString(accountName) || strings.IndexFunc(accountName, unicode.IsControl) >= 0 {
		return BootstrapConfig{}, Secret{}, configError(EnvBootstrapServiceAccountName, ErrInvalid)
	}
	accountSecretFile, err := optional(get, EnvBootstrapServiceAccountSecretFile, "")
	if err != nil {
		return BootstrapConfig{}, Secret{}, err
	}
	if accountName == "" && accountSecretFile != "" {
		return BootstrapConfig{}, Secret{}, configError(EnvBootstrapServiceAccountSecretFile, ErrConflict)
	}
	if accountName != "" && accountSecretFile == "" {
		return BootstrapConfig{}, Secret{}, configError(EnvBootstrapServiceAccountName, ErrConflict)
	}
	return BootstrapConfig{AdminEmail: strings.ToLower(email), AdminDisplayName: displayName, EnvironmentName: environmentName, ServiceAccountName: accountName, ServiceAccountSecretFile: accountSecretFile}, password, nil
}

func loadLogging(get lookupEnv) (LoggingConfig, error) {
	level, err := optional(get, EnvLogLevel, "info")
	if err != nil {
		return LoggingConfig{}, err
	}
	if level != "debug" && level != "info" && level != "warn" && level != "error" {
		return LoggingConfig{}, configError(EnvLogLevel, ErrInvalid)
	}
	format, err := optional(get, EnvLogFormat, "json")
	if err != nil {
		return LoggingConfig{}, err
	}
	if format != "json" && format != "text" {
		return LoggingConfig{}, configError(EnvLogFormat, ErrInvalid)
	}
	source, err := boolean(get, EnvLogSource, false)
	if err != nil {
		return LoggingConfig{}, err
	}
	return LoggingConfig{Level: level, Format: format, Source: source}, nil
}

func required(get lookupEnv, key string) (string, error) {
	value, ok := get(key)
	if !ok || strings.TrimSpace(value) == "" {
		return "", configError(key, ErrMissing)
	}
	return value, nil
}

func optional(get lookupEnv, key, fallback string) (string, error) {
	value, ok := get(key)
	if !ok {
		return fallback, nil
	}
	if strings.TrimSpace(value) == "" {
		return "", configError(key, ErrInvalid)
	}
	return value, nil
}

func boolean(get lookupEnv, key string, fallback bool) (bool, error) {
	value, ok := get(key)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, configError(key, ErrInvalid)
	}
	return parsed, nil
}

func integer(get lookupEnv, key string, fallback, min, max int64) (int64, error) {
	value, ok := get(key)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < min || parsed > max {
		return 0, configError(key, ErrInvalid)
	}
	return parsed, nil
}

func duration(get lookupEnv, key string, fallback, min, max time.Duration) (time.Duration, error) {
	value, ok := get(key)
	if !ok {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < min || parsed > max {
		return 0, configError(key, ErrInvalid)
	}
	return parsed, nil
}

func readEncryptionKey(path string, read readFile) (Secret, error) {
	data, err := read(path)
	if err != nil {
		if errors.Is(err, errSecretFileTooLarge) {
			return Secret{}, configError(EnvEncryptionKeyFile, ErrInvalid)
		}
		return Secret{}, configError(EnvEncryptionKeyFile, ErrUnreadable)
	}
	if len(data) > maxSecretFileBytes {
		return Secret{}, configError(EnvEncryptionKeyFile, ErrInvalid)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(decoded) != 32 {
		return Secret{}, configError(EnvEncryptionKeyFile, ErrInvalid)
	}
	defer clear(decoded)
	return secrets.NewSecret(decoded), nil
}

func readCredential(path, key string, read readFile, min, max int) (Secret, error) {
	data, err := read(path)
	if err != nil {
		if errors.Is(err, errSecretFileTooLarge) {
			return Secret{}, configError(key, ErrInvalid)
		}
		return Secret{}, configError(key, ErrUnreadable)
	}
	if len(data) > maxSecretFileBytes {
		return Secret{}, configError(key, ErrInvalid)
	}
	data = bytes.TrimRight(data, "\r\n")
	if key == EnvBootstrapAdminPasswordFile && len(data) > 72 {
		return Secret{}, configError(key, ErrInvalid)
	}
	if bytes.ContainsFunc(data, unicode.IsControl) {
		return Secret{}, configError(key, ErrInvalid)
	}
	if !utf8.Valid(data) {
		return Secret{}, configError(key, ErrInvalid)
	}
	length := utf8.RuneCount(data)
	if length < min || length > max {
		return Secret{}, configError(key, ErrInvalid)
	}
	return secrets.NewSecret(data), nil
}

func readSecretFile(path string) ([]byte, error) {
	// #nosec G304 -- the path is explicitly supplied by the operator and the
	// contents are bounded before use as a secret.
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxTelemetryFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTelemetryFileBytes {
		return nil, errSecretFileTooLarge
	}
	return data, nil
}

func validPort(raw string) bool {
	port, err := strconv.ParseUint(raw, 10, 16)
	return err == nil && port != 0
}

func publicOrigin(value string, dev bool) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" ||
		strings.Contains(value, "#") || u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		strings.HasSuffix(u.Host, ":") || (u.Port() != "" && !validPort(u.Port())) {
		return "", configError(EnvPublicURL, ErrInvalid)
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if ip.Is4In6() || ip.Zone() != "" || strings.HasPrefix(u.Host, "[") != ip.Is6() ||
		!ip.IsValid() && !publicHostname(u.Hostname()) {
		return "", configError(EnvPublicURL, ErrInvalid)
	}
	localHTTP := dev && u.Scheme == "http" && (ip.IsLoopback() || strings.EqualFold(u.Hostname(), "localhost"))
	if u.Scheme != "https" && !localHTTP {
		return "", configError(EnvPublicURL, ErrInvalid)
	}
	// Use the browser's spelling for the OIDC issuer, callback and Origin
	// comparison, including compressed IPv6 and canonical decimal ports.
	host := strings.ToLower(u.Hostname())
	if ip.Is6() {
		host = "[" + ip.String() + "]"
	}
	port := strings.TrimLeft(u.Port(), "0")
	defaultPort := u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80"
	if port != "" && !defaultPort {
		host += ":" + port
	}
	u.Path, u.Host = "", host
	return u.String(), nil
}

// Use the ASCII spelling of international names. Browsers interpret a final
// numeric label as an IPv4 address, including abbreviated and hex spellings.
// Only canonical IPv4 literals parsed by netip above are unambiguous.
func publicHostname(host string) bool {
	for _, r := range host {
		if r > unicode.MaxASCII || r == '%' {
			return false
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	last := host[strings.LastIndexByte(host, '.')+1:]
	return strings.Trim(last, "0123456789") != "" &&
		(!strings.HasPrefix(last, "0x") || strings.Trim(last[2:], "0123456789abcdef") != "")
}

func configError(key string, kind error) error {
	return &Error{Key: key, Kind: kind}
}
