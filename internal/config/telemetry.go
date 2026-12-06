package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TelemetryConfig selects how Izena exports telemetry through the standard
// OpenTelemetry variables. OTEL_TRACES_EXPORTER, OTEL_METRICS_EXPORTER and
// OTEL_LOGS_EXPORTER default to none; otlp requires OTEL_EXPORTER_OTLP_ENDPOINT,
// and prometheus serves metrics on the OTEL_EXPORTER_PROMETHEUS_* listener. As in
// the specification, empty values count as unset and enumerations are
// case-insensitive. The SDK reads the remaining OTEL_* variables itself.
type TelemetryConfig struct {
	Traces     SignalConfig     `json:"traces"`
	Metrics    SignalConfig     `json:"metrics"`
	Logs       SignalConfig     `json:"logs"`
	Prometheus PrometheusConfig `json:"prometheus"`
}

const defaultOTLPTimeout = 10 * time.Second

// SignalConfig enables OTLP export for one signal and holds its validated HTTP
// timeout and TLS material without exposing private keys in serialized forms.
type SignalConfig struct {
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol,omitempty"`

	timeout time.Duration
	roots   *x509.CertPool
	client  *tls.Certificate
}

func (s SignalConfig) String() string {
	value, err := json.Marshal(s)
	if err != nil {
		return "{}"
	}
	return string(value)
}

func (s SignalConfig) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, s.String())
}

// Timeout returns the signal's OTLP export timeout, defaulting to 10s.
func (s SignalConfig) Timeout() time.Duration {
	if s.timeout <= 0 {
		return defaultOTLPTimeout
	}
	return s.timeout
}

// Each transport owns its settings. The validated key and certificate
// material are immutable after loading.
func (s SignalConfig) TLSConfig() *tls.Config {
	if s.roots == nil && s.client == nil {
		return nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.roots != nil {
		cfg.RootCAs = s.roots.Clone()
	}
	if s.client != nil {
		cfg.Certificates = []tls.Certificate{*s.client}
	}
	return cfg
}

// PrometheusConfig enables the Prometheus exposition on its own listener.
type PrometheusConfig struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address,omitempty"`
}

var traceSamplers = map[string]bool{
	"always_on":                false,
	"always_off":               false,
	"traceidratio":             true,
	"parentbased_always_on":    false,
	"parentbased_always_off":   false,
	"parentbased_traceidratio": true,
}

func loadTelemetry(get lookupEnv, read readFile) (TelemetryConfig, error) {
	disabled, _, err := sdkBool(get, EnvOTELSDKDisabled)
	if err != nil || disabled {
		return TelemetryConfig{}, err
	}
	traces, err := exporters(get, EnvOTELTracesExporter, "otlp")
	if err != nil {
		return TelemetryConfig{}, err
	}
	metrics, err := exporters(get, EnvOTELMetricsExporter, "otlp", "prometheus")
	if err != nil {
		return TelemetryConfig{}, err
	}
	logs, err := exporters(get, EnvOTELLogsExporter, "otlp")
	if err != nil {
		return TelemetryConfig{}, err
	}
	var sharedScheme string
	if traces["otlp"] || metrics["otlp"] || logs["otlp"] {
		sharedScheme, err = otlpEndpointScheme(get, EnvOTELExporterOTLPEndpoint)
		if err != nil {
			return TelemetryConfig{}, err
		}
		if sharedScheme == "" {
			return TelemetryConfig{}, configError(EnvOTELExporterOTLPEndpoint, ErrMissing)
		}
	}
	var cfg TelemetryConfig
	if cfg.Traces, err = otlpSignal(get, read, traces["otlp"], sharedScheme, otlpTracesPrefix); err != nil {
		return TelemetryConfig{}, err
	}
	if cfg.Metrics, err = otlpSignal(get, read, metrics["otlp"], sharedScheme, otlpMetricsPrefix); err != nil {
		return TelemetryConfig{}, err
	}
	if cfg.Logs, err = otlpSignal(get, read, logs["otlp"], sharedScheme, otlpLogsPrefix); err != nil {
		return TelemetryConfig{}, err
	}
	if cfg.Traces.Enabled {
		if err := validateTraceSampler(get); err != nil {
			return TelemetryConfig{}, err
		}
		if err := validateBatchProcessor(get, EnvOTELBSPScheduleDelay, EnvOTELBSPExportTimeout, EnvOTELBSPMaxQueueSize, EnvOTELBSPMaxExportBatchSize); err != nil {
			return TelemetryConfig{}, err
		}
	}
	if cfg.Metrics.Enabled {
		if _, _, err := sdkPositiveMilliseconds(get, EnvOTELMetricExportInterval); err != nil {
			return TelemetryConfig{}, err
		}
	}
	if cfg.Logs.Enabled {
		if err := validateBatchProcessor(get, EnvOTELBLRPScheduleDelay, EnvOTELBLRPExportTimeout, EnvOTELBLRPMaxQueueSize, EnvOTELBLRPMaxExportBatchSize); err != nil {
			return TelemetryConfig{}, err
		}
	}
	if metrics["prometheus"] {
		if cfg.Prometheus, err = loadPrometheus(get); err != nil {
			return TelemetryConfig{}, err
		}
	}
	return cfg, nil
}

// exporters reads a comma-separated OTEL_*_EXPORTER list of supported
// exporters, or none alone.
func exporters(get lookupEnv, key string, supported ...string) (map[string]bool, error) {
	value, ok := otelValue(get, key)
	if !ok {
		return nil, nil
	}
	selected := map[string]bool{}
	for _, name := range strings.Split(strings.ToLower(value), ",") {
		name = strings.TrimSpace(name)
		if name != "none" && !slices.Contains(supported, name) {
			return nil, configError(key, ErrInvalid)
		}
		selected[name] = true
	}
	if selected["none"] && len(selected) > 1 {
		return nil, configError(key, ErrInvalid)
	}
	return selected, nil
}

func otlpSignal(get lookupEnv, read readFile, enabled bool, sharedScheme, prefix string) (SignalConfig, error) {
	if !enabled {
		return SignalConfig{}, nil
	}
	scheme, err := otlpEndpointScheme(get, prefix+"ENDPOINT")
	if err != nil {
		return SignalConfig{}, err
	}
	if scheme == "" {
		scheme = sharedScheme
	}
	plaintext := scheme == "http"
	protocol, protocolSource := "http/protobuf", ""
	for _, key := range []string{EnvOTELExporterOTLPProtocol, prefix + "PROTOCOL"} {
		if value, ok := otelValue(get, key); ok {
			protocol, protocolSource = strings.ToLower(value), key
		}
	}
	if protocol != "grpc" && protocol != "http/protobuf" {
		return SignalConfig{}, configError(protocolSource, ErrInvalid)
	}
	insecure, insecureSource := false, ""
	for _, key := range []string{EnvOTELExporterOTLPInsecure, prefix + "INSECURE"} {
		parsed, ok, err := sdkBool(get, key)
		if err != nil {
			return SignalConfig{}, err
		}
		if ok {
			insecure, insecureSource = parsed, key
		}
	}
	if insecureSource != "" && insecure != plaintext {
		return SignalConfig{}, configError(insecureSource, ErrConflict)
	}
	var timeout time.Duration
	for _, key := range []string{EnvOTELExporterOTLPTimeout, prefix + "TIMEOUT"} {
		parsed, ok, err := sdkPositiveMilliseconds(get, key)
		if err != nil {
			return SignalConfig{}, err
		}
		if ok {
			timeout = parsed
		}
	}
	roots, err := loadOTLPCertificate(get, read, prefix, plaintext)
	if err != nil {
		return SignalConfig{}, err
	}
	client, err := loadOTLPClientKeyPair(get, read, prefix, plaintext)
	if err != nil {
		return SignalConfig{}, err
	}
	return SignalConfig{Enabled: true, Protocol: protocol, timeout: timeout, roots: roots, client: client}, nil
}

func loadOTLPCertificate(get lookupEnv, read readFile, prefix string, plaintext bool) (*x509.CertPool, error) {
	certPath, certKey := "", ""
	for _, key := range []string{EnvOTELExporterOTLPCertificate, prefix + "CERTIFICATE"} {
		value, ok, err := sdkValue(get, key)
		if err != nil {
			return nil, err
		}
		if ok {
			certPath, certKey = value, key
		}
	}
	if certPath == "" {
		return nil, nil
	}
	if plaintext {
		return nil, configError(certKey, ErrConflict)
	}
	pemBytes, err := readOTLPFile(certPath, certKey, read)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, configError(certKey, ErrInvalid)
	}
	return pool, nil
}

func loadOTLPClientKeyPair(get lookupEnv, read readFile, prefix string, plaintext bool) (*tls.Certificate, error) {
	certPath, keyPath := "", ""
	certSource, keySource := "", ""
	for _, pair := range [][2]string{
		{EnvOTELExporterOTLPClientCertificate, EnvOTELExporterOTLPClientKey},
		{prefix + "CLIENT_CERTIFICATE", prefix + "CLIENT_KEY"},
	} {
		cPath, cOK, err := sdkValue(get, pair[0])
		if err != nil {
			return nil, err
		}
		kPath, kOK, err := sdkValue(get, pair[1])
		if err != nil {
			return nil, err
		}
		if cOK != kOK {
			if cOK {
				return nil, configError(pair[0], ErrConflict)
			}
			return nil, configError(pair[1], ErrConflict)
		}
		if cOK {
			certPath, keyPath = cPath, kPath
			certSource, keySource = pair[0], pair[1]
		}
	}
	if certPath == "" {
		return nil, nil
	}
	if plaintext {
		return nil, configError(certSource, ErrConflict)
	}
	certPEM, err := readOTLPFile(certPath, certSource, read)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readOTLPFile(keyPath, keySource, read)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)
	client, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, configError(certSource, ErrInvalid)
	}
	return &client, nil
}

func readOTLPFile(path, key string, read readFile) ([]byte, error) {
	if read == nil {
		return nil, configError(key, ErrUnreadable)
	}
	data, err := read(path)
	if err != nil {
		if errors.Is(err, errSecretFileTooLarge) {
			return nil, configError(key, ErrInvalid)
		}
		return nil, configError(key, ErrUnreadable)
	}
	if len(data) == 0 || len(data) > maxTelemetryFileBytes {
		return nil, configError(key, ErrInvalid)
	}
	return data, nil
}

// loadPrometheus reads the exposition listener. Its defaults follow the
// specification: localhost and port 9464.
func loadPrometheus(get lookupEnv) (PrometheusConfig, error) {
	host := "localhost"
	if value, ok := otelValue(get, EnvOTELExporterPrometheusHost); ok {
		host = value
	}
	port := "9464"
	if value, ok := otelValue(get, EnvOTELExporterPrometheusPort); ok {
		parsed, valid := telemetryPort(value)
		if !valid {
			return PrometheusConfig{}, configError(EnvOTELExporterPrometheusPort, ErrInvalid)
		}
		port = strconv.FormatUint(parsed, 10)
	}
	address := net.JoinHostPort(host, port)
	if u, err := url.Parse("http://" + address); err != nil || u.Host != address || u.Hostname() != host {
		return PrometheusConfig{}, configError(EnvOTELExporterPrometheusHost, ErrInvalid)
	}
	return PrometheusConfig{Enabled: true, Address: address}, nil
}

// validateBatchProcessor rejects the trace and log batch values that the SDK
// passes straight to make and time.NewTimer. Zero and negative sizes panic,
// and a non-positive schedule delay spins the export loop.
func validateBatchProcessor(get lookupEnv, scheduleDelayKey, exportTimeoutKey, maxQueueKey, maxBatchKey string) error {
	for _, key := range []string{scheduleDelayKey, exportTimeoutKey} {
		if _, _, err := sdkPositiveMilliseconds(get, key); err != nil {
			return err
		}
	}
	for _, key := range []string{maxQueueKey, maxBatchKey} {
		value, ok, err := sdkValue(get, key)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if size, err := strconv.ParseInt(value, 10, 32); err != nil || size <= 0 {
			return configError(key, ErrInvalid)
		}
	}
	return nil
}

func validateTraceSampler(get lookupEnv) error {
	sampler, ok := otelValue(get, EnvOTELTracesSampler)
	if !ok {
		return nil
	}
	usesRatio, known := traceSamplers[strings.ToLower(sampler)]
	if !known {
		return configError(EnvOTELTracesSampler, ErrInvalid)
	}
	if arg, ok := otelValue(get, EnvOTELTracesSamplerArg); ok && usesRatio {
		ratio, err := strconv.ParseFloat(arg, 64)
		if err != nil || !(ratio >= 0 && ratio <= 1) {
			return configError(EnvOTELTracesSamplerArg, ErrInvalid)
		}
	}
	return nil
}

func otelValue(get lookupEnv, key string) (string, bool) {
	value, ok := get(key)
	value = strings.TrimSpace(value)
	return value, ok && value != ""
}

// sdkValue reads a variable that some SDK components parse again without
// trimming it, so a padded value is rejected rather than trimmed.
func sdkValue(get lookupEnv, key string) (string, bool, error) {
	raw, ok := get(key)
	value := strings.TrimSpace(raw)
	if !ok || value == "" {
		return "", false, nil
	}
	if value != raw {
		return "", false, configError(key, ErrInvalid)
	}
	return value, true, nil
}

func sdkPositiveMilliseconds(get lookupEnv, key string) (time.Duration, bool, error) {
	value, ok, err := sdkValue(get, key)
	if err != nil || !ok {
		return 0, false, err
	}
	milliseconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || milliseconds <= 0 || milliseconds > math.MaxInt64/int64(time.Millisecond) {
		return 0, false, configError(key, ErrInvalid)
	}
	return time.Duration(milliseconds) * time.Millisecond, true, nil
}

func sdkBool(get lookupEnv, key string) (bool, bool, error) {
	value, ok, err := sdkValue(get, key)
	if err != nil || !ok {
		return false, false, err
	}
	switch strings.ToLower(value) {
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	default:
		return false, false, configError(key, ErrInvalid)
	}
}

func telemetryPort(value string) (uint64, bool) {
	port, err := strconv.ParseUint(value, 10, 16)
	return port, err == nil && port > 0
}

func otlpEndpointScheme(get lookupEnv, key string) (string, error) {
	value, ok, err := sdkValue(get, key)
	if err != nil || !ok {
		return "", err
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(value, "#") || strings.HasSuffix(u.Host, ":") {
		return "", configError(key, ErrInvalid)
	}
	if port := u.Port(); port != "" {
		if _, valid := telemetryPort(port); !valid {
			return "", configError(key, ErrInvalid)
		}
	}
	return u.Scheme, nil
}
