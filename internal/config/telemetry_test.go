package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const testCollector = "http://collector.test:4318"

func telemetryFrom(values map[string]string) (TelemetryConfig, error) {
	return telemetryFromFiles(values, nil)
}

func telemetryFromFiles(values map[string]string, files map[string][]byte) (TelemetryConfig, error) {
	return loadTelemetry(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}, func(path string) ([]byte, error) {
		data, ok := files[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		if len(data) > maxTelemetryFileBytes {
			return nil, errSecretFileTooLarge
		}
		return slices.Clone(data), nil
	})
}

func TestTelemetryExportsOnlySelectedSignals(t *testing.T) {
	otlp := SignalConfig{Enabled: true, Protocol: "http/protobuf"}
	grpc := SignalConfig{Enabled: true, Protocol: "grpc"}
	prometheus := PrometheusConfig{Enabled: true, Address: "localhost:9464"}
	for _, test := range []struct {
		name   string
		values map[string]string
		want   TelemetryConfig
	}{
		{name: "unset", values: map[string]string{}},
		{name: "disabled SDK needs no collector", values: map[string]string{
			EnvOTELSDKDisabled: "TrUe", EnvOTELTracesExporter: "otlp", EnvOTELMetricsExporter: "otlp,prometheus", EnvOTELLogsExporter: "otlp",
		}},
		{name: "endpoint alone", values: map[string]string{EnvOTELExporterOTLPEndpoint: testCollector}},
		{name: "explicit none", values: map[string]string{EnvOTELTracesExporter: " NONE ", EnvOTELMetricsExporter: "none", EnvOTELLogsExporter: ""}},
		{name: "shared protocol and signal override", values: map[string]string{
			EnvOTELExporterOTLPEndpoint: testCollector, EnvOTELTracesExporter: "otlp", EnvOTELLogsExporter: "otlp",
			EnvOTELExporterOTLPProtocol: "GRPC", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL": "http/protobuf",
		}, want: TelemetryConfig{Traces: otlp, Logs: grpc}},
		{name: "signal overrides shared transport", values: map[string]string{
			EnvOTELSDKDisabled: "false", EnvOTELTracesExporter: "otlp", EnvOTELMetricsExporter: "otlp",
			EnvOTELExporterOTLPEndpoint: "https://[::1]:65535", EnvOTELExporterOTLPInsecure: "false",
			"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": testCollector, "OTEL_EXPORTER_OTLP_TRACES_INSECURE": "true",
		}, want: TelemetryConfig{Traces: otlp, Metrics: otlp}},
		{name: "every signal", values: map[string]string{EnvOTELExporterOTLPEndpoint: testCollector, EnvOTELTracesExporter: "OTLP", EnvOTELMetricsExporter: "otlp", EnvOTELLogsExporter: "otlp"},
			want: TelemetryConfig{Traces: otlp, Metrics: otlp, Logs: otlp}},
		{name: "prometheus without a collector", values: map[string]string{EnvOTELMetricsExporter: "prometheus"},
			want: TelemetryConfig{Prometheus: prometheus}},
		{name: "otlp and prometheus", values: map[string]string{EnvOTELExporterOTLPEndpoint: testCollector, EnvOTELMetricsExporter: "otlp, prometheus"},
			want: TelemetryConfig{Metrics: otlp, Prometheus: prometheus}},
		{name: "prometheus listener", values: map[string]string{EnvOTELMetricsExporter: "prometheus", EnvOTELExporterPrometheusHost: "::", EnvOTELExporterPrometheusPort: "9100"},
			want: TelemetryConfig{Prometheus: PrometheusConfig{Enabled: true, Address: "[::]:9100"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := telemetryFrom(test.values)
			if err != nil || cfg != test.want {
				t.Fatalf("telemetry = %+v, %v; want %+v", cfg, err, test.want)
			}
		})
	}
}

func TestTelemetryRequiresAnEndpointForOTLP(t *testing.T) {
	for _, endpoint := range []string{"", " "} {
		values := map[string]string{EnvOTELLogsExporter: "otlp"}
		if endpoint != "" {
			values[EnvOTELExporterOTLPEndpoint] = endpoint
		}
		_, err := telemetryFrom(values)
		var configErr *Error
		if !errors.Is(err, ErrMissing) || !errors.As(err, &configErr) || configErr.Key != EnvOTELExporterOTLPEndpoint {
			t.Fatalf("endpoint %q: loadTelemetry() error = %v, want missing %s", endpoint, err, EnvOTELExporterOTLPEndpoint)
		}
	}
}

func TestTelemetryRejectsUnsupportedOrUnsafeValues(t *testing.T) {
	for _, test := range []struct {
		name, key, value string
	}{
		{"prometheus for traces", EnvOTELTracesExporter, "prometheus"},
		{"invalid SDK switch", EnvOTELSDKDisabled, "yes"},
		{"unsupported exporter", EnvOTELTracesExporter, "zipkin"},
		{"none with another exporter", EnvOTELMetricsExporter, "none,otlp"},
		{"empty list entry", EnvOTELLogsExporter, "otlp,"},
		{"JSON protocol", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/json"},
		{"credentials in endpoint", EnvOTELExporterOTLPEndpoint, "https://secret@collector.test"},
		{"query in signal endpoint", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "https://collector.test/v1/metrics?token=secret"},
		{"endpoint without scheme", EnvOTELExporterOTLPEndpoint, "collector.test:4317"},
		{"missing host", EnvOTELExporterOTLPEndpoint, "https://:4317"},
		{"port out of range", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "https://collector.test:65536"},
		{"zero port", EnvOTELExporterOTLPEndpoint, "http://collector.test:0"},
		{"empty port", EnvOTELExporterOTLPEndpoint, "http://collector.test:"},
		{"empty fragment", EnvOTELExporterOTLPEndpoint, "https://collector.test#"},
		{"file endpoint", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "file:///tmp/logs"},
		{"unknown sampler", EnvOTELTracesSampler, "jaeger_remote"},
		{"ratio above one", EnvOTELTracesSamplerArg, "1.5"},
		{"ratio not a number", EnvOTELTracesSamplerArg, "NaN"},
		{"zero export interval", EnvOTELMetricExportInterval, "0"},
		{"export interval with unit", EnvOTELMetricExportInterval, "15s"},
		{"padded export interval", EnvOTELMetricExportInterval, " 15000"},
		{"export interval beyond a duration", EnvOTELMetricExportInterval, "9223372036855"},
		{"negative trace batch queue", EnvOTELBSPMaxQueueSize, "-1"},
		{"oversized trace queue", EnvOTELBSPMaxQueueSize, "2147483648"},
		{"zero trace export batch", EnvOTELBSPMaxExportBatchSize, "0"},
		{"zero trace schedule delay", EnvOTELBSPScheduleDelay, "0"},
		{"trace schedule delay beyond a duration", EnvOTELBSPScheduleDelay, "9223372036855"},
		{"padded trace export timeout", EnvOTELBSPExportTimeout, " 30000"},
		{"padded log batch queue", EnvOTELBLRPMaxQueueSize, " 4"},
		{"zero log export batch", EnvOTELBLRPMaxExportBatchSize, "0"},
		{"oversized log batch", EnvOTELBLRPMaxExportBatchSize, "2147483648"},
		{"zero log schedule delay", EnvOTELBLRPScheduleDelay, "0"},
		{"padded log export timeout", EnvOTELBLRPExportTimeout, " 30000"},
		{"zero otlp timeout", EnvOTELExporterOTLPTimeout, "0"},
		{"otlp timeout with unit", "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "5s"},
		{"padded otlp timeout", "OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", " 1500"},
		{"invalid insecure flag", EnvOTELExporterOTLPInsecure, "1"},
		{"padded endpoint", EnvOTELExporterOTLPEndpoint, " " + testCollector},
		{"padded signal endpoint", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", testCollector + "/v1/logs "},
		{"prometheus port out of range", EnvOTELExporterPrometheusPort, "70000"},
		{"prometheus port zero", EnvOTELExporterPrometheusPort, "0"},
		{"prometheus host with a path", EnvOTELExporterPrometheusHost, "metrics/secret"},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := map[string]string{
				EnvOTELExporterOTLPEndpoint: testCollector,
				EnvOTELTracesExporter:       "otlp",
				EnvOTELMetricsExporter:      "otlp,prometheus",
				EnvOTELLogsExporter:         "otlp",
			}
			if test.key == EnvOTELTracesSamplerArg {
				values[EnvOTELTracesSampler] = "parentbased_traceidratio"
			}
			values[test.key] = test.value
			_, err := telemetryFrom(values)
			var configErr *Error
			if !errors.Is(err, ErrInvalid) || !errors.As(err, &configErr) || configErr.Key != test.key {
				t.Fatalf("loadTelemetry() error = %v, want invalid %s", err, test.key)
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatalf("configuration error exposed the rejected value: %v", err)
			}
		})
	}
}

func TestTelemetryValidatesOTLPTLSAndFailsClosed(t *testing.T) {
	if (SignalConfig{}).Timeout() != 10*time.Second {
		t.Fatal("expected a ten second OTLP timeout without an override")
	}
	caCert, _ := testTelemetryKeyPairPEM(t, "ca.collector.test")
	clientCert, clientKey := testTelemetryKeyPairPEM(t, "client.app.test")
	otherCert, _ := testTelemetryKeyPairPEM(t, "other.app.test")
	files := map[string][]byte{
		"/tls/ca.pem":        caCert,
		"/tls/client.crt":    clientCert,
		"/tls/client.key":    clientKey,
		"/tls/other.crt":     otherCert,
		"/tls/invalid.pem":   []byte("not a certificate"),
		"/tls/oversized.pem": make([]byte, maxTelemetryFileBytes+1),
	}

	cfg, err := telemetryFromFiles(map[string]string{
		EnvOTELExporterOTLPEndpoint:          "https://collector.test:4318",
		EnvOTELTracesExporter:                "otlp",
		EnvOTELMetricsExporter:               "otlp",
		EnvOTELExporterOTLPTimeout:           "10000",
		"OTEL_EXPORTER_OTLP_TRACES_TIMEOUT":  "1500",
		EnvOTELExporterOTLPCertificate:       "/tls/ca.pem",
		EnvOTELExporterOTLPClientCertificate: "/tls/client.crt",
		EnvOTELExporterOTLPClientKey:         "/tls/client.key",
		EnvOTELExporterOTLPInsecure:          "FALSE",
	}, files)
	if err != nil {
		t.Fatalf("telemetryFromFiles() error = %v", err)
	}
	if cfg.Traces.Timeout() != 1500*time.Millisecond {
		t.Fatalf("Traces.Timeout() = %s, want 1.5s", cfg.Traces.Timeout())
	}
	tlsCfg := cfg.Traces.TLSConfig()
	if tlsCfg == nil || tlsCfg.MinVersion != tls.VersionTLS12 || tlsCfg.RootCAs == nil || len(tlsCfg.Certificates) != 1 {
		t.Fatal("expected TLS 1.2 minimum, trusted CA and client certificate")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if fmt.Sprintf(format, cfg.Traces) != `{"enabled":true,"protocol":"http/protobuf"}` {
			t.Fatalf("SignalConfig format %s exposed private settings", format)
		}
	}

	for _, test := range []struct {
		name string
		key  string
		kind error
		env  map[string]string
	}{
		{"missing CA file", EnvOTELExporterOTLPCertificate, ErrUnreadable, map[string]string{EnvOTELExporterOTLPCertificate: "/tls/missing.pem"}},
		{"malformed CA file", EnvOTELExporterOTLPCertificate, ErrInvalid, map[string]string{EnvOTELExporterOTLPCertificate: "/tls/invalid.pem"}},
		{"oversized CA file", EnvOTELExporterOTLPCertificate, ErrInvalid, map[string]string{EnvOTELExporterOTLPCertificate: "/tls/oversized.pem"}},
		{"broken signal CA override never falls back to shared CA", "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", ErrUnreadable, map[string]string{
			EnvOTELLogsExporter:                   "otlp",
			EnvOTELExporterOTLPCertificate:        "/tls/ca.pem",
			"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE": "/tls/missing.pem",
		}},
		{"client cert without client key", EnvOTELExporterOTLPClientCertificate, ErrConflict, map[string]string{EnvOTELExporterOTLPClientCertificate: "/tls/client.crt"}},
		{"client key without client cert", EnvOTELExporterOTLPClientKey, ErrConflict, map[string]string{EnvOTELExporterOTLPClientKey: "/tls/client.key"}},
		{"half signal client override never falls back to shared pair", "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE", ErrConflict, map[string]string{
			EnvOTELLogsExporter:                          "otlp",
			EnvOTELExporterOTLPClientCertificate:         "/tls/client.crt",
			EnvOTELExporterOTLPClientKey:                 "/tls/client.key",
			"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": "/tls/other.crt",
		}},
		{"mismatched client cert and key", EnvOTELExporterOTLPClientCertificate, ErrInvalid, map[string]string{
			EnvOTELExporterOTLPClientCertificate: "/tls/other.crt",
			EnvOTELExporterOTLPClientKey:         "/tls/client.key",
		}},
		{"insecure true on https shared endpoint", EnvOTELExporterOTLPInsecure, ErrConflict, map[string]string{
			EnvOTELExporterOTLPEndpoint: "https://collector.test:4318",
			EnvOTELExporterOTLPInsecure: "true",
		}},
		{"insecure false on http", EnvOTELExporterOTLPInsecure, ErrConflict, map[string]string{
			EnvOTELExporterOTLPEndpoint: testCollector,
			EnvOTELExporterOTLPInsecure: "false",
		}},
		{"http signal inherits CA", EnvOTELExporterOTLPCertificate, ErrConflict, map[string]string{
			"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": testCollector,
			EnvOTELExporterOTLPCertificate:       "/tls/ca.pem",
		}},
		{"client pair on http", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE", ErrConflict, map[string]string{
			EnvOTELExporterOTLPEndpoint:                    testCollector,
			"OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE": "/tls/client.crt",
			"OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY":         "/tls/client.key",
		}},
		{"signal insecure true on https signal endpoint", "OTEL_EXPORTER_OTLP_TRACES_INSECURE", ErrConflict, map[string]string{
			EnvOTELExporterOTLPEndpoint:          "http://collector.test:4318",
			"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "https://collector.test:4318/v1/traces",
			"OTEL_EXPORTER_OTLP_TRACES_INSECURE": "true",
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := map[string]string{
				EnvOTELExporterOTLPEndpoint: "https://collector.test:4318",
				EnvOTELTracesExporter:       "otlp",
			}
			maps.Copy(values, test.env)
			_, err := telemetryFromFiles(values, files)
			var configErr *Error
			if !errors.Is(err, test.kind) || !errors.As(err, &configErr) || configErr.Key != test.key {
				t.Fatalf("telemetryFromFiles() error = %v, want %v on %s", err, test.kind, test.key)
			}
		})
	}
}

func testTelemetryKeyPairPEM(t *testing.T, commonName string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestTelemetryIgnoresSettingsOfDisabledSignals(t *testing.T) {
	cfg, err := telemetryFrom(map[string]string{
		EnvOTELTracesSampler:                  "jaeger_remote",
		EnvOTELMetricExportInterval:           "15s",
		EnvOTELExporterOTLPEndpoint:           "collector.test:4317",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT":    "file:///tmp/logs",
		"OTEL_EXPORTER_OTLP_METRICS_PROTOCOL": "http/json",
		EnvOTELExporterPrometheusPort:         "70000",
		EnvOTELBSPMaxQueueSize:                "-1",
		EnvOTELBSPScheduleDelay:               "0",
		EnvOTELBLRPMaxQueueSize:               "-1",
		EnvOTELBLRPScheduleDelay:              "0",
		EnvOTELExporterOTLPCertificate:        "/missing/ca.pem",
		EnvOTELExporterOTLPClientCertificate:  "/missing/client.crt",
		EnvOTELExporterOTLPInsecure:           "true",
	})
	if err != nil || cfg != (TelemetryConfig{}) {
		t.Fatalf("telemetry = %+v, %v; want every signal disabled without validating its settings", cfg, err)
	}
}
