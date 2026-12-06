package observability

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/izenadns/izena/internal/config"
)

// clearOTELEnv isolates both config.Load and the SDK from inherited settings.
func clearOTELEnv(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(key, "OTEL_") && !strings.HasPrefix(key, "IZENA_") &&
			key != "PGHOSTADDR" && key != "PGSERVICE" {
			continue
		}
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
}

func newOTLPHTTPCollector(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	collector := httptest.NewUnstartedServer(handler)
	collector.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !state.PeerCertificates[0].Equal(collector.Certificate()) {
				return errors.New("unexpected OTLP client certificate")
			}
			return nil
		},
	}
	collector.StartTLS()
	t.Cleanup(collector.Close)
	configureOTLPCollector(t, collector.URL, collector.TLS.Certificates[0])
	return collector
}

func configureOTLPCollector(t *testing.T, endpoint string, pair tls.Certificate) {
	t.Helper()
	clearOTELEnv(t)
	// Reuse the local fixture's key pair for the client proof.
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cert := write("collector.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	keyPath := write("client.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))

	t.Setenv(config.EnvDatabaseURL, "postgres://example.test/app")
	t.Setenv(config.EnvPublicURL, "https://app.example.test")
	t.Setenv(config.EnvEncryptionKeyFile, write("master.key", []byte(base64.StdEncoding.EncodeToString(make([]byte, 32)))))
	t.Setenv(config.EnvOTELExporterOTLPEndpoint, endpoint)
	t.Setenv(config.EnvOTELTracesExporter, "otlp")
	t.Setenv(config.EnvOTELExporterOTLPCertificate, cert)
	t.Setenv(config.EnvOTELExporterOTLPClientCertificate, cert)
	t.Setenv(config.EnvOTELExporterOTLPClientKey, keyPath)
}
