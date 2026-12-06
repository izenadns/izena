package observability

import (
	"net/http"

	"github.com/izenadns/izena/internal/config"
)

// otlpHTTPClient exports one OTLP HTTP signal without following redirects.
// WithHTTPClient replaces the exporter's own timeout and TLS setup, so this
// client applies the timeout and TLS material validated by config.Load.
func otlpHTTPClient(cfg config.SignalConfig) *http.Client {
	transport := otlpTransport()
	if tlsConfig := cfg.TLSConfig(); tlsConfig != nil {
		transport.TLSClientConfig = tlsConfig
	}
	return &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func otlpTransport() *http.Transport {
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		return base.Clone()
	}
	return &http.Transport{Proxy: http.ProxyFromEnvironment}
}
