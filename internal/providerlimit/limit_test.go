package providerlimit

import "testing"

func TestProviderLimits(t *testing.T) {
	cfg, ok := Parse(`{"*":{"rate":7,"burst":12},"https://api.test":{"rate":2,"burst":8},"http://api_primary:8081":{"rate":1,"burst":1},"https://ns--prod.test":{"rate":1,"burst":1},"http://[fe80::1%25Local]:8081":{"rate":1,"burst":1}}`)
	if !ok || cfg.For("https://api.test", nil).Rate != 2 || cfg.For("https://other.test", nil).Rate != 7 {
		t.Fatalf("limits: %v %v", cfg, ok)
	}
	for _, value := range []string{`null`, `{"http://test/path":{"rate":1,"burst":1}}`, `{"https://test:443":{"rate":1,"burst":1}}`, `{"*":{"rate":1}}`, `{"*":{"rate":0,"burst":1}}`, `{"*":{"rate":1,"burst":1,"unknown":2}}`} {
		if _, ok := Parse(value); ok {
			t.Errorf("accepted %s", value)
		}
	}
}
