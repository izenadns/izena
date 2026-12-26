package config

import (
	"encoding/base64"
	"errors"
	"net/url"
	"testing"
)

func TestLoadSQLiteDatabaseURL(t *testing.T) {
	location := url.URL{Scheme: "file", Path: t.TempDir()}
	values := map[string]string{
		EnvDatabaseURL:       location.String(),
		EnvPublicURL:         "https://app.example.test",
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
