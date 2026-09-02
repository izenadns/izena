//go:build integration

package db

import (
	"os"
	"testing"
)

func integrationDatabaseURL(t *testing.T) string {
	t.Helper()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("IZENA_TEST_DATABASE_URL is required")
	}
	return databaseURL
}
