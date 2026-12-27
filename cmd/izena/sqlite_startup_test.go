package main

import (
	"testing"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/observability"
)

func TestDirectoryLockIsDatabaseStartupFailure(t *testing.T) {
	if code := startupCode(db.ErrDirectoryInUse); code != observability.StartupDatabase {
		t.Fatalf("database lock misclassified as %s", code)
	}
}
