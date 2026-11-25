package main

import (
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
)

func TestStartupCodeClassifiesUnrecognizedFailure(t *testing.T) {
	err := &net.OpError{Op: "listen", Net: "tcp", Err: syscall.EADDRINUSE}
	if got := startupCode(err); got != observability.StartupFailure {
		t.Fatalf("startupCode(listener failure) = %q, want %q", got, observability.StartupFailure)
	}
}

func TestStartupCodeClassifiesBootstrapFailures(t *testing.T) {
	if got := startupCode(identity.ErrBootstrapFailed); got != observability.StartupBootstrap {
		t.Fatalf("startupCode(bootstrap failure) = %q, want %q", got, observability.StartupBootstrap)
	}
	if got := startupCode(errors.Join(identity.ErrBootstrapFailed, db.ErrQuery)); got != observability.StartupDatabase {
		t.Fatalf("startupCode(database bootstrap failure) = %q, want %q", got, observability.StartupDatabase)
	}
	if got := startupCode(identity.ErrBootstrapCompletion); got != observability.StartupCompletion {
		t.Fatalf("startupCode(completion inconsistency) = %q, want %q", got, observability.StartupCompletion)
	}
}
