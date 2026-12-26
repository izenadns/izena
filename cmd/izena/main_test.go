package main

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/secrets"
)

func TestStartupCodes(t *testing.T) {
	for _, test := range []struct {
		err  error
		want observability.StartupCode
	}{
		{identity.ErrBootstrapRequired, observability.StartupConflict},
		{errors.Join(identity.ErrBootstrapFailed, context.DeadlineExceeded), observability.StartupBootstrap},
		{identity.ErrBootstrapConflict, observability.StartupConflict},
		{errors.Join(identity.ErrBootstrapFailed, identity.ErrIdentityConflict), observability.StartupBootstrap},
		{errors.Join(identity.ErrBootstrapFailed, identity.ErrPasswordUnavailable), observability.StartupDex},
		{dex.ErrProviderConfiguration, observability.StartupDex},
		{secrets.ErrInvalidKey, observability.StartupConflict},
		{errors.Join(identity.ErrBootstrapRequired, db.ErrQuery), observability.StartupDatabase},
		{identity.ErrBootstrapCompletion, observability.StartupCompletion},
		{errors.Join(identity.ErrBootstrapFailed, db.ErrQuery), observability.StartupDatabase},
		{errors.Join(identity.ErrBootstrapFailed, authz.ErrUnavailable), observability.StartupOpenFGA},
		{errors.Join(identity.ErrBootstrapFailed, authz.ErrAuthorizationStore), observability.StartupOpenFGA},
		{db.ErrDirectoryInUse, observability.StartupDatabase},
		{&net.OpError{Op: "listen", Net: "tcp", Err: syscall.EADDRINUSE}, observability.StartupFailure},
	} {
		if got := startupCode(test.err); got != test.want {
			t.Errorf("%v classified as %s, want %s", test.err, got, test.want)
		}
	}
}
